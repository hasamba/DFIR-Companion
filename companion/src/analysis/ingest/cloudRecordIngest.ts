// The ingest-layer half of cloud-record dedup and provenance (#2301), shared by the M365, AWS and
// GCP / Azure Activity importers so the classify → parse → merge → commit order lives in one place.
//
//   const plan = await planCloudRecords(ctx, caseId, opts.idPrefix, identities); // before parsing
//   parse(records, { recordGate: plan.gate, provenance: plan.provenance });       // skips duplicates
//   …merge and save…
//   await settleCloudRecords(ctx, caseId, plan, opts.idPrefix, events, debug);    // after the save
//
// The ledger is written only after the merge saved, so a failed import never marks its records as
// seen. A streaming import (#2303) runs the same three calls once per batch. Without a
// cloudRecordStore (minimal/test wirings) the plan is inert: no gate, no provenance, no note.

import { currentMergeSession } from "../mergeSession.js";
import { createHash } from "node:crypto";
import { getServerLogger } from "../../logging/serverLogger.js";
import { placeLocated } from "../importRecordPlaces.js";
import type { ImportContext } from "./importContext.js";
import type { CloudRecordIdentity } from "../cloudRecordIdentity.js";
import type { RecordVerdicts, SourceRecordMember } from "../cloudRecordStore.js";
import type { RecordGate } from "../cloudRecordGate.js";
import type { AggregateProvenance } from "../eventAggregate.js";
import type { SiemEvent } from "../siemImport.js";
import type { ImportDebugRecorder } from "../importDebug.js";

export interface CloudRecordPlan {
  gate?: RecordGate;
  provenance?: AggregateProvenance;
  identities: readonly CloudRecordIdentity[];
  verdicts?: RecordVerdicts;
  members: SourceRecordMember[]; // filled by the aggregator through `provenance`
}

/** The aggregator's provenance sink: groups named `<groupPrefix>:<24 hex>`, members pushed to `members`. */
export function recordProvenance(groupPrefix: string, members: SourceRecordMember[]): AggregateProvenance {
  return {
    groupOf: (key) => `${groupPrefix}:${createHash("sha256").update(key).digest("hex").slice(0, 24)}`,
    onMember: (group, ref, locator, payloadHash) =>
      members.push({ group, ref, ...(payloadHash ? { payloadHash } : {}), ...(locator ? { locator } : {}) }),
  };
}

/** Classifies an upload's records against the case ledger. Read-only; nothing is marked seen. */
export async function planCloudRecords(
  ctx: ImportContext,
  caseId: string,
  idPrefix: string,
  identify: () => readonly CloudRecordIdentity[], // only called when the case has a ledger
): Promise<CloudRecordPlan> {
  const store = ctx.opts.cloudRecordStore;
  if (!store) return { identities: [], members: [] };
  const identities = identify();
  // Inside a drop batch's merge hold the earlier files' ledger writes wait for its save (#3676).
  const verdicts = await store.classify(caseId, identities, currentMergeSession(caseId)?.ledgerKnown());
  const members: SourceRecordMember[] = [];
  const provenance = recordProvenance(idPrefix, members);
  return { gate: { identities, verdicts: verdicts.verdicts }, provenance, identities, verdicts, members };
}

/** The import-result clause: "N duplicate record(s) skipped, M conflicting record(s) kept and flagged", or "". */
export function cloudRecordNote(plan: CloudRecordPlan): string {
  const v = plan.verdicts;
  if (!v) return "";
  return [
    v.duplicates ? `${v.duplicates} duplicate record(s) skipped` : "",
    v.conflicts ? `${v.conflicts} conflicting record(s) kept and flagged` : "",
  ]
    .filter(Boolean)
    .join(", ");
}

/** Reports the plan's counts to the import debug recorder. */
export function recordCloudRecordDebug(plan: CloudRecordPlan, debug?: ImportDebugRecorder): void {
  const v = plan.verdicts;
  if (!v) return;
  if (v.duplicates) debug?.skipped("duplicate_record", v.duplicates);
  if (v.conflicts) debug?.observed("record_id_conflict", v.conflicts);
  const hashed = plan.identities.filter((id, i) => id.hashIdentified && v.verdicts[i] !== "duplicate").length;
  if (hashed) debug?.observed("hash_identified_record", hashed);
}

/**
 * After the merge saved: records the kept identities in the ledger and the group → record relation
 * of every event that survived the cap. A failure here cannot undo the saved import, so it is retried
 * once, then reported (a case-log WARN and the import's debug record) instead of failing an import
 * whose events are already in.
 */
export async function settleCloudRecords(
  ctx: ImportContext,
  caseId: string,
  plan: CloudRecordPlan,
  importOpts: { idPrefix: string; label: string }, // the import's batch and stored file name
  events: readonly SiemEvent[],
  debug?: ImportDebugRecorder,
): Promise<void> {
  const store = ctx.opts.cloudRecordStore;
  if (!store || !plan.verdicts) return;
  // Only records whose rows reached the case count as seen: a record whose rows a severity floor or
  // the event cap dropped is not in the case, and marking it seen would make it unrecoverable.
  const kept = new Set(events.flatMap((e) => (e.sourceRecords ? [e.sourceRecords.group] : [])));
  // Placed here, not in the write below: a merge hold runs that write later, outside the scope (#4191).
  const members = plan.members.filter((m) => kept.has(m.group)).map((m) => placeLocated(m));
  // Exact payload variants, not just keys: two payloads under one id (a conflict) can be split by
  // the cap or the floor, and only the one that reached the case may be marked seen.
  const variant = (key: string, hash: string | undefined): string => `${key}\n${hash ?? ""}`;
  const keptVariants = new Set(members.map((m) => variant(m.ref, m.payloadHash)));
  const verdicts = plan.verdicts.verdicts.map((v, i) => {
    const id = plan.identities[i];
    return id && keptVariants.has(variant(id.key, id.payloadHash)) ? v : ("duplicate" as const);
  });
  const writeOnce = async (): Promise<void> => {
    // The batch's ownership is written with its ledger rows (cloudRecordStore.commit), so Undo can
    // claim every committed row even if the membership write below fails.
    await store.commit(caseId, plan.identities, verdicts, importOpts.idPrefix, importOpts.label);
    await store.recordMembers(caseId, members);
  };
  // Both writes skip what is already stored, so one retry is safe. A write that still fails leaves the
  // rows in the case with no ledger entries: the same file imported again adds them twice (#3778).
  const write = async (): Promise<void> => {
    try {
      await writeOnce().catch(writeOnce);
    } catch (err) {
      debug?.observed("record_ledger_write_failed");
      getServerLogger().warn(
        `[import] ${caseId}: duplicate tracking could not be saved for ${importOpts.label} ` +
          `(${(err as Error)?.message ?? String(err)}); importing the same file again will add its rows twice`,
        { caseId },
      );
    }
  };
  // A drop batch's merge hold (#3676): the merge is held, not saved, so the ledger write waits for the
  // hold's save (a failed save drops it); the later files of the hold classify against it meanwhile.
  const session = currentMergeSession(caseId);
  if (!session?.holding()) return write();
  session.noteLedger(plan.identities.filter((_, i) => verdicts[i] !== "duplicate"));
  await session.afterSave(importOpts.label, write);
}
