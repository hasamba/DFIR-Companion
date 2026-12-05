// The ingest-layer half of log-record dedup (#3294) for the streaming line importers (FortiGate,
// PAN-OS, Cisco ASA, syslog) and Zeek conn. It reuses the cloud record ledger (#2301) as is:
//
//   const plan = planLogRecords(ctx, caseId, opts.idPrefix);        // before parsing
//   parse(text, { recordLedger: plan.ledger });                      // classifies per 5,000 lines
//   const result = plan.result();                                    // a CloudRecordPlan
//   …note (cloudRecordNote), merge and save…
//   await settleCloudRecords(ctx, caseId, result, opts, events, debug);   // after the save
//
// Every call runs inside the case's import section (the ImportLock the import routes hold), so two
// imports into one case never classify against a ledger the other has not committed yet.
//
// A batch is classified against the LEDGER only, with its keys de-duplicated first: a key that repeats
// inside one import (an identical line far out of order restarts its occurrence count, a documented
// limit of logRecordIdentity.ts) takes the ledger's verdict and is never dropped as an in-import
// duplicate. Only kept identities are retained for the settle — duplicates are never committed — so
// what this holds grows with the records the import keeps, like the cloud members list.

import type { ImportContext } from "./importContext.js";
import type { CloudRecordIdentity } from "../cloudRecordIdentity.js";
import type { RecordVerdict, SourceRecordMember } from "../cloudRecordStore.js";
import type { LineRecordLedger } from "../lineRecordGate.js";
import {
  cloudRecordNote,
  recordCloudRecordDebug,
  recordProvenance,
  settleCloudRecords,
  type CloudRecordPlan,
} from "./cloudRecordIngest.js";
import { mergeAndSaveDelta } from "./importState.js";
import { legacyOverlapNote } from "./logOverlapNotice.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { AnalysisDelta } from "../responseSchema.js";
import type { SiemEvent } from "../siemImport.js";
import type { InvestigationState } from "../stateTypes.js";
import type { LogRecordImporter } from "../logRecordIdentity.js";

import { LOG_GROUP_PREFIX } from "../logRecordIdentity.js";

export const logGroupPrefix = (idPrefix: string): string => `${LOG_GROUP_PREFIX}${idPrefix}`;

export interface LogRecordPlan {
  ledger?: LineRecordLedger; // undefined without a cloudRecordStore: the parse is ungated
  /** The plan settleCloudRecords and cloudRecordNote take, once the parse finished. */
  result(): CloudRecordPlan;
}

const variantOf = (id: CloudRecordIdentity): string => `${id.key}\n${id.payloadHash}`;

/** The ledger verdict for every identity of one batch, asking the ledger once per distinct record. */
async function classifyAgainstLedger(
  ctx: ImportContext,
  caseId: string,
  batch: readonly CloudRecordIdentity[],
): Promise<RecordVerdict[]> {
  const store = ctx.opts.cloudRecordStore!;
  const unique = [...new Map(batch.map((id) => [variantOf(id), id] as const)).values()];
  const { verdicts } = await store.classify(caseId, unique);
  const byVariant = new Map(unique.map((id, i) => [variantOf(id), verdicts[i]] as const));
  return batch.map((id) => byVariant.get(variantOf(id)) ?? "new");
}

// `groupPrefix` (#3361): Hayabusa and Chainsaw rows carry a Windows record identity of their own, so
// they take the plain cloud-style group (`<idPrefix>:…`) — a `log-` group would keep them from the
// cross-parser record merge (#688) and from correlating with each other in correlate.ts.
export function planLogRecords(
  ctx: ImportContext,
  caseId: string,
  idPrefix: string,
  groupPrefix = logGroupPrefix(idPrefix),
): LogRecordPlan {
  if (!ctx.opts.cloudRecordStore) return { result: () => ({ identities: [], members: [] }) };
  const kept: CloudRecordIdentity[] = [];
  const keptVerdicts: RecordVerdict[] = [];
  const members: SourceRecordMember[] = [];
  const provenance = recordProvenance(groupPrefix, members);
  let [duplicates, conflicts] = [0, 0];
  const ledger: LineRecordLedger = {
    provenance,
    async classify(batch) {
      const verdicts = await classifyAgainstLedger(ctx, caseId, batch);
      verdicts.forEach((v, i) => {
        if (v === "duplicate") return void duplicates++;
        if (v === "conflict") conflicts++;
        kept.push(batch[i]);
        keptVerdicts.push(v);
      });
      return verdicts;
    },
  };
  return {
    ledger,
    result: () => ({
      identities: kept,
      verdicts: { verdicts: keptVerdicts, duplicates, conflicts },
      members,
      provenance,
    }),
  };
}

// Shared wiring for the whole-file importers gated since #3361 (AWS VPC and Azure VNet flow logs; the
// provider-id and line-hash importers that follow reuse it):
//
//   const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
//   const parsed = await parseXGated(text, { ...opts.x, ...ledgerOpt(ledgerPlan) });
//   const { result, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
//   …note: dedupNote on an empty import, else + await ledgerClauses(…)…
//   return saveAndSettle(ctx, caseId, delta, result, parsed.events, opts);

/** The parser option that turns the ledger on — empty when the case has no ledger (the ungated parse). */
export const ledgerOpt = (plan: LogRecordPlan): { recordLedger?: LineRecordLedger } =>
  plan.ledger ? { recordLedger: plan.ledger } : {};

/** The finished plan, its debug counts, and the "N duplicate record(s) skipped" clause. */
export function finishLedgerPlan(
  plan: LogRecordPlan,
  debug?: ImportDebugRecorder,
): { result: CloudRecordPlan; dedupNote: string } {
  const result = plan.result();
  recordCloudRecordDebug(result, debug);
  return { result, dedupNote: cloudRecordNote(result) };
}

/** The dedup and old-import-overlap clauses appended to an import note. */
export async function ledgerClauses(
  ctx: ImportContext,
  caseId: string,
  importer: LogRecordImporter,
  dedupNote: string,
  events: readonly SiemEvent[],
): Promise<string> {
  const overlapNote = await legacyOverlapNote(ctx, caseId, importer, events);
  return (dedupNote ? `, ${dedupNote}` : "") + (overlapNote ? `; ${overlapNote}` : "");
}

/**
 * Merges and saves an importer's delta under the state lock, then settles the ledger (only records whose
 * rows reached the case are marked seen). For whole-file importers that need nothing else in between.
 */
export async function saveAndSettle(
  ctx: ImportContext,
  caseId: string,
  delta: AnalysisDelta,
  plan: CloudRecordPlan,
  events: readonly SiemEvent[],
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const state = await ctx.withStateLock(caseId, async () => {
    const saved = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return saved;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, events, opts.debug);
  return state;
}
