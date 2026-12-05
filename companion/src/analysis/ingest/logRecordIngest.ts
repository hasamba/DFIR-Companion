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
import { recordProvenance, type CloudRecordPlan } from "./cloudRecordIngest.js";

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

export function planLogRecords(ctx: ImportContext, caseId: string, idPrefix: string): LogRecordPlan {
  if (!ctx.opts.cloudRecordStore) return { result: () => ({ identities: [], members: [] }) };
  const kept: CloudRecordIdentity[] = [];
  const keptVerdicts: RecordVerdict[] = [];
  const members: SourceRecordMember[] = [];
  const provenance = recordProvenance(logGroupPrefix(idPrefix), members);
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
