// The Zeek conn half of log-record dedup (#3294). A network upload is read whole before it is parsed,
// so its conn records are classified against the case's record ledger up front, through the same
// planCloudRecords path the cloud importers take; the parser then folds only the records the case does
// not hold yet into their flows (zeekConnFlows.ts). Groups are named under the log-ledger prefix, like
// the line importers', so the old-import overlap notice treats them alike.

import type { ImportContext } from "./importContext.js";
import { planCloudRecords, type CloudRecordPlan } from "./cloudRecordIngest.js";
import { logGroupPrefix } from "./logRecordIngest.js";
import { createLineIdentifier, zeekConnIdentity } from "../logRecordIdentity.js";
import { zeekStreamFromName, zeekStreamOf } from "../networkImport.js";
import { zeekTsvSourceLine } from "../zeekTsv.js";
import type { CloudRecordIdentity } from "../cloudRecordIdentity.js";
import type { ConnVerdict } from "../zeekConnFlows.js";

type Row = Record<string, unknown>;

export interface ZeekConnPlan {
  plan: CloudRecordPlan;
  connGate?: ReadonlyMap<number, ConnVerdict>; // by record index; absent without a ledger
  hasConn: boolean;
}

function connIdentities(records: readonly Row[], filename: string) {
  const fileStream = filename ? zeekStreamFromName(filename) : "";
  const identify = createLineIdentifier("zeek-conn");
  const indexes: number[] = [];
  const identities: CloudRecordIdentity[] = [];
  records.forEach((row, i) => {
    if (zeekStreamOf(row, fileStream) !== "conn") return;
    indexes.push(i);
    identities.push(zeekConnIdentity(row, zeekTsvSourceLine(row), identify));
  });
  return { indexes, identities };
}

export async function planZeekConnRecords(
  ctx: ImportContext,
  caseId: string,
  idPrefix: string,
  records: readonly Row[],
  filename: string,
): Promise<ZeekConnPlan> {
  const conn = connIdentities(records, filename);
  const plan = await planCloudRecords(ctx, caseId, logGroupPrefix(idPrefix), () => conn.identities);
  const verdicts = plan.gate?.verdicts;
  if (!verdicts) return { plan, hasConn: conn.indexes.length > 0 };
  const connGate = new Map<number, ConnVerdict>(
    conn.indexes.map((recordIndex, k) => [
      recordIndex,
      { identity: conn.identities[k], verdict: verdicts[k] },
    ]),
  );
  return { plan, connGate, hasConn: conn.indexes.length > 0 };
}
