// The named-location label at write time (#4054), for the paths that write super-timeline rows no
// settle will stamp first: the batched Velociraptor driver, the streamed cloud import, the small
// super-only Velociraptor imports and the Azure traffic over-cap groups (#4066). The row's
// address lives in its canonical envelope, which the store would otherwise derive on append.
// The label is not part of a row's identity (superBaseContentKey, caseSqliteWorkerSuperKey.ts), so a
// row written with it and one written without it are the same row to the store's dedup.
//
// Write only: nothing here reads the super-timeline (ARCHITECTURE.md → "The forensic /
// super-timeline boundary").

import { randomUUID } from "node:crypto";
import { getServerLogger } from "../logging/serverLogger.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { namedAddressCarrier } from "./namedLocationCarry.js";
import type { NamedLocationLedger } from "./namedLocations.js";
import type { ForensicEvent } from "./stateTypes.js";

/** The rows as the ledger says they should read; the same objects where no location applies. */
export function labelRowsForWrite(events: ForensicEvent[], ledger: NamedLocationLedger): ForensicEvent[] {
  if (!ledger.namedLocations?.length) return events;
  const label = namedAddressCarrier(ledger);
  return events.map((e) => {
    const upgraded = upgradeForensicEvent(e);
    const next = label(upgraded);
    return next === upgraded ? e : next;
  });
}

/**
 * The case's ledger for a write, or an empty one when it cannot be read: a derived label never fails
 * an import, and a row written without it is still the same row to the dedup.
 */
export async function readLabelLedger(
  store: { loadOverviewWithoutIocs(caseId: string): Promise<NamedLocationLedger> },
  caseId: string,
): Promise<NamedLocationLedger> {
  try {
    return await store.loadOverviewWithoutIocs(caseId);
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: named locations not read, rows written without their label — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
    return {};
  }
}

/** A parsed row's network fields, for a mapping that copies a fixed field list (#4066). */
export function networkFields(
  e: Pick<ForensicEvent, "srcIp" | "dstIp" | "port" | "canonical">,
): Pick<ForensicEvent, "srcIp" | "dstIp" | "port" | "canonical"> {
  return {
    ...(e.srcIp ? { srcIp: e.srcIp } : {}),
    ...(e.dstIp ? { dstIp: e.dstIp } : {}),
    ...(e.port ? { port: e.port } : {}),
    ...(e.canonical ? { canonical: e.canonical } : {}),
  };
}

/**
 * One direct append's rows (#4066): stamped as one import, so a later change to the named locations
 * relabels them (importSettleRelabelSuper.ts), and labelled from what the case knows now.
 */
export async function stampAndLabelForWrite(
  events: ForensicEvent[],
  store: Parameters<typeof readLabelLedger>[0] | undefined,
  caseId: string,
  importedAt: string,
): Promise<ForensicEvent[]> {
  const importBatchId = randomUUID();
  const stamped = events.map((e) => ({ ...e, importedAt, importBatchId }));
  return store ? labelRowsForWrite(stamped, await readLabelLedger(store, caseId)) : stamped;
}
