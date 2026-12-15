// #3503: the two answers of GET /cases/:id/ioc-provenance-chain, kept out of threatIntel.ts (size
// ledger), and (#3660) the failure answer of GET /cases/:id/ioc-provenance.
//
// - ?iocId=<id>: the one chain the analyst opened. The dashboard used to fetch every IOC's chain on
//   case open to show one of them on click; on a large case that was the slowest read of the open.
// - no iocId: every chain, for API callers, written one entry at a time. res.json built the whole
//   answer as ONE string first, and on a large case (44k IOCs, up to 25 extraction rows each with
//   its stored description) that string passes V8's maximum string length: JSON.stringify throws
//   "Invalid string length" after minutes of work, and the route answered 500.
import type { Response } from "express";
import { clientGone } from "../http/requestAbort.js";
import { answerServerBusy } from "../http/serverBusy.js";
import { IocGradedReadBusyError } from "../analysis/iocProvenanceGraded.js";
import type { IocProvenanceReads } from "../analysis/iocProvenanceRead.js";
import type { IocProvenanceChain } from "../analysis/iocProvenanceChain.js";

/** The longest IOC id the route accepts: ids are short generated strings. */
const MAX_IOC_ID_LENGTH = 512;

/** Answers the request when it names an IOC and returns true; false (nothing sent) without `iocId`. */
export async function sendOneIocChain(
  res: Response,
  reads: IocProvenanceReads,
  caseId: string,
  rawIocId: unknown,
): Promise<boolean> {
  if (rawIocId === undefined) return false;
  if (typeof rawIocId !== "string" || !rawIocId || rawIocId.length > MAX_IOC_ID_LENGTH) {
    res.status(400).json({ error: "iocId must be one non-empty IOC id" });
    return true;
  }
  const chain = await reads.chain(caseId, rawIocId);
  if (clientGone(res)) return true;
  if (chain) res.status(200).json(chain);
  else res.status(404).json({ error: `IOC ${rawIocId} not found in case ${caseId}` });
  return true;
}

/** Resolves when the socket can take more, or has closed; leaves no listener behind. */
function drainOrClose(res: Response): Promise<void> {
  return new Promise((resolve) => {
    const done = (): void => {
      res.off("drain", done);
      res.off("close", done);
      resolve();
    };
    res.on("drain", done);
    res.on("close", done);
  });
}

/** Writes `chains` as one JSON object, entry by entry, waiting for the socket when it is full. */
export async function sendAllIocChains(
  res: Response,
  chains: Record<string, IocProvenanceChain>,
): Promise<void> {
  res.status(200).type("application/json; charset=utf-8");
  let first = true;
  const write = async (chunk: string): Promise<boolean> => {
    if (res.destroyed) return false;
    if (!res.write(chunk)) await drainOrClose(res);
    return !res.destroyed;
  };
  try {
    if (!(await write("{"))) return;
    for (const [iocId, chain] of Object.entries(chains)) {
      if (!(await write(`${first ? "" : ","}${JSON.stringify(iocId)}:${JSON.stringify(chain)}`))) return;
      first = false;
    }
    res.end("}");
  } catch (err) {
    res.destroy(err as Error); // the status line is already sent: a cut answer, never a half-valid one
  }
}

/**
 * #3660: a provenance read that kept seeing the case change under its pages answers busy, which the
 * dashboard retries; any other failure is a 500 as before.
 */
export function sendProvenanceFailure(res: Response, err: unknown): void {
  if (clientGone(res)) return;
  if (err instanceof IocGradedReadBusyError) return answerServerBusy(res);
  res.status(500).json({ error: (err as Error).message });
}
