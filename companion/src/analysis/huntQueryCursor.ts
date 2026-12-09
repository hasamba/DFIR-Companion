import { createHash } from "node:crypto";
import type { HuntDataset, HuntParameters, ParsedHuntQuery } from "./huntQueryTypes.js";

export interface HuntCursorState {
  version: 1;
  fingerprint: string;
  sourceCursor: number | null;
  skip: number;
  anchorTime: string;
}

export class HuntCursorError extends Error {
  constructor() {
    super("cursor is invalid or belongs to a different query");
  }
}

function stableParameters(parameters: HuntParameters): string {
  return JSON.stringify(
    Object.fromEntries(Object.entries(parameters).sort(([left], [right]) => left.localeCompare(right))),
  );
}

// #3470: bump when the index pushdown can return a different candidate set for the same query, so a
// cursor issued before the change is refused instead of resuming at a shifted offset.
const HUNT_PUSHDOWN_VERSION = 3; // 3: #3460 ioc= adds the rows case IOCs were extracted from

export function huntCursorFingerprint(
  parsed: ParsedHuntQuery,
  dataset: HuntDataset,
  parameters: HuntParameters,
): string {
  return createHash("sha256")
    .update(`${dataset}\n${parsed.text}\n${stableParameters(parameters)}\n${HUNT_PUSHDOWN_VERSION}`)
    .digest("base64url")
    .slice(0, 22);
}

export function encodeHuntCursor(cursor: HuntCursorState): string {
  return Buffer.from(JSON.stringify(cursor)).toString("base64url");
}

export function decodeHuntCursor(raw: string, expectedFingerprint: string): HuntCursorState {
  try {
    const value = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as Partial<HuntCursorState>;
    if (
      value.version !== 1 ||
      value.fingerprint !== expectedFingerprint ||
      (value.sourceCursor !== null && !Number.isSafeInteger(value.sourceCursor)) ||
      !Number.isSafeInteger(value.skip) ||
      (value.skip ?? -1) < 0 ||
      typeof value.anchorTime !== "string" ||
      !Number.isFinite(Date.parse(value.anchorTime))
    ) {
      throw new HuntCursorError();
    }
    return value as HuntCursorState;
  } catch {
    throw new HuntCursorError();
  }
}
