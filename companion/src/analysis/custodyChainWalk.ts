import { createHash } from "node:crypto";
import type { CustodyChainBreak, CustodyChainHead } from "./custody.js";

// The pure chain walk behind CustodyStore.verifyChain / snapshot / chainHead: hashing stored lines,
// checking the pinned head, and finding breaks. Moved out of custody.ts verbatim when that file
// reached its size ledger (#3182); no behaviour changed.

/** The two fields of a stored custody line the walk reads. */
interface ChainLine {
  seq?: unknown;
  prevHash?: unknown;
}

export function isChainHead(value: unknown): value is CustodyChainHead {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    Number.isInteger(v.records) &&
    (v.records as number) >= 0 &&
    (v.headSeq === null || typeof v.headSeq === "number") &&
    typeof v.headHash === "string"
  );
}

/**
 * Compare the log against the head pinned at the last append (#2150). Only a REGRESSION is a break:
 * a log AHEAD of its pin is what a crash between the append and the pin write leaves, and is benign.
 * A missing pin is a case recorded before pinning existed — it gets one on its next append. A pin
 * that is present but unreadable is reported (line 0), never treated as clean.
 */
export function headRegression(pin: unknown, lines: readonly string[]): CustodyChainBreak | null {
  if (pin === undefined) return null;
  if (!isChainHead(pin)) return { line: 0, seq: null, reason: "head-regression" };
  if (pin.records === 0) return null;
  const atHead = lines[pin.records - 1];
  if (atHead !== undefined && hashLine(atHead) === pin.headHash) return null;
  return { line: pin.records, seq: pin.headSeq, reason: "head-regression" };
}

/** Hash of one stored line, exactly as it sits in the file — the unit the chain links together. */
export function hashLine(line: string): string {
  return createHash("sha256").update(line, "utf8").digest("hex");
}

/** Where the stored lines end — see CustodyStore.chainHead. */
export function headFromLines(lines: readonly string[]): CustodyChainHead {
  if (lines.length === 0) return { records: 0, headSeq: null, headHash: "" };
  let headSeq: number | null = null;
  try {
    const tail = JSON.parse(lines[lines.length - 1]) as ChainLine;
    if (typeof tail.seq === "number") headSeq = tail.seq;
  } catch {
    // a malformed tail still has a hash, which is what the chain actually links
  }
  return { records: lines.length, headSeq, headHash: hashLine(lines[lines.length - 1]) };
}

/** The chain walk of CustodyStore.verifyChain over lines already read, plus the pin check. */
export function breaksFromLines(pin: unknown, lines: readonly string[]): CustodyChainBreak[] {
  const breaks: CustodyChainBreak[] = [];
  let lastSeq: number | null = null;

  for (let i = 0; i < lines.length; i++) {
    let stored: ChainLine;
    try {
      stored = JSON.parse(lines[i]) as ChainLine;
    } catch {
      // NOT load()'s tolerance. load() skips a bad line because a reader wants the records it can
      // still show; this walk exists to answer "was the log altered", and a line that is present
      // and unreadable is exactly that. Skipping it let a corrupted tail report "chain intact".
      // Recorded and then skipped, so one bad line does not blind the walk to breaks after it —
      // lastSeq is left alone so the next record still compares against the last GOOD seq.
      breaks.push({ line: i + 1, seq: null, reason: "unparseable" });
      continue;
    }
    const seq = typeof stored.seq === "number" ? stored.seq : null;

    if (typeof stored.prevHash === "string") {
      const expected = i === 0 ? "" : hashLine(lines[i - 1]);
      if (stored.prevHash !== expected) breaks.push({ line: i + 1, seq, reason: "prev-hash-mismatch" });
    }
    if (seq !== null && lastSeq !== null && seq <= lastSeq) {
      breaks.push({ line: i + 1, seq, reason: "seq-out-of-order" });
    }
    if (seq !== null) lastSeq = seq;
  }
  const regression = headRegression(pin, lines);
  return regression ? [...breaks, regression] : breaks;
}
