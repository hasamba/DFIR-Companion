import { keyCsvRows, splitCsv, yaraRecords, type KeyedRecord } from "./toolOutputDeltaText.js";

/**
 * The delta half of the rule-update re-scan (#3175): given every output a tool already produced for
 * one file and the output it produces now (with fresher rules), return only the records the tool did
 * not report before, in the tool's own output format, so the delta goes through the SAME importer and
 * the same merge-all → tagger → demote seam as any import.
 *
 * Only tools whose output is deterministic for the same input are supported. Left out on purpose:
 * Suricata (eve `flow_id` is seeded randomly per run, so every line would look new), Snort (fast
 * alerts embed the rule revision and message, which an update rewrites), SO-CRATES (an asynchronous
 * HTTP service) and custom tools (their output format is unknown).
 *
 * The comparison is a MULTISET: a rule that fires twice where it fired once is one new occurrence.
 * `null` means the outputs could not be compared (unparseable JSON, a CSV with no column in common)
 * — the caller withholds that file's delta rather than importing everything as new.
 */

const RESCAN_TOOLS = new Set(["hayabusa", "chainsaw", "velociraptor_cli", "yara"]);

export function rescanSupported(toolId: string): boolean {
  return RESCAN_TOOLS.has(toolId);
}

export interface OutputDelta {
  /** The new records in the tool's format; "" when there are none. */
  text: string;
  newRecords: number;
  totalRecords: number;
}

function newOnly(before: readonly KeyedRecord[], after: readonly KeyedRecord[]): KeyedRecord[] {
  const seen = new Map<string, number>();
  for (const r of before) seen.set(r.key, (seen.get(r.key) ?? 0) + 1);
  return after.filter((r) => {
    const n = seen.get(r.key) ?? 0;
    if (n > 0) {
      seen.set(r.key, n - 1);
      return false;
    }
    return true;
  });
}

// ── JSON (Chainsaw, Velociraptor) ────────────────────────────────────────────────────────────────

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

/** A JSON array, or JSON lines; null when it is neither. */
function jsonRows(text: string): unknown[] | null {
  const t = text.trim();
  if (!t) return [];
  if (t.startsWith("[")) {
    try {
      const v = JSON.parse(t) as unknown;
      return Array.isArray(v) ? v : null;
    } catch {
      return null;
    }
  }
  const rows: unknown[] = [];
  for (const line of t.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      rows.push(JSON.parse(line));
    } catch {
      return null;
    }
  }
  return rows;
}

// A Chainsaw detection grouping several matched documents is one record per document, so a group that
// gains a document yields that document alone instead of re-importing the whole group.
function chainsawSplit(row: unknown): unknown[] {
  if (!row || typeof row !== "object" || Array.isArray(row)) return [row];
  const { documents, ...rest } = row as Record<string, unknown>;
  if (!Array.isArray(documents)) return [row];
  return documents.map((document) => ({ ...rest, document }));
}

function jsonDelta(kind: string, beforeTexts: readonly string[], afterText: string): OutputDelta | null {
  const explode = (rows: unknown[]): unknown[] => (kind === "chainsaw" ? rows.flatMap(chainsawSplit) : rows);
  const keyed = (rows: unknown[]): (KeyedRecord & { row: unknown })[] =>
    explode(rows).map((row) => ({ row, key: canonical(row), raw: "" }));
  const after = jsonRows(afterText);
  if (!after) return null;
  const before: KeyedRecord[] = [];
  for (const t of beforeTexts) {
    const rows = jsonRows(t);
    if (!rows) return null;
    before.push(...keyed(rows));
  }
  const all = keyed(after);
  const fresh = newOnly(before, all) as (KeyedRecord & { row: unknown })[];
  return {
    text: fresh.length ? JSON.stringify(fresh.map((r) => r.row)) : "",
    newRecords: fresh.length,
    totalRecords: all.length,
  };
}

// ── CSV (Hayabusa) ───────────────────────────────────────────────────────────────────────────────

function csvDelta(beforeTexts: readonly string[], afterText: string): OutputDelta | null {
  const after = splitCsv(afterText);
  if (!after) return { text: "", newRecords: 0, totalRecords: 0 };
  const befores = beforeTexts.map(splitCsv).filter((s): s is NonNullable<typeof s> => s !== null);
  const common = after.columns.filter((c) => c && befores.every((b) => b.columns.includes(c)));
  if (!common.length) return null;
  const fresh = newOnly(
    befores.flatMap((b) => keyCsvRows(b, common)),
    keyCsvRows(after, common),
  );
  return {
    text: fresh.length ? [after.header, ...fresh.map((r) => r.raw)].join("\n") : "",
    newRecords: fresh.length,
    totalRecords: after.rows.length,
  };
}

// ── YARA ─────────────────────────────────────────────────────────────────────────────────────────

function yaraDelta(beforeTexts: readonly string[], afterText: string): OutputDelta {
  const all = yaraRecords(afterText);
  const fresh = newOnly(beforeTexts.flatMap(yaraRecords), all);
  return { text: fresh.map((r) => r.raw).join("\n"), newRecords: fresh.length, totalRecords: all.length };
}

/** `importKind` is the tool's fixed importer kind (hayabusa | chainsaw | velociraptor | yara). */
export function outputDelta(
  importKind: string,
  beforeTexts: readonly string[],
  afterText: string,
): OutputDelta | null {
  switch (importKind) {
    case "hayabusa":
      return csvDelta(beforeTexts, afterText);
    case "yara":
      return yaraDelta(beforeTexts, afterText);
    case "chainsaw":
    case "velociraptor":
      return jsonDelta(importKind, beforeTexts, afterText);
    default:
      return null;
  }
}
