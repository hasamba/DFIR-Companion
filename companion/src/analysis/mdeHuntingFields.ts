import { getCI } from "./siemImport.js";

// Field readers shared by the Defender XDR advanced-hunting importer (#2097) and its per-table
// mappers for the tables that carry no ActionType (#3688). Kept apart so the table mappers and the
// importer do not import each other.

type Row = Record<string, unknown>;

export const MDE_HUNTING_SOURCE = "Microsoft Defender XDR (advanced hunting)";

// Log Analytics suffixes a column with its type when it re-exports AH data (AdditionalFields_string).
const TYPE_SUFFIXES = ["", "_string", "_long", "_datetime", "_dynamic", "_int", "_bool"] as const;

/** Read `name` or its Log-Analytics type-suffixed twin (`name_string`, `name_long`, …). */
export function readField(row: Row, name: string): unknown {
  for (const suffix of TYPE_SUFFIXES) {
    const v = getCI(row, name + suffix);
    if (v != null && v !== "") return v;
  }
  return undefined;
}

/**
 * Whether the row carries `name` (or its suffixed twin) as an own column, whatever its value — a
 * blank or null cell included. A shape test, unlike `readField`, which treats "" as absent (#3865).
 */
export function hasColumn(row: Row, name: string): boolean {
  const wanted = new Set(TYPE_SUFFIXES.map((suffix) => (name + suffix).toLowerCase()));
  return Object.keys(row).some((k) => wanted.has(k.toLowerCase()));
}

/**
 * A column as plain text. A Graph export writes a null dynamic column as `{}`, so an object reads
 * as empty, never as "[object Object]". An array of plain values reads as a comma-joined list.
 */
export function plainText(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map(plainText).filter(Boolean).join(", ");
  return "";
}

/** `name` (or its suffixed twin) as plain text; "" when absent, empty or a `{}` null. */
export function field(row: Row, name: string): string {
  return plainText(readField(row, name));
}

/** True when the row carries a non-empty `name` column (a `{}` null counts as absent). */
export function hasField(row: Row, name: string): boolean {
  return field(row, name) !== "";
}

/** Parse a JSON-array column that an export may ship as a string; [] when it is neither. */
export function jsonArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string" || !value.trim().startsWith("[")) return [];
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/** Adversary-controlled text shown inside a description: one line, brackets swapped so it cannot forge a "[…]" marker. */
export function shown(value: string, max: number): string {
  return value
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\[/g, "(")
    .replace(/\]/g, ")")
    .trim()
    .slice(0, max);
}
