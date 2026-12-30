// The ORDER BY expression of each column (#4389), built here from the column definitions only and
// handed to the SQLite worker as constants. Request text selects an id; it never reaches the SQL.
import { FLAT_FIRST, LEGACY_DERIVATION, TIMELINE_COLUMNS, type TimelineColumn } from "./timelineColumns.js";

const json = (path: string): string => `json_extract(e.payload,'$.${path}')`;
const jsonPath = (path: string): string =>
  path
    .split(".")
    .map((k) => (/^\d+$/.test(k) ? `[${k}]` : `.${k}`))
    .join("");
const flatValue = (path: string): string => `nullif(json_extract(e.payload,'$${jsonPath(path)}'),'')`;

// The reader's per-field legacy rule (timelineColumns.ts fromEnvelope), with the compact form's
// defaults block expanded: an absent origin or derivation takes the default.
function envelopeValue(path: string): string {
  const entry = `canonical.fieldProvenance."${path}"`;
  const fallback = "canonical.fieldProvenanceDefaults";
  const derivation =
    `CASE WHEN json_type(e.payload,'$.${entry}') IS NOT NULL THEN coalesce(${json(`${entry}.derivation`)},` +
    `CASE WHEN coalesce(${json(`${entry}.origin`)},${json(`${fallback}.origin`)})='derived' ` +
    `THEN ${json(`${fallback}.derivation`)} END) END`;
  const guard = path === "actor.name" ? `${json("canonical.actor.kind")} IS NOT 'account' OR ` : "";
  return (
    `CASE WHEN ${guard}coalesce(${derivation},'') LIKE '${LEGACY_DERIVATION}%' THEN NULL ` +
    `ELSE nullif(${json(`canonical.${path}`)},'') END`
  );
}

function rawValue(column: TimelineColumn): string {
  const envelope = column.envelope.map(envelopeValue);
  const flat = column.flat.map(flatValue);
  const parts = FLAT_FIRST.has(column.id) ? [...flat, ...envelope] : [...envelope, ...flat];
  return parts.length > 1 ? `coalesce(${parts.join(",")})` : parts[0];
}

const SEVERITY_SQL =
  "CASE json_extract(e.payload,'$.severity') WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 " +
  "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END";

function sortKey(column: TimelineColumn): string {
  if (column.id === "severity") return SEVERITY_SQL;
  if (column.id === "host") return "lower(nullif(e.host,''))";
  if (column.id === "origin") return "lower(nullif(e.source,''))";
  const value = rawValue(column);
  if (column.type === "number") return `CAST(${value} AS INTEGER)`;
  if (column.type === "ip") return `tlc_ipkey(${value})`;
  // An empty list is a blank cell.
  return `lower(nullif(${value},'[]'))`;
}

/** Column id -> sort key. `time` is the index order and has no key. */
export const SUPER_SORT_KEYS: Readonly<Record<string, string>> = Object.fromEntries(
  TIMELINE_COLUMNS.filter((c) => c.id !== "time").map((c) => [c.id, sortKey(c)]),
);

/**
 * The store's time order, each half read from the time index (kind, timestamp_ms, row_id) in one
 * direction, so neither builds a temporary B-tree. Dated rows come first both ways.
 */
export const SUPER_TIME_ORDER = {
  asc: {
    dated: "e.timestamp_ms IS NOT NULL ORDER BY e.timestamp_ms, e.row_id",
    undated: "e.timestamp_ms IS NULL ORDER BY e.row_id",
  },
  desc: {
    dated: "e.timestamp_ms IS NOT NULL ORDER BY e.timestamp_ms DESC, e.row_id DESC",
    undated: "e.timestamp_ms IS NULL ORDER BY e.row_id DESC",
  },
} as const;
