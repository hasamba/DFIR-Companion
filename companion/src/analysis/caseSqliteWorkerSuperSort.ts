// The super-timeline's column sort (#4389). Spliced into caseSqliteWorker.ts's WORKER_SOURCE before
// SUPER_QUERY_WORKER_SOURCE, which calls superSortedPayloads. Backtick-free below the String.raw.
import { SUPER_SORT_KEYS } from "./timelineColumnSql.js";

export const SUPER_SORT_WORKER_SOURCE =
  "const SUPER_SORT_KEYS = " +
  JSON.stringify(SUPER_SORT_KEYS) +
  ";\n" +
  String.raw`
// Numeric order for IPv4; any other address text sorts after, as text.
function superIpKey(value) {
  if (value === null || value === undefined || value === "") return null;
  const text = String(value);
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  return m ? "4" + m.slice(1).map((o) => o.padStart(3, "0")).join("") : "6" + text.toLowerCase();
}

// null = the store's own time order (no sort asked, time ascending, or an unknown column).
function superSortOf(sort) {
  if (!sort || typeof sort.column !== "string") return null;
  const dir = sort.dir === "desc" ? "DESC" : "ASC";
  if (sort.column === "time") return dir === "DESC" ? { key: null, dir } : null;
  return Object.hasOwn(SUPER_SORT_KEYS, sort.column) ? { key: SUPER_SORT_KEYS[sort.column], dir } : null;
}

// One page in column order: blank cells last in both directions, ties in time order. Only the
// page's own payloads are read back.
function superSortedPayloads(db, filterSql, params, sort, limit, offset) {
  db.function("tlc_ipkey", { deterministic: true }, superIpKey);
  const order = sort.key === null
    ? "e.timestamp_ms IS NULL, e.timestamp_ms DESC, e.row_id DESC"
    : "k IS NULL, k " + sort.dir + ", e.timestamp_ms IS NULL, e.timestamp_ms, e.row_id";
  const ids = db.prepare(
    "SELECT e.row_id AS id" + (sort.key === null ? "" : ", " + sort.key + " AS k") +
    " FROM entities e WHERE " + filterSql + " ORDER BY " + order + " LIMIT ? OFFSET ?"
  ).all(...params, limit, offset).map((row) => Number(row.id));
  const payloads = new Map(db.prepare(
    "SELECT row_id, payload FROM entities WHERE row_id IN (SELECT value FROM json_each(?))"
  ).all(JSON.stringify(ids)).map((row) => [Number(row.row_id), row.payload]));
  return ids.map((id) => payloads.get(id));
}
`;
