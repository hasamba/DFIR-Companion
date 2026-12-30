// The super-timeline's column sort (#4389). Spliced into caseSqliteWorker.ts's WORKER_SOURCE before
// SUPER_QUERY_WORKER_SOURCE, which calls superSortedPayloads. Backtick-free below the String.raw.
import { SUPER_SORT_KEYS, SUPER_TIME_ORDER } from "./timelineColumnSql.js";

export const SUPER_SORT_WORKER_SOURCE =
  "const SUPER_SORT_KEYS = " +
  JSON.stringify(SUPER_SORT_KEYS) +
  ";\nconst SUPER_TIME_ORDER = " +
  JSON.stringify(SUPER_TIME_ORDER) +
  ";\n" +
  String.raw`
// An IPv6 address as 32 hex digits, or null when the text is not one. Mirrored in
// public/js/dashboard-columns.js.
function superIpv6Hex(text) {
  let t = text.split("%")[0];
  if (!t.includes(":")) return null;
  const v4 = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(t);
  if (v4) {
    const o = v4[2].split(".").map(Number);
    if (o.some((n) => n > 255)) return null;
    t = v4[1] + (o[0] * 256 + o[1]).toString(16) + ":" + (o[2] * 256 + o[3]).toString(16);
  }
  const halves = t.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const gap = 8 - head.length - tail.length;
  if (halves.length === 2 ? gap < 1 : gap !== 0) return null;
  const groups = head.concat(new Array(gap).fill("0"), tail);
  return groups.every((g) => /^[0-9a-f]{1,4}$/.test(g)) ? groups.map((g) => g.padStart(4, "0")).join("") : null;
}

// Numeric order: IPv4 ("4"), then IPv6 ("6"), then any other text ("7"). Blank is null.
function superIpKey(value) {
  const text = value === null || value === undefined ? "" : String(value).trim().toLowerCase();
  if (!text) return null;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (m) return "4" + m.slice(1).map((o) => o.padStart(3, "0")).join("");
  const hex = superIpv6Hex(text);
  return hex === null ? "7" + text : "6" + hex;
}

// The store's content version (#1881): every insert, delete and rewrite of a row restamps it.
function superContentVersion(db) {
  const row = db.prepare("SELECT value FROM storage_meta WHERE key='super_version'").get();
  return row ? String(row.value) : "";
}

// A sorted page asked for a version the store no longer has: its offset would repeat or hide rows.
const superStaleAnswer = (version) =>
  ({ events: [], total: 0, origins: [], hosts: [], labelsAvailable: [], version, sortStale: true });

// null = the store's own time order (no sort asked, time ascending, or an unknown column). A null
// key = newest first, which the time index reads backwards.
function superSortOf(sort) {
  if (!sort || typeof sort.column !== "string") return null;
  const dir = sort.dir === "desc" ? "DESC" : "ASC";
  if (sort.column === "time") return dir === "DESC" ? { key: null, dir } : null;
  return Object.hasOwn(SUPER_SORT_KEYS, sort.column) ? { key: SUPER_SORT_KEYS[sort.column], dir } : null;
}

const SUPER_IP_KEYS_MAX = 100000;

// One page in column order: blank cells last in both directions, ties in time order. Only the
// page's own payloads are read back.
function superSortedPayloads(db, filterSql, params, sort, limit, offset) {
  // A case has far fewer addresses than rows, so each address is converted once per read.
  const keys = new Map();
  db.function("tlc_ipkey", { deterministic: true }, (value) => {
    let key = keys.get(value);
    if (key === undefined) {
      key = superIpKey(value);
      if (keys.size < SUPER_IP_KEYS_MAX) keys.set(value, key);
    }
    return key;
  });
  // NULLS LAST, not a separate "k IS NULL" term: that one evaluated the key twice for every row.
  const order = "k " + sort.dir + " NULLS LAST, e.timestamp_ms IS NULL, e.timestamp_ms, e.row_id";
  const ids = db.prepare(
    "SELECT e.row_id AS id, " + sort.key + " AS k" +
    " FROM entities e WHERE " + filterSql + " ORDER BY " + order + " LIMIT ? OFFSET ?"
  ).all(...params, limit, offset).map((row) => Number(row.id));
  const payloads = new Map(db.prepare(
    "SELECT row_id, payload FROM entities WHERE row_id IN (SELECT value FROM json_each(?))"
  ).all(JSON.stringify(ids)).map((row) => [Number(row.row_id), row.payload]));
  // A row evicted between the two reads has no payload.
  return ids.map((id) => payloads.get(id)).filter((payload) => payload !== undefined);
}
`;
