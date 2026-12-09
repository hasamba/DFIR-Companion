// The Hunt Workbench host/source half of the case SQLite value index (#3470). Spliced into
// caseSqliteWorker.ts's WORKER_SOURCE as plain text, so everything here runs inside the worker thread
// with that file's helpers in scope (openDatabase, withTransaction, existsSync, the #3456 iocText
// helpers). Keep it backtick-free: the fragment is a String.raw template.
//
// WHY. The entities.host / entities.source columns hold ONE value each (the asset; the artifact name
// or the first source), and other features read them with that meaning (the host-duplicate check,
// cloud member lookups). The Hunt evaluator (huntQueryFields.ts) reads more: host.name falls back to
// the canonical target when it is a host, and event.source matches the artifact name or ANY source.
// A pushdown on the columns therefore dropped rows the query matches, silently. These entries hold
// exactly what the evaluator reads, under the names huntHost / huntSource, the way techniques are.
//
// KEEP IN STEP with the host.name / event.source readers in huntQueryFields.ts, and bump
// EVENT_HUNT_FIELDS_VERSION when either changes: a lower stored version rebuilds these entries on the
// next host/source hunt. An index value may be a superset of the evaluator's (the evaluator still
// verifies every row); it must never be a subset.

export const EVENT_HUNT_FIELDS_VERSION = 1;

/** The store-query fields a Hunt `host.name=` / `event.source=` seeds (evaluator semantics). */
export interface HuntFieldFilters {
  huntHost?: string;
  huntSource?: string;
}

/** The host/source filters of a store query, as the worker message carries them. */
export function entityFieldFilters(query: { host?: string; source?: string } & HuntFieldFilters): {
  host?: string;
  source?: string;
  huntHost?: string;
  huntSource?: string;
} {
  return { host: query.host, source: query.source, huntHost: query.huntHost, huntSource: query.huntSource };
}

export const HUNT_FIELDS_WORKER_SOURCE = String.raw`
const EVENT_HUNT_FIELDS_VERSION = ${EVENT_HUNT_FIELDS_VERSION};
const EVENT_HUNT_FIELD_KINDS = ["forensicTimeline", "superTimeline"];
const HUNT_FIELD_NAMES = ["huntHost", "huntSource"];

// The evaluator compares keyword values as String(value); a non-string scalar still matches.
function huntFieldScalar(value) {
  if (typeof value === "string") return value || null;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
}

// huntQueryFields.ts host.name: asset ?? (canonical target name when the target is a host).
// event.source: the artifact name and every source.
function eventHuntFieldValues(entity) {
  const out = [];
  if (!entity || typeof entity !== "object") return out;
  const target = entity.canonical && typeof entity.canonical === "object" ? entity.canonical.target : null;
  const host = entity.asset != null
    ? entity.asset
    : target && typeof target === "object" && target.kind === "host" ? target.name : null;
  const hostValue = huntFieldScalar(host);
  if (hostValue) out.push(["huntHost", hostValue]);
  const sources = new Set();
  for (const value of [entity.artifactName, ...(Array.isArray(entity.sources) ? entity.sources : [])]) {
    const text = huntFieldScalar(value);
    if (text) sources.add(text);
  }
  for (const value of sources) out.push(["huntSource", value]);
  return out;
}

function readEventHuntFieldsVersion(db) {
  const row = db.prepare("SELECT value FROM storage_meta WHERE key='event_hunt_fields_version'").get();
  return row ? Number(row.value) : null;
}

function eventHuntFieldsIsCurrent(db) {
  const version = readEventHuntFieldsVersion(db);
  return version !== null && version >= EVENT_HUNT_FIELDS_VERSION;
}

function stampEventHuntFieldsVersion(db) {
  db.prepare(
    "INSERT INTO storage_meta(key, value) VALUES('event_hunt_fields_version', ?) " +
    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
  ).run(String(EVENT_HUNT_FIELDS_VERSION));
}

// A brand-new database has nothing to index, so it is current from its first open.
function stampEventHuntFieldsOnNewDatabase(db) {
  if (readEventHuntFieldsVersion(db) !== null) return;
  if (db.prepare("SELECT 1 AS x FROM entities LIMIT 1").get()) return;
  stampEventHuntFieldsVersion(db);
}

// The WRITER op: rebuild the hunt-field entries for a database indexed before they existed (or by
// older rules). One transaction with the stamp, re-checked inside, so two cold hunts build once.
function ensureEventHuntFields(dbPath) {
  if (!existsSync(dbPath)) return false;
  const db = openDatabase(dbPath);
  try {
    if (eventHuntFieldsIsCurrent(db)) return false;
    return withTransaction(db, () => {
      if (eventHuntFieldsIsCurrent(db)) return false;
      db.prepare("DELETE FROM entity_values WHERE name IN ('huntHost', 'huntSource')").run();
      const insert = db.prepare(
        "INSERT OR IGNORE INTO entity_values (row_id, name, value, kind, host, ordinal) VALUES (?, ?, ?, ?, ?, ?)"
      );
      const rows = db.prepare(
        "SELECT row_id, kind, host, ordinal, payload FROM entities " +
        "WHERE kind IN (SELECT value FROM json_each(?)) ORDER BY row_id"
      ).iterate(JSON.stringify(EVENT_HUNT_FIELD_KINDS));
      for (const row of rows) {
        for (const [name, value] of eventHuntFieldValues(JSON.parse(row.payload))) {
          insert.run(row.row_id, name, value, row.kind, row.host, row.ordinal);
        }
      }
      stampEventHuntFieldsVersion(db);
      return true;
    });
  } finally {
    db.close();
  }
}

// The READ op the Hunt Workbench asks before its timed scan (#2131: a writer op on every hunt would
// move the case write sequence).
function eventHuntFieldsState(dbPath) {
  if (!existsSync(dbPath)) return { current: true };
  const db = openDatabase(dbPath);
  try { return { current: eventHuntFieldsIsCurrent(db) }; } finally { db.close(); }
}

function huntFieldFiltersOf(kind, query) {
  if (!query || !EVENT_HUNT_FIELD_KINDS.includes(kind)) return [];
  const out = [];
  if (typeof query.huntHost === "string" && query.huntHost) out.push(["huntHost", query.huntHost]);
  if (typeof query.huntSource === "string" && query.huntSource) out.push(["huntSource", query.huntSource]);
  return out;
}

// The lazily built indexes this read needs that are missing or stale: the writer builds exactly
// these (caseSqliteWorkerPool.requestBuildingIndex), then the read runs again.
function staleQueryIndexes(db, kind, query) {
  const ops = [];
  if (wantsIocText(kind, query) && !eventIocTextIsCurrent(db)) ops.push("ensureEventIocText");
  if (huntFieldFiltersOf(kind, query).length && !eventHuntFieldsIsCurrent(db)) ops.push("ensureEventHuntFields");
  return ops;
}

// With no indicator/technique index driving the page, the first hunt field drives it (ordered by
// the value index); every other one is checked per row through the (row_id, name, value) key.
function planHuntFieldQuery(kind, query) {
  const filters = huntFieldFiltersOf(kind, query);
  if (!filters.length) return query;
  const planned = Object.assign({}, query, { huntHost: undefined, huntSource: undefined });
  const hasIndex = typeof query.indexName === "string" && typeof query.indexValue === "string";
  if (!hasIndex) {
    const [name, value] = filters.shift();
    planned.indexName = name;
    planned.indexValue = value;
  }
  planned.huntExists = filters;
  return planned;
}

// True when a per-row hunt-field filter was added (it reads the entity row, so counts join it).
function addHuntFieldFilters(query, where, params) {
  const filters = (query && Array.isArray(query.huntExists)) ? query.huntExists : [];
  for (const [name, value] of filters) {
    if (!HUNT_FIELD_NAMES.includes(name)) continue;
    where.push(
      "EXISTS (SELECT 1 FROM entity_values hunt_value WHERE hunt_value.row_id=entities.row_id " +
      "AND hunt_value.name=? AND hunt_value.value=?)"
    );
    params.push(name, value);
  }
  return filters.length > 0;
}
`;
