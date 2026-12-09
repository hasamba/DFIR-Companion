// The text-indicator half of the case SQLite `ioc` index (#3456). Spliced into caseSqliteWorker.ts's
// WORKER_SOURCE as plain text, so everything here runs inside the worker thread with that file's
// helpers in scope (openDatabase, withTransaction, existsSync, indexValues). Keep it backtick-free:
// the fragment is a String.raw template.
//
// WHAT IT INDEXES. The hashes, IPv4 addresses and domains a timeline row names in its description or
// message, under the index name `iocText` — never a value the row already carries under `ioc` (a
// structured srcIp/sha256/...), so a Hunt Workbench `ioc=` that reads both names can never return a
// row twice. They are kept apart from `ioc` so `source.ip=` / `file.sha256=` keep their tight
// structured candidates, and so a rule change can drop and rebuild the text half alone.
//
// WHY A MIRROR. The worker cannot import TypeScript, so textIocValuesOf below repeats the CONTROL
// FLOW of textIndicatorValues.ts (the rules the IOC list's text scraper uses). Every pattern and list
// is interpolated from the TypeScript modules, and tests/analysis/textIndicatorValues.test.ts runs
// this fragment against the TypeScript function over a corpus. Bump EVENT_IOC_TEXT_VERSION whenever
// either side changes: a lower stored version rebuilds the text half on the next `ioc=` hunt.
import { VERSION_LOOKBEHIND, VERSION_PREFIX_RE } from "./ipHygiene.js";
import { IPV4_DOTTED_QUAD_RE, TEXT_HASH_RE, TEXT_IPV4_RE } from "./textIndicatorValues.js";
import {
  KNOWN_TLDS,
  NS_CHILDREN,
  NS_ROOTS,
  TEXT_CODE_PROPERTY_SUFFIX_RE,
  TEXT_DOMAIN_RE,
  TEXT_DOMAIN_SKIP_RE,
  TEXT_FILE_EXT_RE,
} from "./textDomains.js";

export const EVENT_IOC_TEXT_VERSION = 1;
// The queryEntities index name for a Hunt `ioc=` read: both halves, merged (wantsIocText below).
const IOC_WITH_TEXT = "ioc+text";

/** The value index a store query reads: ioc (structured), ioc+text (Hunt `ioc=`), or technique. */
export function entityIndexName(query: {
  ioc?: string;
  iocIncludesText?: boolean;
  technique?: string;
}): string | undefined {
  if (query.ioc) return query.iocIncludesText ? IOC_WITH_TEXT : "ioc";
  return query.technique ? "technique" : undefined;
}

/** #3460: the event ids case IOCs with exactly the bound value (or alias) were extracted from. */
export const IOC_LINKED_IDS_SQL =
  "SELECT j.value FROM entity_values v JOIN entities i ON i.row_id=v.row_id, " +
  "json_each(i.payload, '$.extractedFrom') j " +
  "WHERE v.name='ioc' AND v.kind='iocs' AND v.value=? " +
  "AND json_type(i.payload, '$.extractedFrom')='array' AND j.type='text'";

export const TEXT_IOC_WORKER_SOURCE = String.raw`
const EVENT_IOC_TEXT_VERSION = ${EVENT_IOC_TEXT_VERSION};
const EVENT_IOC_TEXT_KINDS = ["forensicTimeline", "superTimeline"];
const TEXT_IOC_HASH_RE = ${String(TEXT_HASH_RE)};
const TEXT_IOC_IPV4_RE = ${String(TEXT_IPV4_RE)};
const TEXT_IOC_QUAD_RE = ${String(IPV4_DOTTED_QUAD_RE)};
const TEXT_IOC_VERSION_PREFIX_RE = ${String(VERSION_PREFIX_RE)};
const TEXT_IOC_VERSION_LOOKBEHIND = ${VERSION_LOOKBEHIND};
const TEXT_IOC_DOMAIN_RE = ${String(TEXT_DOMAIN_RE)};
const TEXT_IOC_DOMAIN_SKIP_RE = ${String(TEXT_DOMAIN_SKIP_RE)};
const TEXT_IOC_FILE_EXT_RE = ${String(TEXT_FILE_EXT_RE)};
const TEXT_IOC_CODE_PROPERTY_RE = ${String(TEXT_CODE_PROPERTY_SUFFIX_RE)};
const TEXT_IOC_TLDS = new Set(${JSON.stringify([...KNOWN_TLDS])});
const TEXT_IOC_NS_ROOTS = new Set(${JSON.stringify([...NS_ROOTS])});
const TEXT_IOC_NS_CHILDREN = new Set(${JSON.stringify([...NS_CHILDREN])});

// ipHygiene.looksLikeVersionString
function textIocIsVersionTail(text, index) {
  const at = Math.max(0, index);
  return TEXT_IOC_VERSION_PREFIX_RE.test(text.slice(Math.max(0, at - TEXT_IOC_VERSION_LOOKBEHIND), at).toLowerCase());
}

// textIndicatorValues.textIpv4Values: octet-valid, not loopback (127/8) or 0.0.0.0
function textIocIpv4(text, out) {
  for (const match of text.matchAll(TEXT_IOC_IPV4_RE)) {
    const value = match[0];
    if (textIocIsVersionTail(text, match.index || 0) || !TEXT_IOC_QUAD_RE.test(value)) continue;
    const octets = value.split(".").map(Number);
    if (octets[0] === 127 || octets.every((octet) => octet === 0)) continue;
    out.push(value);
  }
}

// textDomains.extractDomains
function textIocDomains(text, out) {
  for (const match of text.matchAll(TEXT_IOC_DOMAIN_RE)) {
    const domain = match[0].toLowerCase();
    const start = match.index || 0;
    if ((text[start + match[0].length] || "") === "@") continue;
    if (text[start - 1] === "\\" && text[start - 2] !== "\\") continue;
    if (TEXT_IOC_DOMAIN_SKIP_RE.test(domain) || TEXT_IOC_FILE_EXT_RE.test(domain)) continue;
    const labels = domain.split(".");
    const tld = labels[labels.length - 1] || "";
    if (!(tld.length === 2 || TEXT_IOC_TLDS.has(tld))) continue;
    if (labels.length === 2 && TEXT_IOC_NS_ROOTS.has(labels[0]) && TEXT_IOC_NS_CHILDREN.has(labels[1])) continue;
    if (TEXT_IOC_CODE_PROPERTY_RE.test(domain)) continue;
    if (domain.endsWith(".id") && (labels.length === 2 || TEXT_IOC_NS_ROOTS.has(labels[0]))) continue;
    out.push(domain);
  }
}

// textIndicatorValues.textIndicatorValues
function textIocValuesOf(text) {
  if (typeof text !== "string" || !text) return [];
  const out = (text.match(TEXT_IOC_HASH_RE) || []).map((value) => value.toLowerCase());
  textIocIpv4(text, out);
  textIocDomains(text, out);
  return [...new Set(out)];
}

// The iocText entries of one timeline row: description and message, minus the structured values.
function eventTextIocValues(entity, structured) {
  const values = new Set();
  for (const field of ["description", "message"]) {
    for (const value of textIocValuesOf(entity && entity[field])) {
      if (!structured.has(value)) values.add(value);
    }
  }
  return [...values];
}

function readEventIocTextVersion(db) {
  const row = db.prepare("SELECT value FROM storage_meta WHERE key='event_ioc_text_version'").get();
  return row ? Number(row.value) : null;
}

// Both lanes use this one predicate, so a NaN (malformed) stamp rebuilds on the writer exactly when
// the reader asks for it.
function eventIocTextIsCurrent(db) {
  const version = readEventIocTextVersion(db);
  return version !== null && version >= EVENT_IOC_TEXT_VERSION;
}

function stampEventIocTextVersion(db) {
  db.prepare(
    "INSERT INTO storage_meta(key, value) VALUES('event_ioc_text_version', ?) " +
    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
  ).run(String(EVENT_IOC_TEXT_VERSION));
}

// A brand-new database has nothing to index, so it is current from its first open.
function stampEventIocTextOnNewDatabase(db) {
  if (readEventIocTextVersion(db) !== null) return;
  if (db.prepare("SELECT 1 AS x FROM entities LIMIT 1").get()) return;
  stampEventIocTextVersion(db);
}

// The WRITER op: rebuild the text half for a database indexed before it existed (or by older rules).
// One transaction, so an interrupted build leaves the old stamp and the next hunt retries. The stamp
// is re-read inside it, so two cold hunts queued behind each other build once.
function ensureEventIocText(dbPath) {
  if (!existsSync(dbPath)) return false;
  const db = openDatabase(dbPath);
  try {
    if (eventIocTextIsCurrent(db)) return false;
    return withTransaction(db, () => {
      if (eventIocTextIsCurrent(db)) return false;
      db.prepare("DELETE FROM entity_values WHERE name='iocText'").run();
      const insert = db.prepare(
        "INSERT OR IGNORE INTO entity_values (row_id, name, value, kind, host, ordinal) VALUES (?, 'iocText', ?, ?, ?, ?)"
      );
      const rows = db.prepare(
        "SELECT row_id, kind, host, ordinal, payload FROM entities " +
        "WHERE kind IN (SELECT value FROM json_each(?)) ORDER BY row_id"
      ).iterate(JSON.stringify(EVENT_IOC_TEXT_KINDS));
      for (const row of rows) {
        for (const [name, value] of indexValues(row.kind, JSON.parse(row.payload))) {
          if (name === "iocText") insert.run(row.row_id, value, row.kind, row.host, row.ordinal);
        }
      }
      stampEventIocTextVersion(db);
      return true;
    });
  } finally {
    db.close();
  }
}

// The READ op the Hunt Workbench asks before its timed scan (#2131: a writer op on every hunt would
// move the case write sequence).
function eventIocTextState(dbPath) {
  if (!existsSync(dbPath)) return { current: true };
  const db = openDatabase(dbPath);
  try { return { current: eventIocTextIsCurrent(db) }; } finally { db.close(); }
}

function wantsIocText(kind, query) {
  return !!(query && query.indexName === ${JSON.stringify(IOC_WITH_TEXT)} && EVENT_IOC_TEXT_KINDS.includes(kind));
}

// #3460: the events a case IOC records it was extracted from (its importer-set extractedFrom ids),
// for an IOC whose value or analyst-merged alias is exactly the queried value. Read from the IOC
// payload, so nothing has to be backfilled and an unbounded link list is never copied into the
// value index. The IOC is found through the 'ioc' value index, the events through entities_id_idx —
// the same plain entity_id equality the #1452 provenance resolver uses. A Hunt resolves this ONCE
// (iocLinkedIds) and then pages the linked rows by ordinal (iocLinkedPage), so a noisy IP linked to
// many events costs one expansion per hunt, not one per page.
const IOC_LINKED_IDS_SQL = ${JSON.stringify(IOC_LINKED_IDS_SQL)};

// The READ op: per queried value, the linked event ids, and (for a timeline kind) the ordinals of
// the rows of that kind those ids name, ascending.
function iocLinkedIds(dbPath, values, kind) {
  const out = { ids: {}, ordinals: {} };
  if (!existsSync(dbPath) || !Array.isArray(values)) return out;
  const db = openDatabase(dbPath);
  try {
    const select = db.prepare(IOC_LINKED_IDS_SQL);
    const ordinals = EVENT_IOC_TEXT_KINDS.includes(kind)
      ? db.prepare(
          "SELECT ordinal FROM entities INDEXED BY entities_id_idx WHERE kind=? AND entity_id IN (" +
          IOC_LINKED_IDS_SQL + ") ORDER BY ordinal"
        )
      : null;
    for (const value of new Set(values.filter((v) => typeof v === "string" && v))) {
      out.ids[value] = [...new Set(select.all(value).map((row) => row.value))];
      if (ordinals) out.ordinals[value] = ordinals.all(kind, value).map((row) => Number(row.ordinal));
    }
    return out;
  } finally {
    db.close();
  }
}

// queryEntityPage hook: keep only the named ordinals (looked up through UNIQUE(kind, ordinal)).
function addIocLinkedFilter(query, where, params) {
  if (!(query && Array.isArray(query.linkedOrdinals))) return;
  where.push("entities.ordinal IN (SELECT value FROM json_each(?))");
  params.push(JSON.stringify(query.linkedOrdinals.filter((n) => Number.isFinite(n))));
}

// The READ op: one page of linked rows by ordinal, with the hunt's host/time/... filters applied.
function iocLinkedPage(dbPath, kind, query) {
  const ordinals = Array.isArray(query.linkedOrdinals) ? query.linkedOrdinals : [];
  if (!existsSync(dbPath) || !ordinals.length || !EVENT_IOC_TEXT_KINDS.includes(kind)) {
    return { entities: [], ordinals: [], nextCursor: null, total: -1 };
  }
  const db = openDatabase(dbPath);
  try {
    const buildOps = staleQueryIndexes(db, kind, query); // #3470: host.name / event.source entries
    if (buildOps.length) return { needsIndex: true, buildOps };
    // The linked ordinals drive the page; host.name / event.source are per-row checks (#3470).
    const page = Object.assign({}, query, {
      indexName: undefined, indexValue: undefined, includeTotal: false,
      huntHost: undefined, huntSource: undefined, huntExists: huntFieldFiltersOf(kind, query),
    });
    return queryEntityPage(db, kind, page);
  } finally {
    db.close();
  }
}

// An ioc= page over both index names: each half is already in ordinal order and capped at the page
// size, so merging them and cutting at the limit gives the page one index would have given.
function mergeIocTextPages(structuredPage, textPage, query) {
  const requested = query && Number.isFinite(query.limit) ? query.limit : 500;
  const limit = Math.max(0, Math.min(10000, Math.floor(requested)));
  const items = [];
  const seen = new Set();
  for (const page of [structuredPage, textPage]) {
    page.entities.forEach((entity, i) => {
      if (seen.has(page.ordinals[i])) return;
      seen.add(page.ordinals[i]);
      items.push({ entity, ordinal: page.ordinals[i] });
    });
  }
  items.sort((a, b) => a.ordinal - b.ordinal);
  const taken = items.slice(0, limit);
  const hasMore = items.length > limit || structuredPage.nextCursor !== null || textPage.nextCursor !== null;
  return {
    entities: taken.map((item) => item.entity),
    ordinals: taken.map((item) => item.ordinal),
    nextCursor: hasMore && taken.length ? taken[taken.length - 1].ordinal : null,
    total: structuredPage.total < 0 || textPage.total < 0 ? -1 : structuredPage.total + textPage.total,
  };
}
`;
