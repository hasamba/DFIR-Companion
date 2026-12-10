// #3528: the one-IOC provenance chain, picked inside the case SQLite worker.
//
// The chain panel shows an IOC's 25 earliest extraction events, the count of the rest, and the
// earliest and latest dated sighting. The one-IOC read used to fetch every candidate row of the
// value (iocCandidates, caseSqliteWorkerTerms.ts) and clone it to the main thread, where the chain
// builder kept 25 of them: for a value named by nearly every row that was ~400k rows and over a
// minute. This op runs the builder's exact matching rule here, over the same candidates in the
// same order, and returns only the rows the chain shows plus the count and the two times. The
// main thread assembles the chain from that slice with the builder's own projection
// (assembleIocChain, iocProvenanceChain.ts), so the answer is the builder's answer.
//
// THE MATCHING BELOW MUST MIRROR createIocProvenanceChainBuilder + finishChains for ONE IOC:
// - a structured hit: sha256/md5/srcIp/dstIp/path, trimmed and lowercased, equals the key;
// - a value hit: a structured hit, or one TOKEN_RE run of the description equals the key;
// - an id hit: the row's id is one of the IOC's extractedFrom ids; the LAST such row per id wins;
// - authoritative when any extractedFrom id resolved: the linked rows in extractedFrom order, then
//   the structured hits not already listed; otherwise the value hits; first occurrence per id;
// - stable sort by timestamp with localeCompare; the earliest/latest are the min/max (code-unit
//   order, as Array.prototype.sort) of every dated timestamp and endTimestamp.
// tests/analysis/iocChainRows.test.ts and iocProvenanceIndex.test.ts compare it with the builder.
//
// Spliced into caseSqliteWorker.ts's WORKER_SOURCE after TERMS_WORKER_SOURCE (it uses that
// fragment's termsPhraseForKey, compareSuperCandidates, ensureEventTerms and
// readEventTermsVersion). Keep it backtick-free: the fragment is a String.raw template.
export const IOC_CHAIN_WORKER_SOURCE = String.raw`
const IOC_CHAIN_TOKEN_RE = /[\w.@:/\\-]{3,}/g;
const IOC_CHAIN_STRUCTURED_FIELDS = ["sha256", "md5", "srcIp", "dstIp", "path"];
// Only the fields the matcher reads, extracted in SQL: parsing every candidate's whole payload
// (canonical envelope and all) was most of the cost on a value named by nearly every row.
const IOC_CHAIN_COLUMNS =
  "e.row_id AS row_id, e.kind AS kind, e.ordinal AS ordinal, e.timestamp_ms AS timestamp_ms, " +
  "json_extract(e.payload, '$.id', '$.timestamp', '$.endTimestamp', '$.description', " +
  "'$.sha256', '$.md5', '$.srcIp', '$.dstIp', '$.path') AS fields, " +
  // The array form reads an absent id and a JSON null id both as null; the builder keeps them apart.
  "json_type(e.payload, '$.id') AS id_type";

function iocChainLowerKey(raw) {
  return typeof raw === "string" && raw ? raw.trim().toLowerCase() : "";
}

// fields: [id, timestamp, endTimestamp, description, ...IOC_CHAIN_STRUCTURED_FIELDS]
function iocChainMatch(fields, key) {
  if (!key) return { structured: false, value: false };
  for (let i = 4; i < 4 + IOC_CHAIN_STRUCTURED_FIELDS.length; i++) {
    if (iocChainLowerKey(fields[i]) === key) return { structured: true, value: true };
  }
  const tokens = (fields[3] || "").match(IOC_CHAIN_TOKEN_RE);
  if (tokens) for (const token of tokens) if (token.trim().toLowerCase() === key) return { structured: false, value: true };
  return { structured: false, value: false };
}

// The candidates iocCandidateRowIds names (the key's FTS phrase, plus every row whose entity id is
// a link id), each read once. Keeps per row only what the selection needs: no description.
function iocChainCandidateHits(db, key, linkIds, idSet) {
  const kinds = JSON.stringify(EVENT_TERMS_KINDS);
  const seenRows = new Set();
  const hits = [];
  let candidates = 0;
  const take = (row) => {
    const rowId = Number(row.row_id);
    if (seenRows.has(rowId)) return;
    seenRows.add(rowId);
    candidates++;
    const fields = JSON.parse(row.fields);
    if (row.id_type === null) fields[0] = undefined; // the payload has no id at all
    const match = iocChainMatch(fields, key);
    const linked = idSet.has(fields[0]);
    if (!match.value && !linked) return;
    hits.push({
      row_id: rowId, kind: row.kind, ordinal: row.ordinal, timestamp_ms: row.timestamp_ms,
      id: fields[0], timestamp: fields[1], endTimestamp: fields[2],
      structured: match.structured, value: match.value, linked,
    });
  };
  const phrase = key ? termsPhraseForKey(key) : null;
  if (phrase) {
    const rows = db.prepare(
      "SELECT " + IOC_CHAIN_COLUMNS + " FROM event_terms JOIN entities e ON e.row_id = event_terms.rowid " +
      "WHERE event_terms MATCH ? AND e.kind IN (SELECT value FROM json_each(?))"
    ).iterate(phrase, kinds);
    for (const row of rows) take(row);
  }
  const sqlIds = linkIds.filter((id) => typeof id === "string" && id);
  if (sqlIds.length) {
    const rows = db.prepare(
      "SELECT " + IOC_CHAIN_COLUMNS + " FROM entities e WHERE e.kind IN (SELECT value FROM json_each(?)) " +
      "AND e.entity_id IN (SELECT value FROM json_each(?))"
    ).iterate(kinds, JSON.stringify(sqlIds));
    for (const row of rows) take(row);
  }
  return { hits, candidates };
}

// The builder's feed order: forensic rows by ordinal, then super rows in the streaming order.
function iocChainFeedOrder(hits) {
  const forensic = hits.filter((hit) => hit.kind === "forensicTimeline").sort((a, b) => Number(a.ordinal) - Number(b.ordinal));
  const superHits = hits.filter((hit) => hit.kind === "superTimeline").sort(compareSuperCandidates);
  return forensic.concat(superHits);
}

// Walks the hits in feed order: value and structured hits by first occurrence of their event id,
// the LAST row per link id (the builder's eventById).
function iocChainCollect(ordered) {
  const valueHits = [];
  const structuredHits = [];
  const valueSeen = new Set();
  const structuredSeen = new Set();
  const byId = new Map();
  for (const hit of ordered) {
    if (hit.value && !valueSeen.has(hit.id)) {
      valueSeen.add(hit.id);
      valueHits.push(hit);
    }
    if (hit.structured && !structuredSeen.has(hit.id)) {
      structuredSeen.add(hit.id);
      structuredHits.push(hit);
    }
    if (hit.linked) byId.set(hit.id, hit);
  }
  return { valueHits, structuredHits, byId };
}

function iocChainPayloads(db, rowIds) {
  const select = db.prepare("SELECT row_id, payload FROM entities WHERE row_id IN (SELECT value FROM json_each(?))");
  const byRow = new Map();
  for (const row of select.all(JSON.stringify(rowIds))) byRow.set(Number(row.row_id), row.payload);
  return rowIds.map((rowId) => byRow.get(rowId));
}

function iocChainSelect(collected, ids) {
  const linked = ids.filter((id) => collected.byId.has(id));
  if (linked.length === 0) return { hits: collected.valueHits, authoritative: false };
  const seen = new Set();
  const hits = [];
  for (const id of linked) {
    if (seen.has(id)) continue;
    seen.add(id);
    hits.push(collected.byId.get(id));
  }
  for (const hit of collected.structuredHits) {
    if (seen.has(hit.id)) continue;
    seen.add(hit.id);
    hits.push(hit);
  }
  return { hits, authoritative: true };
}

// The builder sorts every dated value with the default sort (string forms, stable) and takes the
// first and the last: so compare string forms, keep the ORIGINAL value, the first equal minimum and
// the last equal maximum.
function iocChainTimeBounds(hits) {
  let earliest;
  let latest;
  for (const hit of hits) {
    for (const t of [hit.timestamp, hit.endTimestamp === undefined || hit.endTimestamp === null ? "" : hit.endTimestamp]) {
      if (!t || !Number.isFinite(Date.parse(t))) continue;
      if (earliest === undefined || String(t) < String(earliest)) earliest = t;
      if (latest === undefined || String(t) >= String(latest)) latest = t;
    }
  }
  return { earliest, latest };
}

function queryIocChainRows(db, key, ids, limit) {
  // The builder matches every extractedFrom id as given, an empty one included; only the SQL id
  // lookup drops the ones no row can be fetched by (as iocCandidateRowIds does).
  const linkIds = [...new Set(ids || [])];
  const lowerKey = typeof key === "string" && key.length >= 3 ? key : "";
  // One read snapshot for the walk and the refetch; a savepoint, as the connection may already hold one.
  db.exec("SAVEPOINT ioc_chain_rows");
  try {
    const found = iocChainCandidateHits(db, lowerKey, linkIds, new Set(linkIds));
    const collected = iocChainCollect(iocChainFeedOrder(found.hits));
    const { hits, authoritative } = iocChainSelect(collected, linkIds);
    hits.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    const shown = hits.slice(0, Math.max(0, Number(limit) || 0));
    const events = iocChainPayloads(db, shown.map((hit) => hit.row_id)).map((payload) => JSON.parse(payload));
    return { events, total: hits.length, ...iocChainTimeBounds(hits), authoritative, candidates: found.candidates };
  } finally {
    db.exec("RELEASE ioc_chain_rows");
  }
}

const NO_IOC_CHAIN_ROWS = { events: [], total: 0, authoritative: false, candidates: 0 };

// The WRITER op: builds the term index when due, then queries (posted only after needsIndex).
function iocChainRows(dbPath, key, ids, limit) {
  if (!existsSync(dbPath)) return NO_IOC_CHAIN_ROWS;
  const db = openDatabase(dbPath);
  try {
    ensureEventTerms(db);
    return queryIocChainRows(db, key, ids, limit);
  } finally {
    db.close();
  }
}

// The READ op, same handshake as iocCandidatesRead (#2131): needsIndex when the index is absent or
// stale. THIS PREDICATE MUST MIRROR THE EARLY RETURN IN ensureEventTerms.
function iocChainRowsRead(dbPath, key, ids, limit) {
  if (!existsSync(dbPath)) return NO_IOC_CHAIN_ROWS;
  const db = openDatabase(dbPath);
  try {
    const table = db.prepare("SELECT 1 AS x FROM sqlite_master WHERE name='event_terms'").get();
    const version = readEventTermsVersion(db);
    if (!table || !(version !== null && version >= EVENT_TERMS_VERSION)) return { needsIndex: true };
    return queryIocChainRows(db, key, ids, limit);
  } finally {
    db.close();
  }
}
`;
