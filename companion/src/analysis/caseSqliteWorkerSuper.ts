// The super-timeline half of the case SQLite worker: the raw record's dedup, cap, protection
// (#958), migration, scan and legacy labels. Spliced into caseSqliteWorker.ts's WORKER_SOURCE as
// plain text, so everything here runs inside the worker thread with that file's helpers in scope
// (openDatabase, withTransaction, createEntityWriter, entityProjection, scalarText, readFileSync,
// existsSync). Keep it backtick-free: the fragment is a String.raw template.
export const SUPER_WORKER_SOURCE = String.raw`
// The pre-#2140 content key: timestamp + description + host. Still what a row WITHOUT a source
// record id is keyed on, and what every row stored before #2140 holds in content_key.
function superBaseContentKey(event) {
  const description = String((event && event.description) || "")
    .replace(/(?<!\s)\s*\[corroborated by \d+ sources?:[^\]]*\]\s*$/i, "").trim();
  const host = (event && event.asset) || "(no host)";
  return String((event && event.timestamp) || "") + " " + description + " " + host;
}

// The event's source record id, trimmed, or "" when it has none.
function superRecordId(event) {
  const rec = event && event.sourceRecordId;
  return typeof rec === "string" ? rec.trim() : "";
}

// A unit-separator char (0x1F) cannot appear in a cleaned description, so the record suffix can
// never be forged by row text.
const SUPER_RECORD_SEP = String.fromCharCode(31) + "rec:";
const SUPER_LOG_GROUP_SEP = String.fromCharCode(31) + "log:";

// A log importer's record-ledger group (#3294), or "". Two such groups are two sets of source
// records, so they key apart even with the same time, text and host. Mirrors logLedgerGroup.
function superLogGroup(event) {
  const group = event && event.sourceRecords && event.sourceRecords.group;
  return typeof group === "string" && group.startsWith("log-") ? group : "";
}

// True when the row also folds into a stored row keyed on the base key alone: a record-id'd row
// (#2140) or a ledgered log row (#3294) meeting a row stored without either — a pre-upgrade import.
function superFoldsToBase(event) {
  return !!(superRecordId(event) || superLogGroup(event));
}

// The content key (#26, #345, #2140). sourceRecordId names one physical log record, so two rows that
// share time, text and host but carry different record ids are two observations and keep two keys.
// A re-import of the same file carries the same record ids, so the #26 idempotence still holds.
function superContentKey(event) {
  const base = superBaseContentKey(event);
  const rec = superRecordId(event);
  const group = superLogGroup(event);
  return (rec ? base + SUPER_RECORD_SEP + rec : base) + (group ? SUPER_LOG_GROUP_SEP + group : "");
}

// Protect the given ids (#958): a row is protected only when it exists, so the relation never names an
// evicted or unknown id. An id the batch carried but content-dedup dropped transfers its
// protection to the retained row with the same content key — that row now stands for the evidence.
// The base key is the fallback: a record-id'd row folds into a stored row keyed without one (#2140).
function protectSuperRows(db, ids, incomingById) {
  const exists = db.prepare("SELECT 1 AS x FROM entities WHERE kind='superTimeline' AND entity_id=? LIMIT 1");
  const byContent = db.prepare(
    "SELECT entity_id FROM entities WHERE kind='superTimeline' AND content_key=? AND entity_id IS NOT NULL ORDER BY row_id LIMIT 1"
  );
  const insert = db.prepare("INSERT OR IGNORE INTO super_protected(event_id) VALUES(?)");
  let protectedCount = 0;
  for (const id of ids || []) {
    if (typeof id !== "string" || !id) continue;
    let target = exists.get(id) ? id : null;
    if (!target && incomingById && incomingById.has(id)) {
      const event = incomingById.get(id);
      const row = byContent.get(superContentKey(event)) || byContent.get(superBaseContentKey(event));
      target = row ? row.entity_id : null;
    }
    if (!target) continue;
    insert.run(target);
    protectedCount++;
  }
  return protectedCount;
}

// A row a NAMED rule deliberately graded Info (#1535), decided from the STORED row: the projected
// severity column first, then the stated reason in the row's own description. The description, not
// the whole payload — a raw message or a command line that happens to quote the phrase must not buy
// a row retention priority. analysis/setAsideRows.ts owns the marker list and hands it in.
function setAsideMatchSql(markers) {
  const list = (markers || []).filter((m) => typeof m === "string" && m);
  if (!list.length) return null;
  const tests = list.map(() => "instr(json_extract(e.payload,'$.description'), ?)>0").join(" OR ");
  return { sql: "e.severity='Info' AND (" + tests + ")", params: list };
}

// Claim the qualifying rows in scope — a fromRowId for the batch just inserted, an id list for the
// rows a rehome rewrote, or null for the whole store (a re-derive). INSERT OR IGNORE: the relation
// is a set, so re-running it over rows already claimed costs nothing and changes nothing.
function markSetAsideRows(db, markers, scope) {
  const match = setAsideMatchSql(markers);
  if (!match) return 0;
  let bound = "";
  let params = match.params;
  if (scope && Number.isFinite(scope.fromRowId)) {
    bound = " AND e.row_id>=?";
    params = [...match.params, scope.fromRowId];
  } else if (scope && Array.isArray(scope.ids)) {
    if (!scope.ids.length) return 0;
    bound = " AND e.entity_id IN (SELECT value FROM json_each(?))";
    params = [...match.params, JSON.stringify(scope.ids)];
  }
  return db.prepare(
    "INSERT OR IGNORE INTO super_set_aside(event_id) SELECT e.entity_id FROM entities e " +
    "WHERE e.kind='superTimeline' AND e.entity_id IS NOT NULL AND (" + match.sql + ")" + bound
  ).run(...params).changes;
}

// Re-derive the whole relation when the marker registry changed — which is what makes a demoter
// shipped TODAY claim rows a case imported yesterday, instead of only helping future imports. One
// pass over the store's descriptions, once per registry version, guarded by storage_meta.
function reconcileSetAside(db, markers, version) {
  if (!setAsideMatchSql(markers) || typeof version !== "string" || !version) return;
  const synced = db.prepare("SELECT value FROM storage_meta WHERE key='super_set_aside_sync'").get();
  if (synced && synced.value === version) return;
  withTransaction(db, () => {
    db.prepare("DELETE FROM super_set_aside").run();
    markSetAsideRows(db, markers, null);
    db.prepare("INSERT INTO storage_meta(key,value) VALUES('super_set_aside_sync',?) " +
      "ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(version);
  });
}

// The cap bounds UNPROTECTED rows; every protected row is kept (#958). Runs inside the caller's
// transaction after anything that adds rows or drops protection, so the store never rests above
// the cap. NOT EXISTS, not NOT IN: a row with no entity_id must stay evictable, and
// NULL NOT IN (...) is never true. Stores the exact post-delete total in entity_counts.
//
// holdRowId (#2816) is a batched import's rollback fence. With it, the doomed set is worked out
// exactly as without, but only the rows ABOVE the fence are deleted: what the case held before the
// run stays until the run commits (capSuper below), so a rollback finds every one of them. The
// spared rows are listed again on every pass, so a run that alone outgrows the cap still loses its
// own head, and the store ends where it always did once the commit pass has run. The result — and
// the case's durable eviction record — counts only what was really deleted. The fence travels with
// each append and is stored nowhere, so a crash cannot leave a hold behind.
function enforceSuperCap(db, max, holdRowId) {
  const hold = Number.isFinite(holdRowId) ? Number(holdRowId) : -1; // row ids are positive
  const cap = Number.isFinite(max) ? Math.max(0, Math.floor(max)) : 100000;
  const count = Number(db.prepare("SELECT count(*) AS n FROM entities WHERE kind='superTimeline'").get().n);
  // #3549: with no more rows than the cap nothing is evicted, whatever is protected. Otherwise the
  // count is driven from the smaller side: super_protected (the usual few hundred) or the rows.
  const few = count > cap && Number(db.prepare(SUPER_PROTECTED_ROWS).get().n) <= count / 2;
  const protectedCount = count <= cap ? 0 : Number(db.prepare(few ? SUPER_PROTECTED_JOIN_COUNT : SUPER_PROTECTED_WALK_COUNT).get().n);
  const excess = Math.max(0, count - protectedCount - cap);
  let deleted = 0; // eviction policy: superTimelineStore.ts "Retention"
  let evicted = { count: 0, setAside: 0, from: "", to: "" };
  if (excess > 0) {
    // The doomed rows, in eviction order: ordinary rows by insertion age first, set-aside rows
    // behind every one of them, protected rows not at all (#1535). Unlike protection, the
    // set-aside tier is BOUNDED (superSetAsideFloor): a store whose cap filled with set-aside rows
    // would otherwise evict every newly imported row on arrival and quietly stop taking evidence.
    const floorRowId = superSetAsideFloor(db, cap);
    // "member" is what the analyst is told — a set-aside row the cap took is a set-aside row the
    // cap took, whether or not it still had the tier. "aside" is only the ORDER, and is the one the
    // headroom bounds. Summing the ordering flag would have reported an over-headroom loss as
    // ordinary telemetry.
    const doomed =
      "SELECT e.row_id AS row_id, e.timestamp AS ts, " +
      "(CASE WHEN EXISTS(SELECT 1 FROM super_set_aside s WHERE s.event_id=e.entity_id) THEN 1 ELSE 0 END) AS member, " +
      "(CASE WHEN e.row_id>=? AND EXISTS(SELECT 1 FROM super_set_aside s WHERE s.event_id=e.entity_id) THEN 1 ELSE 0 END) AS aside " +
      "FROM entities e WHERE e.kind='superTimeline' " +
      "AND NOT EXISTS (SELECT 1 FROM super_protected p WHERE p.event_id=e.entity_id) " +
      "ORDER BY aside ASC, e.row_id ASC LIMIT ?";
    // Summarized with one aggregate over the same ordered subquery rather than by reading the ids
    // back: a bulk import can evict hundreds of thousands of rows, and none of them is materialized.
    const summary = db.prepare(
      "SELECT count(*) AS n, coalesce(sum(member),0) AS asides, min(nullif(ts,'')) AS t0, max(nullif(ts,'')) AS t1 " +
      "FROM (" + doomed + ") WHERE row_id>?"
    ).get(floorRowId, excess, hold);
    deleted = db.prepare("DELETE FROM entities WHERE row_id IN (SELECT row_id FROM (" + doomed + ") WHERE row_id>?)").run(floorRowId, excess, hold).changes;
    db.prepare("DELETE FROM super_labels WHERE event_id NOT IN " +
      "(SELECT entity_id FROM entities WHERE kind='superTimeline' AND entity_id IS NOT NULL)").run();
    db.prepare("DELETE FROM super_set_aside WHERE event_id NOT IN " +
      "(SELECT entity_id FROM entities WHERE kind='superTimeline' AND entity_id IS NOT NULL)").run();
    evicted = {
      count: deleted,
      setAside: Number(summary.asides || 0),
      from: summary.t0 ? String(summary.t0) : "",
      to: summary.t1 ? String(summary.t1) : "",
    };
    recordSuperEviction(db, evicted);
    if (deleted > 0) stampSuperContent(db);
  }
  db.prepare(
    "INSERT INTO entity_counts(kind, count) VALUES('superTimeline', ?) " +
    "ON CONFLICT(kind) DO UPDATE SET count=excluded.count"
  ).run(count - deleted);
  bumpSuperGeneration(db);
  return evicted;
}

// The one thing the set-aside tier may NOT do: stop the store taking new evidence (#1535).
//
// Protection cannot cause this — a protected row does not count against the cap at all, so the
// store simply grows. A set-aside row does count, so a store whose cap had filled with them would
// put every newly imported ordinary row at the head of the eviction order and evict it on arrival.
// An analyst stars rows one at a time; a rule demotes them by the thousand, and a future rule could
// demote a whole provisioning window.
//
// So the tier stops at cap minus this headroom — a tenth of the cap, at least one row. At the
// default cap that is 90,000 rows of priority and 10,000 rows of guaranteed forward progress; the
// oldest set-aside rows past it evict with everything else, oldest first. superTimelineStore.ts's
// RETENTION header states it as part of the contract.
const SET_ASIDE_HEADROOM_SHARE = 0.1;

// The oldest set-aside row that still gets the tier, as a row_id. Returns 0 — every set-aside row
// qualifies — when the store holds fewer than the headroom allows, and MAX when the cap is too
// small to reserve anything. Protected rows are excluded: they are outside the cap the headroom
// protects, so counting them would silently shrink the tier.
function superSetAsideFloor(db, cap) {
  const keep = cap - Math.max(1, Math.ceil(cap * SET_ASIDE_HEADROOM_SHARE));
  if (keep <= 0) return Number.MAX_SAFE_INTEGER;
  const row = db.prepare(
    "SELECT e.row_id AS row_id FROM entities e WHERE e.kind='superTimeline' " +
    "AND EXISTS(SELECT 1 FROM super_set_aside s WHERE s.event_id=e.entity_id) " +
    "AND NOT EXISTS(SELECT 1 FROM super_protected p WHERE p.event_id=e.entity_id) " +
    "ORDER BY e.row_id DESC LIMIT 1 OFFSET ?"
  ).get(keep - 1);
  return row ? Number(row.row_id) : 0;
}

// The case's durable record of what the cap dropped (#1535). Written HERE, not at the append site,
// because the cap also runs when an analyst unstars a row or when protection is reconciled from the
// tag table — an eviction the import summary never sees (outside an open batched import: inside
// one, those passes wait for its commit cap pass, #3572). A caller that reports per-import numbers
// reads the atomic result of its own append; this is the complete total.
function recordSuperEviction(db, evicted) {
  if (!evicted || !evicted.count) return;
  db.prepare(
    "INSERT INTO storage_meta(key, value) VALUES('super_evicted_total', ?) " +
    "ON CONFLICT(key) DO UPDATE SET value=CAST(CAST(value AS INTEGER)+? AS TEXT)"
  ).run(String(evicted.count), evicted.count);
  db.prepare(
    "INSERT INTO storage_meta(key, value) VALUES('super_evicted_last', ?) " +
    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
  ).run(JSON.stringify({ at: new Date().toISOString(), ...evicted }));
}

// The store's mutation generation (#969): bumped on every append, eviction and migration, since
// each of them runs the cap above — and on a bulk-import rollback (#1480), which deletes rows the
// cap never saw. A row count and a latest timestamp cannot tell an append-with-eviction at the cap
// from no change; a reader that captured the generation can.
// The store's CONTENT version (#1881): a random stamp rewritten only when a super row is really
// inserted, rewritten or deleted. Unlike the generation it does not move on a dedup-only append or
// a cap pass that evicts nothing, so a result computed from a full scan (the host-scope ledger's
// per-host totals) stays reusable until the rows change. Random, not a counter: a restored backup
// carries the stamp of the state it captured, and the next change after the restore writes a
// fresh one, so two different row sets never share a stamp.
function stampSuperContent(db) {
  db.prepare(
    "INSERT INTO storage_meta(key, value) VALUES('super_version', ?) " +
    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
  ).run(randomUUID());
}

// A database written before #1881, or restored from a backup made before it, has no stamp yet.
function ensureSuperContentStamp(db) {
  db.prepare("INSERT OR IGNORE INTO storage_meta(key, value) VALUES('super_version', ?)").run(randomUUID());
}

function bumpSuperGeneration(db) {
  db.prepare(
    "INSERT INTO storage_meta(key, value) VALUES('super_generation', '1') " +
    "ON CONFLICT(key) DO UPDATE SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT)"
  ).run();
}

// The store's row count and mutation generation, and its distinct host spellings as stored —
// index-only reads (entities_host_idx), never a scan of the payloads (#969).
function superMeta(dbPath, hostLimit) {
  if (!existsSync(dbPath)) return { rows: 0, generation: 0, version: "", hosts: [], hostsTruncated: false, evictedTotal: 0, lastEviction: null };
  const db = openDatabase(dbPath);
  try {
    const countRow = db.prepare("SELECT count AS n FROM entity_counts WHERE kind='superTimeline'").get();
    const rows = countRow ? Number(countRow.n) : Number(db.prepare("SELECT count(*) AS n FROM entities WHERE kind='superTimeline'").get().n);
    const genRow = db.prepare("SELECT value FROM storage_meta WHERE key='super_generation'").get();
    const versionRow = db.prepare("SELECT value FROM storage_meta WHERE key='super_version'").get();
    // Hosts only when asked, and bounded: one more than the limit is read so the caller can tell
    // "exactly the limit" from "more than it".
    const limit = Number.isFinite(hostLimit) ? Math.max(0, Math.floor(hostLimit)) : 0;
    const hosts = limit
      ? db.prepare("SELECT DISTINCT host FROM entities WHERE kind='superTimeline' AND host IS NOT NULL AND host<>'' ORDER BY host LIMIT ?").all(limit + 1).map((row) => String(row.host))
      : [];
    // What the cap has dropped from this case, over its whole life and from EVERY path — append,
    // unstar, a protection reconcile (#1535). Two storage_meta reads; nothing is scanned.
    const totalRow = db.prepare("SELECT value FROM storage_meta WHERE key='super_evicted_total'").get();
    const lastRow = db.prepare("SELECT value FROM storage_meta WHERE key='super_evicted_last'").get();
    let lastEviction = null;
    try { lastEviction = lastRow ? JSON.parse(lastRow.value) : null; } catch { lastEviction = null; }
    return {
      rows, generation: genRow ? Number(genRow.value) : 0, version: versionRow ? String(versionRow.value) : "",
      hosts: hosts.slice(0, limit),
      hostsTruncated: hosts.length > limit,
      evictedTotal: totalRow ? Number(totalRow.value) || 0 : 0,
      lastEviction,
    };
  } finally {
    db.close();
  }
}

// The subset of the given content keys the store already holds.
function storedSuperContentKeys(db, keys) {
  const unique = [...new Set(keys)];
  if (!unique.length) return new Set();
  return new Set(db.prepare(
    "SELECT content_key FROM entities WHERE kind='superTimeline' " +
    "AND content_key IN (SELECT value FROM json_each(?))"
  ).all(JSON.stringify(unique)).map((row) => row.content_key));
}

function writeSuperEvents(db, events, max, protectIds, setAsideMarkers, relinkCandidates, holdRowId) {
  return withTransaction(db, () => {
    const writer = createEntityWriter(db);
    const incoming = events || [];
    const incomingIds = [...new Set(incoming.map((event) => scalarText(event && event.id)).filter(Boolean))];
    const existingIds = incomingIds.length
      ? new Set(db.prepare(
        "SELECT entity_id FROM entities WHERE kind='superTimeline' " +
        "AND entity_id IN (SELECT value FROM json_each(?))"
      ).all(JSON.stringify(incomingIds)).map((row) => row.entity_id))
      : new Set();
    const existingContent = storedSuperContentKeys(db, incoming.map(superContentKey));
    // A record-id'd row also matches a STORED row under the base key (#2140): a row written before
    // #2140, or one stored without a record id. That keeps a re-import after the upgrade from
    // doubling every row already in the store. Checked against stored rows only, never the batch,
    // so two distinct records in one batch both insert.
    const existingBase = storedSuperContentKeys(db, incoming.filter(superFoldsToBase).map(superBaseContentKey));
    let ordinal = Number(db.prepare(
      "SELECT coalesce(max(ordinal), -1) AS n FROM entities WHERE kind='superTimeline'"
    ).get().n) + 1;
    let added = 0;
    let adopted = 0;
    const adopt = superForgottenAdopter(db, writer); // an undone import's rows coming back (#3361)
    let firstRowId = null; // batch rows have the highest row_ids: survivors are one range count
    const seenIds = new Set();
    const seenContent = new Set();
    const contentDropped = [];
    for (const event of incoming) {
      const id = scalarText(event && event.id);
      const contentKey = superContentKey(event);
      if (id && (seenIds.has(id) || existingIds.has(id))) continue;
      if (seenContent.has(contentKey) || existingContent.has(contentKey) ||
          (superFoldsToBase(event) && existingBase.has(superBaseContentKey(event)))) {
        if (relinkCandidates && !seenContent.has(contentKey)) contentDropped.push(event);
        continue;
      }
      if (adopt(event)) {
        adopted++;
        seenContent.add(contentKey);
        if (relinkCandidates) contentDropped.push(event);
        continue;
      }
      if (id) seenIds.add(id);
      seenContent.add(contentKey);
      const rowId = writer.insert(entityProjection("superTimeline", event, ordinal++, contentKey), event);
      if (firstRowId === null) firstRowId = rowId;
      added++;
    }
    if (protectIds && protectIds.length) {
      protectSuperRows(db, protectIds, new Map(incoming.filter((event) => scalarText(event && event.id)).map((event) => [event.id, event])));
    }
    // Claim this batch's set-aside rows BEFORE the cap runs, so the rows it just inserted are
    // already behind ordinary telemetry in the eviction order rather than one append too late.
    // A row that content-dedups against one the store already holds inserts nothing and needs
    // nothing: the content key is timestamp + description + host (plus the source record id when
    // the row has one, #2140), so the retained row carries the same stated reason and was claimed
    // on its own append.
    if (firstRowId !== null) markSetAsideRows(db, setAsideMarkers, { fromRowId: firstRowId });
    if (added > 0 || adopted > 0) stampSuperContent(db);
    const evicted = enforceSuperCap(db, max, holdRowId);
    // retained, not inserted: a batch past the cap loses its own head
    const retained = firstRowId === null ? 0 : Number(db.prepare("SELECT count(*) AS n FROM entities WHERE kind='superTimeline' AND row_id>=?").get(firstRowId).n);
    return relinkCandidates ? { retained, evicted, relinkCandidates: superRelinkCandidates(db, contentDropped) } : { retained, evicted };
  });
}

// Analyst-authored event tags (#958), read from the case's tag table (#1874; migrated from
// state/tags.json by ensureTagsMigrated, caseSqliteWorkerTags.ts). Automatic tagger tags are excluded:
// they can cover most rows, and a protected majority would leave the cap nothing to bound. The targets
// of analyst event tags still in flight under THIS writer (planned and protected, row not written yet)
// count too, so a re-derive that runs between the two steps never releases them.
function readProtectedTagIds(db, excludeAuthorPrefix) {
  const prefix = typeof excludeAuthorPrefix === "string" ? excludeAuthorPrefix : "";
  const ids = new Set((prefix === TAGS_TAGGER_PREFIX ? db.prepare(SUPER_PROTECTED_TARGETS).all() : db.prepare( // #3549
    "SELECT target_id FROM tags WHERE target_type='event' AND target_id <> '' AND (?1 = '' OR substr(author, 1, length(?1)) <> ?1)"
  ).all(prefix)).map((row) => row.target_id));
  for (const row of db.prepare("SELECT target_id FROM tags_protect_pending WHERE boot=? AND target_id <> ''").all(TAGS_WORKER_BOOT)) {
    ids.add(row.target_id);
  }
  return [...ids];
}

// The protect generation (tags_protect_gen): it moves only when an analyst event tag is added (or
// planned) or removed, so a tagger batch never triggers a re-derive, while an analyst change, a
// migration, a restore or a crash between a tag write and its protect/unprotect call does.
function tagsFingerprint(db) {
  const row = db.prepare("SELECT n FROM tags_protect_gen WHERE id=1").get();
  return "tags:" + (row ? Number(row.n) : 0);
}

// The tag table is the authority for protection, and protection is changed apart from it (TagsStore
// protects before it inserts and unprotects after it deletes): a restore, or a crash between the two
// steps, can leave a star in one and not the other. So the relation is re-derived from the table
// whenever the protect generation moved since the last sync (or was never synced — a case indexed
// before #958, or one whose sync still holds the old tags-file fingerprint), and whenever an
// in-flight record belongs to a writer that no longer exists (the step after it never ran): the
// exact analyst set is protected, everything else released, and the cap enforced over what was
// released. Only over that (#3561): a star or tag releases nothing, and an unheld pass then would
// evict the rows an open batched import is holding back (#2816) — the count and generation only.
function reconcileSuperProtection(db, excludeAuthorPrefix, max) {
  const synced = db.prepare("SELECT value FROM storage_meta WHERE key='super_protected_sync'").get();
  const stale = db.prepare("SELECT 1 AS x FROM tags_protect_pending WHERE boot<>? LIMIT 1").get(TAGS_WORKER_BOOT);
  if (!stale && synced && synced.value === tagsFingerprint(db)) return;
  withTransaction(db, () => {
    db.prepare("DELETE FROM tags_protect_pending WHERE boot<>?").run(TAGS_WORKER_BOOT);
    const ids = readProtectedTagIds(db, excludeAuthorPrefix);
    const released = db.prepare("DELETE FROM super_protected WHERE event_id NOT IN (SELECT value FROM json_each(?))").run(JSON.stringify(ids)).changes;
    protectSuperRows(db, ids, null);
    enforceSuperCap(db, released > 0 ? max : Number.MAX_SAFE_INTEGER); // no excess: nothing evicted
    db.prepare("INSERT INTO storage_meta(key,value) VALUES('super_protected_sync',?) " +
      "ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(tagsFingerprint(db));
  });
}

// held (#3572): the re-derive evicts nothing (SuperTimelineStore.ensureMigrated says when).
function migrateSuper(dbPath, eventsPath, labelsPath, tagsPath, excludeAuthorPrefix, max, setAsideMarkers, setAsideVersion, held) {
  const db = openDatabase(dbPath);
  try {
    // The tags first (#1874): protection below — the reconcile and the legacy migration's cap — reads
    // the tag table, so a case upgraded with a tags.json is protected before anything is evicted.
    ensureTagsMigrated(db, tagsPath);
    if (db.prepare("SELECT 1 AS x FROM storage_meta WHERE key='super_migrated'").get()) {
      // Set-aside FIRST. Protection reconciliation enforces the cap as soon as it releases a row,
      // and on the open that upgrades a case the relation is still empty — the legacy rows the
      // backfill is about to claim would be evicted as ordinary telemetry before it ever ran.
      reconcileSetAside(db, setAsideMarkers, setAsideVersion);
      reconcileSuperProtection(db, excludeAuthorPrefix, held ? Number.MAX_SAFE_INTEGER : max);
      ensureSuperContentStamp(db);
      return;
    }
    // #3185: an unreadable or malformed legacy file still degrades to empty (the pre-SQLite store's own
    // choice — never break the case), but is REPORTED: the caller logs what was skipped. The file stays.
    const skipped = [];
    const eventsRead = readLegacyJson(eventsPath, (v) => Array.isArray(v), "not an array");
    const labelsRead = readLegacyJson(labelsPath, (v) => !!v && typeof v === "object" && !Array.isArray(v), "not an object");
    if (eventsRead.error) skipped.push({ file: "events", reason: eventsRead.error });
    if (labelsRead.error) skipped.push({ file: "labels", reason: labelsRead.error });
    const events = eventsRead.value || [];
    const labels = labelsRead.value || {};
    const legacyMs = (e) => { const t = Date.parse(e && e.timestamp); return Number.isNaN(t) ? Number.MAX_SAFE_INTEGER : t; }; // row_id is retention age; a legacy array has none
    writeSuperEvents(db, events.map((e, i) => [legacyMs(e), i, e]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map((x) => x[2]), max,
      readProtectedTagIds(db, excludeAuthorPrefix), setAsideMarkers); // protected BEFORE the cap is enforced
    withTransaction(db, () => {
      const labelStatement = db.prepare("INSERT OR IGNORE INTO super_labels(event_id, label) VALUES(?, ?)");
      for (const [id, values] of Object.entries(labels)) {
        for (const label of Array.isArray(values) ? values : []) {
          if (typeof label === "string" && label.trim()) labelStatement.run(id, label.trim());
        }
      }
      db.prepare("INSERT INTO storage_meta(key,value) VALUES('super_migrated','1')").run();
      ensureSuperContentStamp(db);
      db.prepare("INSERT INTO storage_meta(key,value) VALUES('super_protected_sync',?)").run(tagsFingerprint(db));
      if (typeof setAsideVersion === "string" && setAsideVersion) {
        db.prepare("INSERT INTO storage_meta(key,value) VALUES('super_set_aside_sync',?) " +
          "ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(setAsideVersion);
      }
    });
    return { skipped };
  } finally {
    db.close();
  }
}

// #3185: { value } | { missing: true } | { error }. The reason is a short code, never the file's content
// (adversary-controlled evidence; newer V8 quotes the text around a JSON syntax error).
function readLegacyJson(path, isValid, shapeReason) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    if (error && error.code === "ENOENT") return { missing: true };
    return { error: "unreadable (" + String((error && (error.code || error.name)) || "error") + ")" };
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { error: "invalid JSON" };
  }
  return isValid(parsed) ? { value: parsed } : { error: shapeReason };
}

// Returns { retained, evicted } so a caller that reports can have BOTH from one atomic call.
// SuperTimelineStore.append still hands its callers the retained number and nothing else.
// With relinkCandidates (#2619) the result also lists the content-deduped rows a relink may claim.
// holdRowId (#2816): a batched import's fence — see enforceSuperCap.
function appendSuper(dbPath, events, max, setAsideMarkers, relinkCandidates, holdRowId) {
  const db = openDatabase(dbPath);
  try { return writeSuperEvents(db, events, max, null, setAsideMarkers, relinkCandidates, holdRowId); } finally { db.close(); }
}

// One plain cap pass, with no hold (#2816): a batched import's commit step, which carries out the
// evictions its appends held. Returns what it dropped, in the shape an append reports.
function capSuper(dbPath, max) {
  if (!existsSync(dbPath)) return { count: 0, setAside: 0, from: "", to: "" };
  const db = openDatabase(dbPath);
  try { return withTransaction(db, () => enforceSuperCap(db, max)); } finally { db.close(); }
}

// How many of a committed batched run's forensic rows the super-timeline does not hold and would
// insert if offered (#2816). The run offered every one of them, so each was dropped by one of the
// run's cap passes; the import's settle offers them again, puts them back, and reports the row
// that goes for good. Counted by the append's own rule — absent by id, by content key and by base
// key, once per content — in pages, so a large run's payloads are never held together.
function superMissingOfRun(dbPath, afterRowId, importBatchId) {
  if (!existsSync(dbPath) || typeof importBatchId !== "string" || !importBatchId) return 0;
  const db = openDatabase(dbPath);
  try {
    const page = db.prepare(
      "SELECT f.row_id AS row_id, f.payload AS payload FROM entities f WHERE f.kind='forensicTimeline' " +
      "AND f.row_id>? AND json_extract(f.payload, '$.importBatchId')=? AND f.entity_id IS NOT NULL " +
      "AND NOT EXISTS (SELECT 1 FROM entities s WHERE s.kind='superTimeline' AND s.entity_id=f.entity_id) " +
      "ORDER BY f.row_id LIMIT 1000"
    );
    const seen = new Set();
    let missing = 0;
    for (let after = Number(afterRowId) || 0; ;) {
      const rows = page.all(after, importBatchId);
      if (!rows.length) return missing;
      after = Number(rows[rows.length - 1].row_id);
      const events = rows.map((row) => JSON.parse(row.payload));
      const stored = storedSuperContentKeys(db, events.map(superContentKey));
      const storedBase = storedSuperContentKeys(db, events.filter(superFoldsToBase).map(superBaseContentKey));
      for (const event of events) {
        const key = superContentKey(event);
        if (seen.has(key) || stored.has(key) || (superFoldsToBase(event) && storedBase.has(superBaseContentKey(event)))) continue;
        seen.add(key);
        missing++;
      }
    }
  } finally {
    db.close();
  }
}

// Rewrite stored rows in place once the case learned a hostname rename (#1508): the payload, the
// host column the facet and the typed reads filter on, the content key the dedup compares, and the
// value/term indexes all follow, because the write goes through the entity writer's update. The
// row keeps its row_id and ordinal, so retention age and scan order do not move. An id the store
// does not hold is skipped — appendSuper would have skipped it the other way round. Returns the
// count rewritten; the generation is bumped only when that is non-zero, so live views refresh.
function rehomeSuper(dbPath, events, setAsideMarkers) {
  if (!existsSync(dbPath)) return 0;
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const writer = createEntityWriter(db);
      const find = db.prepare(
        "SELECT row_id, ordinal FROM entities WHERE kind='superTimeline' AND entity_id=? ORDER BY ordinal LIMIT 1"
      );
      let updated = 0;
      const rewritten = [];
      for (const event of events || []) {
        const id = scalarText(event && event.id);
        if (!id) continue;
        const row = find.get(id);
        if (!row) continue;
        writer.update(row.row_id, entityProjection("superTimeline", event, row.ordinal, superContentKey(event)), event);
        rewritten.push(id);
        updated++;
      }
      // The relation always follows the CURRENT payload (#1535): a rewritten row is released and
      // re-derived, so a rehome can neither strand a claim nor silently keep one it no longer earns.
      if (rewritten.length) {
        db.prepare("DELETE FROM super_set_aside WHERE event_id IN (SELECT value FROM json_each(?))")
          .run(JSON.stringify(rewritten));
        markSetAsideRows(db, setAsideMarkers, { ids: rewritten });
      }
      if (updated) {
        bumpSuperGeneration(db);
        stampSuperContent(db);
      }
      return updated;
    });
  } finally {
    db.close();
  }
}

// One page of the raw record in the store's order: dated rows by timestamp then row_id, undated
// rows after every dated one by row_id ("Ordering" in superTimelineStore.ts). Two phases, one per
// kind of row, so each page is a range read of entities_time_idx (kind, timestamp_ms, row_id).
// The cursor used to compare coalesce(timestamp_ms, MAX) in both WHERE and ORDER BY, which no
// index can serve: every 1,000-row page re-scanned and re-sorted the whole table, and a 446k-row
// store never finished a first page (#1429). The labels join runs over the page, not the table.
// fromMs/toMs (#3523) are the same bounds as numbers, null when unset, for callers that range-scan
// entities_time_idx themselves: the IS NULL OR form keeps undated rows in every window but no index
// can range-scan it.
function superWindowClauses(query) {
  const where = ["e.kind='superTimeline'"];
  const params = [];
  let fromMs = null;
  let toMs = null;
  if (query && typeof query.from === "string" && Number.isFinite(Date.parse(query.from))) {
    fromMs = Date.parse(query.from);
    where.push("(e.timestamp_ms IS NULL OR e.timestamp_ms>=?)");
    params.push(fromMs);
  }
  if (query && typeof query.to === "string" && Number.isFinite(Date.parse(query.to))) {
    toMs = Date.parse(query.to);
    where.push("(e.timestamp_ms IS NULL OR e.timestamp_ms<=?)");
    params.push(toMs);
  }
  return { where, params, fromMs, toMs };
}

// With tagLabels (#2070) each row also carries its event tags' labels, read from the case's tag
// table, so a text search answers labels with no caller-built map; '[]' when it has none.
function superPageWithLabels(db, pageSql, params, tagLabels) {
  const tagColumn = tagLabels && hasTagsTable(db)
    ? ", (SELECT json_group_array(t.label) FROM tags t WHERE t.target_type='event' AND t.target_id=p.entity_id) AS tag_labels "
    : " ";
  return db.prepare(
    "SELECT p.row_id, p.sort_ms, p.payload" + tagColumn + ", " +
    "CASE WHEN count(l.label)=0 THEN '[]' ELSE json_group_array(l.label) END AS labels " +
    "FROM (" + pageSql + ") p LEFT JOIN super_labels l ON l.event_id=p.entity_id " +
    "GROUP BY p.row_id ORDER BY p.sort_ms, p.row_id"
  ).all(...params);
}

function scanSuper(dbPath, query) {
  if (!existsSync(dbPath)) return { rows: [], nextCursor: null };
  const db = openDatabase(dbPath);
  try {
    const { where, params } = superWindowClauses(query);
    // A text search's candidates only (#2069): the forensic timeline's #1914 prefilter over the raw
    // JSON. Sound — it never drops a row the JS matcher accepts — and absent unless the caller asks,
    // so whole-store readers (eventBatches, scanWindow) still see every row. The keyset cursor is
    // on (timestamp_ms, row_id), independent of the WHERE, so paging stays valid.
    // searchInsidePage (#3507) pages every row, as a whole-store scan does, but sends only the
    // candidates, each with its index in the page, plus the page size: the caller's batch edges do
    // not move. It reads no labels.
    const pick = { where: [], params: [] };
    const inPage = !!(query && query.searchInsidePage);
    addSearchPrefilter(db, query, inPage ? pick.where : where, inPage ? pick.params : params, "e.payload");
    const payload = pick.where.length ? "CASE WHEN " + pick.where[0] + " THEN e.payload END AS payload" : "e.payload";
    const limit = Math.max(1, Math.min(10000, Math.floor((query && query.limit) || 1000)));
    const phase = query && query.phase === "undated" ? "undated" : "dated";
    const tagLabels = !!(query && query.tagLabels === true);
    const afterRowId = query && Number.isFinite(query.afterRowId) ? query.afterRowId : 0;
    const read = (sql, args) => (inPage ? db.prepare(sql).all(...args) : superPageWithLabels(db, sql, args, tagLabels));
    let rows;
    if (phase === "dated") {
      const afterMs = query && Number.isFinite(query.afterMs) ? query.afterMs : -9007199254740992;
      rows = read(
        "SELECT e.row_id, e.entity_id, e.timestamp_ms AS sort_ms, " + payload + " FROM entities e WHERE " +
        where.concat(["e.timestamp_ms IS NOT NULL", "(e.timestamp_ms>? OR (e.timestamp_ms=? AND e.row_id>?))"]).join(" AND ") +
        " ORDER BY e.timestamp_ms, e.row_id LIMIT ?",
        pick.params.concat(params, [afterMs, afterMs, afterRowId, limit + 1]));
    } else {
      rows = read(
        "SELECT e.row_id, e.entity_id, 9007199254740991 AS sort_ms, " + payload + " FROM entities e WHERE " +
        where.concat(["e.timestamp_ms IS NULL", "e.row_id>?"]).join(" AND ") +
        " ORDER BY e.row_id LIMIT ?",
        pick.params.concat(params, [afterRowId, limit + 1]));
    }
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const kept = pageRows.flatMap((row, at) => (inPage && row.payload == null ? [] : [{ row, at }]));
    const mapped = kept.map(({ row, at }) => ({
      event: JSON.parse(row.payload),
      labels: inPage ? [] : JSON.parse(row.labels),
      ...(typeof row.tag_labels === "string" ? { tagLabels: JSON.parse(row.tag_labels) } : {}),
      rowId: row.row_id,
      sortMs: row.sort_ms,
      ...(inPage ? { at } : {}),
    }));
    const last = pageRows.length ? pageRows[pageRows.length - 1] : null;
    let nextCursor = null;
    if (hasMore && last) nextCursor = { phase, afterMs: last.sort_ms, afterRowId: last.row_id };
    else if (phase === "dated") nextCursor = { phase: "undated", afterMs: 0, afterRowId: 0 }; // the dated rows are done; the undated ones follow
    return { rows: mapped, nextCursor, ...(inPage ? { scanned: pageRows.length } : {}) };
  } finally {
    db.close();
  }
}

function getSuper(dbPath, id) {
  if (!existsSync(dbPath)) return null;
  const db = openDatabase(dbPath);
  try {
    const row = db.prepare(
      "SELECT payload FROM entities WHERE kind='superTimeline' AND entity_id=? ORDER BY ordinal LIMIT 1"
    ).get(id);
    return row ? JSON.parse(row.payload) : null;
  } finally {
    db.close();
  }
}

function protectSuper(dbPath, eventId) {
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => protectSuperRows(db, [eventId], null) === 1);
  } finally {
    db.close();
  }
}

// Releasing a row can put the unprotected population over the cap, so the cap runs here too —
// unless a batched import holds its evictions: the store then passes no cap (#3572).
function unprotectSuper(dbPath, eventId, max) {
  if (!existsSync(dbPath)) return;
  const db = openDatabase(dbPath);
  try {
    withTransaction(db, () => {
      db.prepare("DELETE FROM super_protected WHERE event_id=?").run(eventId);
      enforceSuperCap(db, max);
    });
  } finally {
    db.close();
  }
}

function listSuperProtected(dbPath) {
  if (!existsSync(dbPath)) return [];
  const db = openDatabase(dbPath);
  try {
    return db.prepare("SELECT event_id FROM super_protected ORDER BY event_id").all().map((row) => row.event_id);
  } finally {
    db.close();
  }
}

// Legacy label sidecar. Returns false — and writes nothing — when the row is not in the store (#958).
function setSuperLabels(dbPath, eventId, labels) {
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      if (!db.prepare("SELECT 1 AS x FROM entities WHERE kind='superTimeline' AND entity_id=? LIMIT 1").get(eventId)) return false;
      db.prepare("DELETE FROM super_labels WHERE event_id=?").run(eventId);
      const statement = db.prepare("INSERT OR IGNORE INTO super_labels(event_id,label) VALUES(?,?)");
      for (const label of [...new Set((labels || []).map((value) => String(value).trim()).filter(Boolean))]) {
        statement.run(eventId, label);
      }
      return true;
    });
  } finally {
    db.close();
  }
}

// #2482: a live collection's summary rebuild drops its previous build's rows that the rebuild no
// longer emits (a capped, ranked builder can displace one), from the forensic timeline AND the
// super-timeline in ONE transaction. Only ids of the summary's exact shape — its fixed prefix, 16
// hex digits, an optional run of "x" — are candidates, so a page row can never match.
function dropSummaryRows(dbPath, prefix, keepIds) {
  if (!existsSync(dbPath) || typeof prefix !== "string" || !prefix) return { forensic: 0, super: 0 };
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const keep = new Set(Array.isArray(keepIds) ? keepIds : []);
      const shape = /^[0-9a-f]{16}x*$/;
      const rows = db.prepare(
        "SELECT row_id, kind, entity_id FROM entities WHERE kind IN ('forensicTimeline','superTimeline') " +
        "AND entity_id >= ? AND entity_id < ?"
      ).all(prefix, prefix + "￿");
      const doomed = rows.filter((r) => {
        const id = String(r.entity_id || "");
        return id.startsWith(prefix) && shape.test(id.slice(prefix.length)) && !keep.has(id);
      });
      const out = { forensic: 0, super: 0 };
      const del = db.prepare("DELETE FROM entities WHERE row_id=?");
      for (const r of doomed) {
        if (!del.run(r.row_id).changes) continue;
        if (r.kind === "forensicTimeline") out.forensic++;
        else out.super++;
      }
      for (const [kind, n] of [["forensicTimeline", out.forensic], ["superTimeline", out.super]]) {
        if (n) db.prepare("UPDATE entity_counts SET count=max(count-?, 0) WHERE kind=?").run(n, kind);
      }
      if (out.super) {
        const ids = JSON.stringify(doomed.filter((r) => r.kind === "superTimeline").map((r) => r.entity_id));
        for (const table of ["super_labels", "super_set_aside", "super_protected"]) {
          db.prepare("DELETE FROM " + table + " WHERE event_id IN (SELECT value FROM json_each(?))").run(ids);
        }
        bumpSuperGeneration(db);
        stampSuperContent(db);
      }
      return out;
    });
  } finally {
    db.close();
  }
}
`;
