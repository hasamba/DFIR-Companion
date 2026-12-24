// The cloud-record reads of the case SQLite worker (#2301). Spliced into caseSqliteWorker.ts's
// WORKER_SOURCE as plain text, like caseSqliteWorkerRows.ts: everything here runs inside the worker
// thread with that file's helpers in scope (openDatabase, existsSync, withTransaction). Keep it
// backtick-free.
//
// All three stores live in the generic kind-based entities table, so no schema change:
//  - cloudRecordMember: one row per (aggregated event group, source record). The group key is the
//    projected host column, so a page is one (kind, host, row_id) index range — never a scan, and
//    never the whole member list in memory, however many records one event stands for.
// #2584: answered from entities_cloud_inactive_idx (caseSqliteSchema.ts) — one probe, not a parse of
// the batch row every file the case ever imported left. tests/analysis/entityRowsPlan.test.ts pins it.
export const CLOUD_INACTIVE_BATCHES_SQL =
  "SELECT entity_id FROM entities WHERE kind='cloudRecordBatch' AND json_extract(payload, '$.inactive')=1";

export const CLOUD_WORKER_SOURCE =
  "const CLOUD_INACTIVE_BATCHES_SQL = " +
  JSON.stringify(CLOUD_INACTIVE_BATCHES_SQL) +
  ";\n" +
  String.raw`
const CLOUD_PAGE_MAX = 5000;

function cloudPageLimit(limit) {
  const n = Math.floor(Number(limit));
  return Number.isFinite(n) && n > 0 ? Math.min(CLOUD_PAGE_MAX, n) : 500;
}

function cloudMembersPage(dbPath, group, afterRowId, limit) {
  if (!existsSync(dbPath) || typeof group !== "string" || !group) return { members: [], next: null, total: 0 };
  const db = openDatabase(dbPath);
  try {
    const bounded = cloudPageLimit(limit);
    const after = Number.isFinite(Number(afterRowId)) ? Number(afterRowId) : 0;
    const rows = db.prepare(
      "SELECT row_id, payload FROM entities INDEXED BY entities_host_idx " +
      "WHERE kind='cloudRecordMember' AND host=? AND row_id>? ORDER BY row_id LIMIT ?"
    ).all(group, after, bounded + 1);
    const total = Number(db.prepare(
      "SELECT count(*) AS n FROM entities INDEXED BY entities_host_idx WHERE kind='cloudRecordMember' AND host=?"
    ).get(group).n);
    const page = rows.slice(0, bounded);
    const members = page.map((row) => {
      const p = JSON.parse(row.payload);
      return { ref: p.ref, ...(p.locator ? { locator: p.locator } : {}) };
    });
    const next = rows.length > bounded ? Number(page[page.length - 1].row_id) : null;
    return { members, next, total };
  } finally {
    db.close();
  }
}

// Rows of one kind inside the caller's transaction — appendEntities' body without its own transaction.
function appendKindRows(db, kind, entities) {
  const writer = createEntityWriter(db);
  let ordinal = Number(db.prepare("SELECT coalesce(max(ordinal), -1) AS n FROM entities WHERE kind=?").get(kind).n) + 1;
  for (const entity of entities) writer.insert(entityProjection(kind, entity, ordinal++), entity);
  db.prepare(
    "INSERT INTO entity_counts(kind, count) VALUES(?, ?) " +
    "ON CONFLICT(kind) DO UPDATE SET count=entity_counts.count+excluded.count"
  ).run(kind, entities.length);
}

// #2339: group -> member rows, skipping a member already stored. A crash replay of a streamed page
// writes the same group keys and members again; the member identity (ref + payload hash) is the
// row's entity_id, so the check is one (kind, entity_id) index probe per member, filtered by group
// (host) — no read-time dedup, the page and its count stay one index range.
// #2353: rows written before #2339 carry no entity_id, so first give them the same key, in this
// transaction. The id-less rows are one (kind, entity_id IS NULL) range of entities_id_idx: the
// first append on a case backfills them all once, every later one finds the range empty. Only
// entity_id changes, so the payload-update journal triggers do not fire.
function cloudMembersAppend(dbPath, entities) {
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const kind = "cloudRecordMember";
      db.prepare(
        "UPDATE entities SET entity_id = json_extract(payload, '$.ref') || char(10) || " +
        "coalesce(json_extract(payload, '$.payloadHash'), '') WHERE kind=? AND entity_id IS NULL"
      ).run(kind);
      const stored = db.prepare(
        "SELECT 1 FROM entities INDEXED BY entities_id_idx WHERE kind=? AND entity_id=? AND host=? LIMIT 1"
      );
      const writer = createEntityWriter(db);
      let ordinal = Number(db.prepare("SELECT coalesce(max(ordinal), -1) AS n FROM entities WHERE kind=?").get(kind).n) + 1;
      let added = 0;
      for (const entity of entities || []) {
        const key = String(entity.ref) + "\n" + (entity.payloadHash || "");
        if (stored.get(kind, key, entity.asset)) continue;
        writer.insert({ ...entityProjection(kind, entity, ordinal++), entityId: key }, entity);
        added++;
      }
      if (added) db.prepare(
        "INSERT INTO entity_counts(kind, count) VALUES(?, ?) " +
        "ON CONFLICT(kind) DO UPDATE SET count=entity_counts.count+excluded.count"
      ).run(kind, added);
      return added;
    });
  } finally {
    db.close();
  }
}

// #2301: ledger rows AND their batch's ownership row in ONE transaction, so a ledger row can never
// exist without the batch an undo checkpoint claims by the import's stored file name (host column).
// #2305: the configuration-snapshot observations (cloudStateStore.ts) share the batch rows, so one
// Undo forgets both; only these two kinds may be written this way.
const CLOUD_LEDGER_KINDS = ["cloudRecord", "cloudStateObservation"];

// #4091: a batch that is off belongs to a dead or undone attempt whose rows are not in the case. An
// append under the same id (a resumed job) starts it again from nothing.
function discardBatch(db, batch) {
  const counted = db.prepare("UPDATE entity_counts SET count=count-? WHERE kind=?");
  for (const kind of CLOUD_LEDGER_KINDS) {
    const gone = db.prepare(
      "DELETE FROM entities WHERE kind=? AND json_extract(payload, '$.importBatch')=?"
    ).run(kind, batch).changes;
    if (gone) counted.run(Number(gone), kind);
  }
  const rows = db.prepare("DELETE FROM entities WHERE kind='cloudRecordBatch' AND entity_id=?").run(batch).changes;
  counted.run(Number(rows), "cloudRecordBatch");
}

function cloudLedgerAppend(dbPath, entities, batch, label, kind) {
  const rowKind = kind === undefined ? "cloudRecord" : kind;
  if (!CLOUD_LEDGER_KINDS.includes(rowKind)) throw new Error("cloudLedgerAppend does not write " + rowKind);
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const known = db.prepare(
        "SELECT coalesce(json_extract(payload, '$.inactive'), 0) AS off FROM entities " +
        "WHERE kind='cloudRecordBatch' AND entity_id=? LIMIT 1"
      ).get(batch);
      if (known && known.off) discardBatch(db, batch);
      if (!known || known.off) appendKindRows(db, "cloudRecordBatch", [{ id: batch, asset: label, inactive: false }]);
      appendKindRows(db, rowKind, entities || []);
      return (entities || []).length;
    });
  } finally {
    db.close();
  }
}

function cloudBatchesForLabels(dbPath, labels) {
  if (!existsSync(dbPath) || !Array.isArray(labels) || !labels.length) return [];
  const db = openDatabase(dbPath);
  try {
    return db.prepare(
      "SELECT entity_id FROM entities INDEXED BY entities_host_idx WHERE kind='cloudRecordBatch' " +
      "AND host IN (SELECT value FROM json_each(?)) " +
      // #4063, #4084: an inactive batch is a dead or undone attempt's; a new undo step never claims it,
      // so Redo can never switch it back on.
      "AND coalesce(json_extract(payload, '$.inactive'), 0)=0 ORDER BY row_id"
    ).all(JSON.stringify(labels)).map((row) => row.entity_id);
  } finally {
    db.close();
  }
}

function cloudInactiveBatches(dbPath) {
  if (!existsSync(dbPath)) return [];
  const db = openDatabase(dbPath);
  try {
    return db.prepare(CLOUD_INACTIVE_BATCHES_SQL).all().map((row) => row.entity_id);
  } finally {
    db.close();
  }
}

function cloudBatchesSetInactive(dbPath, batches, inactive) {
  if (!existsSync(dbPath) || !Array.isArray(batches) || !batches.length) return 0;
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const changed = Number(db.prepare(
        "UPDATE entities SET payload=json_set(payload, '$.inactive', json(?)) WHERE kind='cloudRecordBatch' " +
        "AND entity_id IN (SELECT value FROM json_each(?))"
      ).run(inactive ? "true" : "false", JSON.stringify(batches)).changes || 0);
      signInWindowAfterSwitch(db, batches);
      return changed;
    });
  } finally {
    db.close();
  }
}

function dispatchCloud(message) {
  switch (message.op) {
    case "cloudLedgerAppend": return cloudLedgerAppend(message.dbPath, message.entities, message.batch, message.label, message.kind);
    case "cloudBatchesForLabels": return cloudBatchesForLabels(message.dbPath, message.labels);
    case "cloudInactiveBatches": return cloudInactiveBatches(message.dbPath);
    case "cloudBatchesSetInactive": return cloudBatchesSetInactive(message.dbPath, message.batches, message.inactive);
    case "cloudMembersAppend": return cloudMembersAppend(message.dbPath, message.entities);
    case "cloudMembersPage": return cloudMembersPage(message.dbPath, message.group, message.afterRowId, message.limit);
    default: return dispatchSignIns(message);
  }
}
`;
