// The sign-in store's side of the case SQLite worker (#1104, #2301, #4063). Spliced into
// caseSqliteWorker.ts's WORKER_SOURCE as plain text, like caseSqliteWorkerCloud.ts, and after it:
// openDatabase, withTransaction, appendKindRows and CLOUD_INACTIVE_BATCHES_SQL are in scope. Keep it
// backtick-free.
//
// An observation (kind authObservation) is one row however many uploads hold it. Each upload that
// does has a hold row (kind authObservationHold, same entity id) naming its batch, and that batch has
// a cloudRecordBatch row under the upload's stored file name, so the undo checkpoint claims it and
// Undo/Redo switch it like the record ledger's (cloudRecordStore.ts). An observation is hidden only
// when it has holds and every hold's batch is off. One stored before holds existed has none, is never
// given one, and so is always visible.

// A sign-in batch never looks like a record-ledger batch: the start-up recovery passes read those as
// proof the ledger committed.
export const SIGN_IN_BATCH_PREFIX = "signin:";

export const SIGN_IN_WORKER_SOURCE =
  "const SIGN_IN_BATCH_LIKE = " +
  JSON.stringify(SIGN_IN_BATCH_PREFIX + "%") +
  ";\n" +
  String.raw`
const SIGN_IN_HOLDS = "SELECT 1 FROM entities h WHERE h.kind='authObservationHold' AND h.entity_id=e.entity_id";

// The WHERE clause that hides undone sign-ins, and the payload column that answers with the first
// remaining holder's own copy. A case with nothing undone reads exactly as before.
function signInVisibility(db) {
  // Only a switched-off sign-in batch can hide a row; an undone record-ledger batch alone cannot.
  const off = db.prepare(CLOUD_INACTIVE_BATCHES_SQL + " AND entity_id LIKE ? LIMIT 1").get(SIGN_IN_BATCH_LIKE);
  if (!off) return { where: "", payload: "e.payload" };
  const inactive = " json_extract(h.payload, '$.holdBatch') IN (" + CLOUD_INACTIVE_BATCHES_SQL + ")";
  // Gathered once per query: only a sign-in with a switched-off holder needs the per-row lookups.
  const touched = "e.entity_id IN (SELECT h.entity_id FROM entities h " +
    "WHERE h.kind='authObservationHold' AND" + inactive + ")";
  const live = SIGN_IN_HOLDS + " AND NOT" + inactive;
  return {
    where: " AND (NOT " + touched + " OR EXISTS(" + live + "))",
    payload: "(CASE WHEN " + touched + " THEN coalesce((SELECT json_extract(x.payload, '$.observation') FROM (" +
      live.replace("SELECT 1", "SELECT h.payload, h.row_id") +
      " ORDER BY h.row_id LIMIT 1) x), e.payload) ELSE e.payload END)",
  };
}

function queryAuthObservationsWindow(dbPath, sinceMs, limit, sprayOnly) {
  if (!existsSync(dbPath)) return { entities: [], truncated: false };
  const db = openDatabase(dbPath);
  try {
    const boundedLimit = Math.max(0, Math.min(200000, Math.floor(limit)));
    const seen = signInVisibility(db);
    // Every predicate reads the payload this answers with: a remaining holder's copy can differ.
    const field = (name) => "json_extract(" + seen.payload + ", '$." + name + "')";
    // #2301: the spray reader's predicate runs BEFORE the cap, so newer MFA rows never crowd out failures.
    const spray = sprayOnly ? " AND " + field("outcome") + " IN ('failed','success') " +
      "AND coalesce(" + field("sourceIp") + ", '')<>'' " +
      // #4010: UAL logon copies are stored for sign-in-after-failures only, never counted as attempts.
      "AND coalesce(" + field("importer") + ", '')<>'m365-ual'" : "";
    const where = " FROM entities e WHERE e.kind='authObservation' AND e.timestamp_ms>=?" + spray + seen.where;
    const countRow = db.prepare("SELECT count(*) AS n" + where).get(sinceMs);
    const total = Number(countRow ? countRow.n : 0);
    const rows = db.prepare(
      "SELECT " + seen.payload + " AS payload" + where + " ORDER BY e.timestamp_ms DESC, e.row_id DESC LIMIT ?"
    ).all(sinceMs, boundedLimit);
    return {
      entities: rows.map((row) => JSON.parse(row.payload)),
      truncated: total > boundedLimit,
    };
  } finally {
    db.close();
  }
}

function authObservationsPage(dbPath, query) {
  if (!existsSync(dbPath)) return { observations: [], next: null };
  const db = openDatabase(dbPath);
  try {
    const q = query || {};
    const where = ["e.kind='authObservation'", "e.timestamp_ms>=?", "e.timestamp_ms<=?"];
    const params = [Number(q.sinceMs) || 0, Number.isFinite(Number(q.untilMs)) ? Number(q.untilMs) : 8.64e15];
    const seen = q.includeUndone ? { where: "", payload: "e.payload" } : signInVisibility(db);
    if (typeof q.tenant === "string" && q.tenant) {
      where.push("json_extract(" + seen.payload + ", '$.hostOrTenant')=?");
      params.push(q.tenant);
    }
    if (typeof q.account === "string" && q.account) {
      where.push("lower(json_extract(" + seen.payload + ", '$.account'))=?");
      params.push(q.account.trim().toLowerCase());
    }
    if (q.after && Number.isFinite(Number(q.after.ms)) && Number.isFinite(Number(q.after.rowId))) {
      where.push("(e.timestamp_ms>? OR (e.timestamp_ms=? AND e.row_id>?))");
      params.push(Number(q.after.ms), Number(q.after.ms), Number(q.after.rowId));
    }
    const bounded = cloudPageLimit(q.limit);
    const rows = db.prepare(
      "SELECT e.row_id, e.timestamp_ms, " + seen.payload + " AS payload " +
      "FROM entities e INDEXED BY entities_time_idx WHERE " + where.join(" AND ") + seen.where +
      " ORDER BY e.timestamp_ms, e.row_id LIMIT ?"
    ).all(...params, bounded + 1);
    const page = rows.slice(0, bounded);
    const last = page[page.length - 1];
    return {
      observations: page.map((row) => JSON.parse(row.payload)),
      next: rows.length > bounded ? { ms: Number(last.timestamp_ms), rowId: Number(last.row_id) } : null,
    };
  } finally {
    db.close();
  }
}

// A sign-in outside the retention window is set aside, not deleted (#4070): no reader reads that
// kind, its holds stay, and Undo of the upload whose later dates pushed it out brings it back.
const SIGN_IN_ASIDE = "authObservationAged";
const SIGN_IN_SPAN_KEY = "signInRetentionSpanMs";

function countSignIns(db, kind, delta) {
  if (!delta) return;
  db.prepare(
    "INSERT INTO entity_counts(kind, count) VALUES(?, max(?, 0)) " +
    "ON CONFLICT(kind) DO UPDATE SET count=max(entity_counts.count+?, 0)"
  ).run(kind, delta, delta);
}

// Back into the window: ordinals above every one in use, unique by row id.
function restoreSignIns(db, where, value) {
  const base = Number(db.prepare(
    "SELECT coalesce(max(ordinal), -1) AS n FROM entities WHERE kind='authObservation'"
  ).get().n) + 1;
  const moved = Number(db.prepare(
    "UPDATE entities SET kind='authObservation', ordinal=?+row_id WHERE kind=? AND " + where
  ).run(Math.max(0, base), SIGN_IN_ASIDE, value).changes || 0);
  countSignIns(db, "authObservation", moved);
  countSignIns(db, SIGN_IN_ASIDE, -moved);
}

// The window is counted back from the newest sign-in the case still has, so an undone upload's later
// dates neither set aside nor keep aside the ones that stay.
function applySignInWindow(db, spanMs) {
  const newest = db.prepare(
    "SELECT max(e.timestamp_ms) AS n FROM entities e WHERE e.kind IN ('authObservation', ?)" +
    signInVisibility(db).where
  ).get(SIGN_IN_ASIDE).n;
  if (newest === null || newest === undefined) return 0;
  const cut = Number(newest) - spanMs;
  // An older release stores a set-aside sign-in again: keep one row, the holds are by entity id.
  const doubled = Number(db.prepare(
    "DELETE FROM entities WHERE kind=? AND entity_id IN " +
    "(SELECT entity_id FROM entities WHERE kind='authObservation')"
  ).run(SIGN_IN_ASIDE).changes || 0);
  countSignIns(db, SIGN_IN_ASIDE, -doubled);
  restoreSignIns(db, "timestamp_ms>=?", cut);
  const moved = Number(db.prepare(
    "UPDATE entities SET kind=?, ordinal=-row_id WHERE kind='authObservation' AND timestamp_ms<?"
  ).run(SIGN_IN_ASIDE, cut).changes || 0);
  countSignIns(db, "authObservation", -moved);
  countSignIns(db, SIGN_IN_ASIDE, moved);
  return moved;
}

function pruneEntitiesBeforeNewest(dbPath, spanMs) {
  if (!existsSync(dbPath)) return 0;
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const moved = applySignInWindow(db, Number(spanMs));
      // Kept from the first time something is set aside: a later switch needs the span.
      if (moved || db.prepare("SELECT 1 FROM storage_meta WHERE key=?").get(SIGN_IN_SPAN_KEY)) {
        db.prepare(
          "INSERT INTO storage_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
        ).run(SIGN_IN_SPAN_KEY, String(Number(spanMs)));
      }
      return moved;
    });
  } finally {
    db.close();
  }
}

// Undo, Redo and a released attempt move the window at once, not at the next hourly prune. Runs
// inside the switch's own transaction.
function signInWindowAfterSwitch(db, batches) {
  if (!batches.some((batch) => String(batch).startsWith(SIGN_IN_BATCH_LIKE.slice(0, -1)))) return;
  const span = db.prepare("SELECT value FROM storage_meta WHERE key=?").get(SIGN_IN_SPAN_KEY);
  if (span) applySignInWindow(db, Number(span.value));
}

// Observations and their upload's holds in one transaction. "entities" are inserted when new;
// "shared" (sign-ins of records the case already holds) never are. A hold goes on a sign-in this
// call inserts, or on one that already has holds. A later holder keeps its own copy.
function authObservationsAppend(dbPath, entities, shared, batch, label, pending) {
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const exists = db.prepare(
        "SELECT 1 FROM entities INDEXED BY entities_id_idx WHERE kind=? AND entity_id=? LIMIT 1"
      );
      const holding = db.prepare(
        "SELECT 1 FROM entities INDEXED BY entities_id_idx WHERE kind='authObservationHold' " +
        "AND entity_id=? AND json_extract(payload, '$.holdBatch')=? LIMIT 1"
      );
      const fresh = new Map();
      const holds = new Map();
      const hold = (entity) => {
        if (!batch || holds.has(entity.id) || holding.get(entity.id, batch)) return;
        if (!exists.get("authObservationHold", entity.id)) return;
        holds.set(entity.id, { id: entity.id, holdBatch: batch, observation: entity });
      };
      for (const entity of entities || []) {
        if (fresh.has(entity.id)) continue;
        // Imported again while set aside: the same row comes back, never a second one (#4070).
        if (!exists.get("authObservation", entity.id) && exists.get(SIGN_IN_ASIDE, entity.id)) {
          restoreSignIns(db, "entity_id=?", entity.id);
        }
        if (exists.get("authObservation", entity.id)) hold(entity);
        else {
          fresh.set(entity.id, entity);
          if (batch) holds.set(entity.id, { id: entity.id, holdBatch: batch });
        }
      }
      for (const entity of shared || []) {
        const held = exists.get("authObservation", entity.id) || exists.get(SIGN_IN_ASIDE, entity.id);
        if (!fresh.has(entity.id) && held) hold(entity);
      }
      if (fresh.size) appendKindRows(db, "authObservation", [...fresh.values()]);
      if (holds.size) {
        const known = db.prepare(
          "SELECT 1 FROM entities WHERE kind='cloudRecordBatch' AND entity_id=? LIMIT 1"
        ).get(batch);
        if (!known) appendKindRows(db, "cloudRecordBatch", [
          { id: batch, asset: label, inactive: false, pending: pending === true },
        ]);
        appendKindRows(db, "authObservationHold", [...holds.values()]);
      }
      return fresh.size;
    });
  } finally {
    db.close();
  }
}

// The attempts still marked pending: their process may have stopped before the merge.
function signInPendingBatches(dbPath) {
  if (!existsSync(dbPath)) return [];
  const db = openDatabase(dbPath);
  try {
    return db.prepare(
      "SELECT entity_id AS batch, host AS label FROM entities WHERE kind='cloudRecordBatch' " +
      "AND json_extract(payload, '$.pending')=1"
    ).all().map((row) => ({ batch: row.batch, label: row.label }));
  } finally {
    db.close();
  }
}

function signInSettle(dbPath, batch) {
  if (!existsSync(dbPath)) return 0;
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => Number(db.prepare(
      "UPDATE entities SET payload=json_set(payload, '$.pending', json('false')) " +
      "WHERE kind='cloudRecordBatch' AND entity_id=?"
    ).run(batch).changes || 0));
  } finally {
    db.close();
  }
}

function dispatchSignIns(message) {
  switch (message.op) {
    case "authObservationsAppend": return authObservationsAppend(message.dbPath, message.entities, message.shared, message.batch, message.label, message.pending);
    case "signInPendingBatches": return signInPendingBatches(message.dbPath);
    case "signInSettle": return signInSettle(message.dbPath, message.batch);
    case "authObservationsPage": return authObservationsPage(message.dbPath, message.query);
    case "pruneEntitiesBeforeNewest": return pruneEntitiesBeforeNewest(message.dbPath, message.spanMs);
    default: throw new Error("unknown SQLite worker operation: " + message.op);
  }
}
`;
