// The person sign-in record's side of the case SQLite worker (#4386). Spliced into
// caseSqliteWorker.ts's WORKER_SOURCE as plain text, after caseSqliteWorkerSignIns.ts:
// openDatabase, withTransaction, appendKindRows, cloudPageLimit, CLOUD_INACTIVE_BATCHES_SQL and
// SIGN_IN_BATCH_LIKE are in scope. Keep it backtick-free.
//
// One row (kind personSignIn) per sign-in. It names the upload that first stated it (holdBatch); each
// later upload that states it adds a hold row (personSignInHold, same entity id), so a log is not
// written twice. A row is hidden only while every holder's batch is off, so Undo and Redo work as
// they do for the sign-in store. Nothing prunes it.

export const PERSON_SIGN_IN_WORKER_SOURCE = String.raw`
// Some holder of row e (the sign-in row) is on.
const PERSON_SIGN_IN_ON =
  "(coalesce(json_extract(e.payload, '$.holdBatch') IN (" + CLOUD_INACTIVE_BATCHES_SQL + "), 0)=0 " +
  "OR EXISTS(SELECT 1 FROM entities h INDEXED BY entities_id_idx WHERE h.kind='personSignInHold' " +
  "AND h.entity_id=e.entity_id AND coalesce(json_extract(h.payload, '$.holdBatch') IN (" +
  CLOUD_INACTIVE_BATCHES_SQL + "), 0)=0))";

function personSignInsAppend(dbPath, entities, batch, label, pending) {
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const stored = db.prepare(
        "SELECT json_extract(payload, '$.holdBatch') AS batch FROM entities INDEXED BY entities_id_idx " +
        "WHERE kind='personSignIn' AND entity_id=? LIMIT 1"
      );
      const holding = db.prepare(
        "SELECT 1 FROM entities INDEXED BY entities_id_idx WHERE kind='personSignInHold' " +
        "AND entity_id=? AND json_extract(payload, '$.holdBatch')=? LIMIT 1"
      );
      // In view already. A row only undone uploads hold comes back with this one.
      const seen = db.prepare(
        "SELECT 1 FROM entities e INDEXED BY entities_id_idx WHERE e.kind='personSignIn' AND e.entity_id=? " +
        "AND " + PERSON_SIGN_IN_ON + " LIMIT 1"
      );
      const fresh = new Map();
      const holds = new Map();
      let brought = 0;
      for (const entity of entities || []) {
        if (fresh.has(entity.id) || holds.has(entity.id)) continue;
        const known = stored.get(entity.id);
        if (!known) {
          fresh.set(entity.id, { ...entity, holdBatch: batch });
          brought++;
          continue;
        }
        if (known.batch === batch || holding.get(entity.id, batch)) continue;
        if (!seen.get(entity.id)) brought++;
        holds.set(entity.id, { id: entity.id, holdBatch: batch });
      }
      if (!fresh.size && !holds.size) return 0;
      const known = db.prepare(
        "SELECT 1 FROM entities WHERE kind='cloudRecordBatch' AND entity_id=? LIMIT 1"
      ).get(batch);
      if (!known) appendKindRows(db, "cloudRecordBatch", [
        { id: batch, asset: label, inactive: false, pending: pending === true },
      ]);
      if (fresh.size) appendKindRows(db, "personSignIn", [...fresh.values()]);
      if (holds.size) appendKindRows(db, "personSignInHold", [...holds.values()]);
      return brought;
    });
  } finally {
    db.close();
  }
}

// An attempt that brought nothing into view leaves no batch: it is not an Undo step of its own.
function personSignInsForget(dbPath, batch) {
  if (!existsSync(dbPath)) return 0;
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const counted = db.prepare("UPDATE entity_counts SET count=count-? WHERE kind=?");
      const holds = db.prepare(
        "DELETE FROM entities WHERE kind='personSignInHold' AND json_extract(payload, '$.holdBatch')=?"
      ).run(batch).changes;
      counted.run(Number(holds), "personSignInHold");
      const rows = db.prepare("DELETE FROM entities WHERE kind='cloudRecordBatch' AND entity_id=?").run(batch).changes;
      counted.run(Number(rows), "cloudRecordBatch");
      return Number(holds);
    });
  } finally {
    db.close();
  }
}

// Leaves out rows whose every holder is switched off. A case with nothing undone adds no clause.
function personSignInHidden(db) {
  const off = db.prepare(CLOUD_INACTIVE_BATCHES_SQL + " AND entity_id LIKE ? LIMIT 1").get(SIGN_IN_BATCH_LIKE);
  return off ? " AND " + PERSON_SIGN_IN_ON : "";
}

// Oldest first, keyset-paged on (time, row).
function personSignInPage(dbPath, after, limit) {
  if (!existsSync(dbPath)) return { signIns: [], next: null };
  const db = openDatabase(dbPath);
  try {
    const from = after && Number.isFinite(Number(after.ms)) ? after : null;
    const bounded = cloudPageLimit(limit);
    const rows = db.prepare(
      "SELECT e.row_id, e.timestamp_ms, e.payload FROM entities e INDEXED BY entities_time_idx " +
      "WHERE e.kind='personSignIn'" +
      (from ? " AND (e.timestamp_ms, e.row_id) > (?, ?)" : "") +
      personSignInHidden(db) + " ORDER BY e.timestamp_ms, e.row_id LIMIT ?"
    ).all(...(from ? [Number(from.ms), Number(from.rowId)] : []), bounded + 1);
    const page = rows.slice(0, bounded);
    const last = page[page.length - 1];
    return {
      signIns: page.map((row) => ({ ...JSON.parse(row.payload), holdBatch: undefined })),
      next: rows.length > bounded ? { ms: Number(last.timestamp_ms), rowId: Number(last.row_id) } : null,
    };
  } finally {
    db.close();
  }
}

function personSignInCount(dbPath) {
  if (!existsSync(dbPath)) return 0;
  const db = openDatabase(dbPath);
  try {
    return Number(db.prepare(
      "SELECT count(*) AS n FROM entities e WHERE e.kind='personSignIn'" + personSignInHidden(db)
    ).get().n);
  } finally {
    db.close();
  }
}

function dispatchPersonSignIns(message) {
  switch (message.op) {
    case "personSignInsAppend": return personSignInsAppend(message.dbPath, message.entities, message.batch, message.label, message.pending);
    case "personSignInsForget": return personSignInsForget(message.dbPath, message.batch);
    case "personSignInPage": return personSignInPage(message.dbPath, message.after, message.limit);
    case "personSignInCount": return personSignInCount(message.dbPath);
    default: throw new Error("unknown SQLite worker operation: " + message.op);
  }
}
`;
