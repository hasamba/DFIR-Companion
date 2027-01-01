// The person sign-in record's side of the case SQLite worker (#4386). Spliced into
// caseSqliteWorker.ts's WORKER_SOURCE as plain text, after caseSqliteWorkerSignIns.ts:
// openDatabase, withTransaction, appendKindRows, cloudPageLimit, CLOUD_INACTIVE_BATCHES_SQL and
// SIGN_IN_BATCH_LIKE are in scope. Keep it backtick-free.
//
// One row (kind personSignIn) per sign-in. It names the upload that first stated it (holdBatch); each
// later upload that states it adds a hold row (personSignInHold, same entity id), so a log is not
// written twice. A copy that differs is kept on its hold row (copy, marked asset "copy"), and a row
// reads as the merge of the copies its live uploads supplied, whichever came first. It is hidden only
// while every holder's batch is off, so Undo and Redo work as they do for the sign-in store. Nothing
// prunes it.

export const PERSON_SIGN_IN_WORKER_SOURCE = String.raw`
// Some holder of row e (the sign-in row) is on.
const PERSON_SIGN_IN_ON =
  "(coalesce(json_extract(e.payload, '$.holdBatch') IN (" + CLOUD_INACTIVE_BATCHES_SQL + "), 0)=0 " +
  "OR EXISTS(SELECT 1 FROM entities h INDEXED BY entities_id_idx WHERE h.kind='personSignInHold' " +
  "AND h.entity_id=e.entity_id AND coalesce(json_extract(h.payload, '$.holdBatch') IN (" +
  CLOUD_INACTIVE_BATCHES_SQL + "), 0)=0))";

// What an upload stated, without the store's own fields: equal text is an identical copy.
function personSignInCopy(entity) {
  const names = Object.keys(entity)
    .filter((k) => k !== "id" && k !== "holdBatch" && entity[k] !== undefined).sort();
  return JSON.stringify(Object.fromEntries(names.map((k) => [k, entity[k]])));
}

// The copies the live uploads supplied. A hold without a copy states the row's own.
function personSignInLive(base, holds, off) {
  const on = holds.filter((h) => !off.has(h.holdBatch));
  const own = !off.has(base.holdBatch) || on.some((h) => !h.copy);
  const copies = on.filter((h) => h.copy).map((h) => personSignInCopy(h.copy));
  return own ? [personSignInCopy(base), ...copies] : copies;
}

// Field by field, the fullest copy first; ties by text, so upload order never decides.
function personSignInMerged(copies) {
  const ranked = [...new Set(copies)].map((text) => ({ text, value: JSON.parse(text) }))
    .sort((a, b) => Object.keys(b.value).length - Object.keys(a.value).length || (a.text < b.text ? -1 : 1));
  return Object.assign({}, ...ranked.reverse().map((r) => r.value));
}

function personSignInReaders(db) {
  const row = db.prepare(
    "SELECT payload FROM entities INDEXED BY entities_id_idx WHERE kind='personSignIn' AND entity_id=? LIMIT 1"
  );
  const held = db.prepare(
    "SELECT payload FROM entities INDEXED BY entities_id_idx WHERE kind='personSignInHold' AND entity_id=?"
  );
  const off = new Set(db.prepare(CLOUD_INACTIVE_BATCHES_SQL).all().map((r) => r.entity_id));
  return {
    off,
    base: (id) => { const found = row.get(id); return found ? JSON.parse(found.payload) : null; },
    holds: (id) => held.all(id).map((r) => JSON.parse(r.payload)),
  };
}

// The hold this upload adds to a stored sign-in (null when it already states this copy), and whether
// it brings something no live upload supplies.
function personSignInHoldFor(base, holds, entity, batch, off) {
  const text = personSignInCopy(entity);
  const same = text === personSignInCopy(base);
  const mine = holds.filter((h) => h.holdBatch === batch);
  const stated = same
    ? base.holdBatch === batch || mine.some((h) => !h.copy)
    : mine.some((h) => h.copy && personSignInCopy(h.copy) === text);
  if (stated) return null;
  const extra = same ? {} : { asset: "copy", copy: JSON.parse(text) };
  return {
    hold: { id: entity.id, holdBatch: batch, ...extra },
    brought: !personSignInLive(base, holds, off).includes(text),
  };
}

// The rows one chunk adds: first copies, and the holds of sign-ins the case already has.
function personSignInPlan(db, entities, batch) {
  const stored = personSignInReaders(db);
  const fresh = new Map();
  const holds = new Map();
  let brought = 0;
  for (const entity of entities) {
    const base = fresh.get(entity.id) || stored.base(entity.id);
    if (!base) {
      fresh.set(entity.id, { ...entity, holdBatch: batch });
      brought++;
      continue;
    }
    const mine = holds.get(entity.id) || [];
    const all = fresh.has(entity.id) ? mine : [...stored.holds(entity.id), ...mine];
    const added = personSignInHoldFor(base, all, entity, batch, stored.off);
    if (!added) continue;
    if (added.brought) brought++;
    holds.set(entity.id, [...mine, added.hold]);
  }
  return { fresh: [...fresh.values()], holds: [...holds.values()].flat(), brought };
}

function personSignInsAppend(dbPath, entities, batch, label, pending) {
  const db = openDatabase(dbPath);
  try {
    return withTransaction(db, () => {
      const { fresh, holds, brought } = personSignInPlan(db, entities || [], batch);
      if (!fresh.length && !holds.length) return 0;
      const known = db.prepare(
        "SELECT 1 FROM entities WHERE kind='cloudRecordBatch' AND entity_id=? LIMIT 1"
      ).get(batch);
      if (!known) appendKindRows(db, "cloudRecordBatch", [
        { id: batch, asset: label, inactive: false, pending: pending === true },
      ]);
      if (fresh.length) appendKindRows(db, "personSignIn", fresh);
      if (holds.length) appendKindRows(db, "personSignInHold", holds);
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

// The page's rows as the live uploads state them. A case with no differing copy reads rows as stored.
function personSignInRows(db, rows) {
  const stored = rows.map((row) => JSON.parse(row.payload));
  const differs = db.prepare(
    "SELECT 1 FROM entities INDEXED BY entities_host_idx WHERE kind='personSignInHold' AND host='copy' LIMIT 1"
  ).get();
  if (!differs) return stored.map((entity) => ({ ...entity, holdBatch: undefined }));
  const read = personSignInReaders(db);
  return stored.map((base) => ({
    ...personSignInMerged(personSignInLive(base, read.holds(base.id), read.off)),
    id: base.id,
  }));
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
      signIns: personSignInRows(db, page),
      next: rows.length > bounded ? { ms: Number(last.timestamp_ms), rowId: Number(last.row_id) } : null,
    };
  } finally {
    db.close();
  }
}

// The rows that are not sign-ins (asset "mark"), through the host index.
function personSignInMarks(dbPath) {
  if (!existsSync(dbPath)) return [];
  const db = openDatabase(dbPath);
  try {
    return personSignInRows(db, db.prepare(
      "SELECT e.payload FROM entities e INDEXED BY entities_host_idx " +
      "WHERE e.kind='personSignIn' AND e.host='mark'" + personSignInHidden(db)
    ).all());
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

// Moves with every change to what the three reads above can return (#4427): rows and holds are only
// added or deleted (a differing copy is a new hold), each attempt has its own batch, and a batch is
// switched by its inactive flag, which can go back (Redo), so the switches are counted too
// (caseSqliteSchema.ts). Settling a batch moves nothing. A read runs in one transaction.
function personSignInStamp(dbPath) {
  if (!existsSync(dbPath)) return "";
  const db = openDatabase(dbPath);
  try {
    const rows = db.prepare(
      "SELECT kind, count(*) AS n, max(row_id) AS top FROM entities " +
      "WHERE kind IN ('personSignIn', 'personSignInHold') GROUP BY kind ORDER BY kind"
    ).all();
    const batches = db.prepare(
      "SELECT entity_id, json_extract(payload, '$.inactive')=1 AS off FROM entities INDEXED BY entities_id_idx " +
      "WHERE kind='cloudRecordBatch' AND entity_id >= 'signin:person:' AND entity_id < 'signin:person;' " +
      "ORDER BY entity_id"
    ).all();
    const switches = db.prepare("SELECT value FROM storage_meta WHERE key='person_batch_switches'").get();
    return JSON.stringify([
      rows.map((r) => [r.kind, Number(r.n), Number(r.top)]),
      batches.map((b) => [b.entity_id, Number(b.off)]),
      switches ? String(switches.value) : "0",
    ]);
  } finally {
    db.close();
  }
}

function dispatchPersonSignIns(message) {
  switch (message.op) {
    case "personSignInsAppend": return personSignInsAppend(message.dbPath, message.entities, message.batch, message.label, message.pending);
    case "personSignInsForget": return personSignInsForget(message.dbPath, message.batch);
    case "personSignInPage": return personSignInPage(message.dbPath, message.after, message.limit);
    case "personSignInMarks": return personSignInMarks(message.dbPath);
    case "personSignInStamp": return personSignInStamp(message.dbPath);
    case "personSignInCount": return personSignInCount(message.dbPath);
    default: throw new Error("unknown SQLite worker operation: " + message.op);
  }
}
`;
