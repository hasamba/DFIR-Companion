// The super-timeline's adopt step for ledgered log rows (#3361), spliced into caseSqliteWorker.ts's
// WORKER_SOURCE after SUPER_WORKER_SOURCE, so it runs inside the worker thread with that fragment's
// helpers in scope (superContentKey, superLogGroup) and the worker's own (entityProjection,
// CLOUD_INACTIVE_BATCHES_SQL). Keep it backtick-free: the fragment is a String.raw template.
//
// A log importer's group names its import: "log-<idPrefix>:<hash>" or, for Hayabusa and Chainsaw,
// "log-<parser>.<idPrefix>:<hash>", where <idPrefix> is also the import's record-ledger batch. Two
// groups key apart in the raw record (#3294), so an import that is undone (its batch forgotten) and
// then imported again would add every row a second time under the new group: Undo keeps the raw
// record's rows. An incoming row whose stored twin differs ONLY in a forgotten batch is the same
// source records coming back, so it adopts that row instead: the stored row takes the incoming
// group and is keyed on it, and the incoming row is dropped like any content duplicate (and becomes
// a #2619 relink candidate). A twin whose batch is still remembered is a different export's records
// and stays apart, as #3294 requires.
export const SUPER_ADOPT_WORKER_SOURCE = String.raw`
const SUPER_LOG_GROUP_SHAPE = /^(log-(?:hayabusa\.|chainsaw\.)?)([^:]+)(:[0-9a-f]+)$/;

// The ledger batches an Undo forgot (#2301) — the import prefixes a log group may name.
function superForgottenBatches(db) {
  return db.prepare(CLOUD_INACTIVE_BATCHES_SQL).all().map((row) => String(row.entity_id));
}

// The content keys of the event's twins under each forgotten batch, or [] for a row with no log group.
function superForgottenTwinKeys(event, forgotten) {
  const group = superLogGroup(event);
  const parts = group ? SUPER_LOG_GROUP_SHAPE.exec(group) : null;
  if (!parts) return [];
  const keys = [];
  for (const batch of forgotten) {
    if (batch === parts[2]) continue;
    const twin = { ...event, sourceRecords: { ...event.sourceRecords, group: parts[1] + batch + parts[3] } };
    keys.push(superContentKey(twin));
  }
  return keys;
}

// Builds the adopter one append uses. adopt(event) rewrites the stored twin onto the incoming group
// and returns true, or returns false when there is none. Prepared once per append; a case with no
// forgotten batch (no Undo of a ledgered import) pays one query and nothing per row.
function superForgottenAdopter(db, writer) {
  const forgotten = superForgottenBatches(db);
  if (!forgotten.length) return () => false;
  const find = db.prepare(
    "SELECT row_id, ordinal, payload FROM entities WHERE kind='superTimeline' AND content_key=? ORDER BY row_id LIMIT 1"
  );
  return (event) => {
    for (const key of superForgottenTwinKeys(event, forgotten)) {
      const row = find.get(key);
      if (!row) continue;
      let stored;
      try { stored = JSON.parse(row.payload); } catch { continue; }
      const adopted = { ...stored, sourceRecords: event.sourceRecords };
      writer.update(row.row_id, entityProjection("superTimeline", adopted, row.ordinal, superContentKey(adopted)), adopted);
      return true;
    }
    return false;
  };
}
`;
