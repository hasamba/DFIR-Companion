// The super-timeline's content key: what makes two rows the same observation to the dedup. Spliced
// into caseSqliteWorker.ts's WORKER_SOURCE as plain text beside SUPER_WORKER_SOURCE, which uses it
// (as do the relink and adopt fragments). Keep it backtick-free: the fragment is a String.raw template.
export const SUPER_KEY_WORKER_SOURCE = String.raw`
// The pre-#2140 content key: timestamp + description + host. Still what a row WITHOUT a source
// record id is keyed on, and what every row stored before #2140 holds in content_key.
function superBaseContentKey(event) {
  // The named-location label (#4054) is derived from the case, not from the record, and a row can be
  // stored with it, without it or with an older one: it is not part of the row's identity.
  const description = String((event && event.description) || "")
    .replace(/(?<!\s)\s*\[named location: [^[\]]*\]/g, "")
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

// Once per case database (#4054): rows stored before the label left the content key hold it there.
function rekeyLocationRows(db) {
  if (db.prepare("SELECT 1 AS x FROM storage_meta WHERE key='super_location_keys'").get()) return;
  const rows = db.prepare(
    "SELECT row_id, payload FROM entities WHERE kind='superTimeline' AND content_key LIKE '%[named location: %'"
  ).all();
  const update = db.prepare("UPDATE entities SET content_key=? WHERE row_id=?");
  for (const row of rows) update.run(superContentKey(JSON.parse(row.payload)), row.row_id);
  db.prepare("INSERT INTO storage_meta(key,value) VALUES('super_location_keys','1')").run();
}
`;
