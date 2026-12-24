// The super-timeline's content key: what makes two rows the same observation to the dedup. Spliced
// into caseSqliteWorker.ts's WORKER_SOURCE as plain text beside SUPER_WORKER_SOURCE, which uses it
// (as do the relink and adopt fragments). Keep it backtick-free: the fragment is a String.raw template.
import { SUPER_KEYLESS_NOTE_NAMES, UNNAMED_SUFFIX_OPENERS } from "./derivedNoteNames.js";

export const SUPER_KEY_WORKER_SOURCE = String.raw`
const SUPER_KEYLESS_NOTES = new Set(${JSON.stringify(SUPER_KEYLESS_NOTE_NAMES)});

// "host source" and the suffixes with no registered name stay part of the key.
const SUPER_KEPT_SUFFIX = new RegExp("^(?:\\[host source:|" + ${JSON.stringify(UNNAMED_SUFFIX_OPENERS)} + ")");

// The closed notes and suffixes of a text, in order. Read as noteSpans does (aiPartnerNote.ts): a
// body may hold brackets of its own.
function superNoteSpans(text) {
  const spans = [];
  for (let start = text.indexOf("["); start >= 0; start = text.indexOf("[", start + 1)) {
    const head = text.slice(start, start + 260);
    const name = /^\[([^\[\]:]+):/.exec(head);
    const keyless = !!name && SUPER_KEYLESS_NOTES.has(name[1]);
    if (!keyless && !SUPER_KEPT_SUFFIX.test(head)) continue;
    let depth = 0;
    let close = start;
    while (close < text.length) {
      const ch = text[close++];
      if (ch === "[") depth++;
      else if (ch === "]" && --depth === 0) break;
    }
    if (depth !== 0) continue;
    spans.push({ start, end: close, keyless });
    start = close - 1;
  }
  return spans;
}

// The text without the notes a later pass can add (#4086). Those are appended, so only the run at the
// END of the text is read: the same words in the middle are the source's own, and two records that
// differ there are two rows.
function superWithoutNotes(text) {
  const spans = superNoteSpans(text);
  let head = text.length;
  let kept = "";
  let stripped = false;
  for (let i = spans.length - 1; i >= 0; i--) {
    const span = spans[i];
    if (text.slice(span.end, head).trim() !== "") break;
    if (span.keyless) stripped = true;
    else kept = " " + text.slice(span.start, span.end) + kept;
    head = span.start;
  }
  return !stripped ? text : (text.slice(0, head).trimEnd() + kept).trim();
}

// The pre-#2140 content key: timestamp + description + host. Still what a row WITHOUT a source
// record id is keyed on, and what every row stored before #2140 holds in content_key.
function superBaseContentKey(event) {
  // A derived note (a rule's match, the named-location label #4054) comes from the case, not from the
  // record, and a row can be stored with it, without it or with an older one (#4086): it is not part
  // of the row's identity.
  // The named-location label (#4054) leaves wherever it stands, as stored keys already have it.
  const corroboration = /(?<!\s)\s*\[corroborated by \d+ sources?:[^\]]*\]\s*$/i;
  const labelled = String((event && event.description) || "")
    .replace(/(?<!\s)\s*\[named location: [^[\]]*\]/g, "")
    .replace(corroboration, "");
  const description = superWithoutNotes(labelled).replace(corroboration, "").trim();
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

// Once per case database (#4086): rows stored before the other notes left the content key.
function rekeyNoteRows(db) {
  if (db.prepare("SELECT 1 AS x FROM storage_meta WHERE key='super_note_keys'").get()) return;
  const rows = db.prepare(
    "SELECT row_id, content_key FROM entities WHERE kind='superTimeline' AND content_key LIKE '%[%:%'"
  ).all();
  const read = db.prepare("SELECT payload FROM entities WHERE row_id=?");
  const update = db.prepare("UPDATE entities SET content_key=? WHERE row_id=?");
  // A stored key ends in the host, so its notes are not at its end: the row's text decides.
  for (const row of rows) {
    const key = String(row.content_key);
    if (!superNoteSpans(key).some((span) => span.keyless)) continue;
    const next = superContentKey(JSON.parse(read.get(row.row_id).payload));
    if (next !== key) update.run(next, row.row_id);
  }
  db.prepare("INSERT INTO storage_meta(key,value) VALUES('super_note_keys','1')").run();
}
`;
