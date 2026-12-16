// Worker-side (caseSqliteWorker.ts source): the whole-case state read.
//
// #3660: the whole-case load used to answer in ONE reply: the overview plus every forensic row,
// parsed in the worker and structured-cloned to the main thread. On a large case (~210k rows, ~420 MB
// of JSON) taking that reply in froze the server for 11-14 s. The forensic rows now come as pages
// the main thread pulls one at a time (analysis/stateLoadPaged.ts), as raw payload strings it parses
// itself between turns of its event loop.
//
// The pages are one database snapshot. `loadStateOpen` opens a read-only connection (which begins a
// deferred transaction: the first SELECT pins the WAL snapshot), reads the overview, and prepares
// the very statement the single read ran for the forensic kind; its iterator is kept in a session.
// Each `loadStatePage` pulls the next rows from that iterator. Same statement, same snapshot, so the
// rows and their order are exactly the single read's, and a save that reorders, inserts or deletes
// rows meanwhile cannot tear the result: there is no cursor to skip or repeat a row.
//
// A session holds a connection open past one op, which the rest of the worker never does, so its
// lifetime is bounded: it closes on its last page, on `loadStateClose`, when idle for
// LOAD_SESSION_IDLE_MS, and a page asked for after LOAD_SESSION_MAX_AGE_MS fails. An unknown or
// closed session answers DFIR_SQLITE_SESSION_LOST. The pool pins every op of a session to one reader
// (caseSqliteWorkerPool.ts withReadSession) and counts the session as an in-flight read, so a
// restore waits for it to close.
export const LOAD_STATE_WORKER_SOURCE = String.raw`
// #2057: the report-lite load leaves each forensic row's canonical provenance blocks in SQLite, so the
// worker never parses (and the main thread never clones) the bulk of a row no report route reads.
// canonical.event and canonical.producer stay: gap edges read the first, the edge-observed restamp on
// load reads the second. tests/reports/filteredStateLite.test.ts pins the routes that may use it.
const SLIM_FORENSIC_PAYLOAD =
  "json_remove(payload, '$.canonical.fieldProvenance', '$.canonical.fieldProvenanceDefaults', " +
  "'$.canonical.evidence')";

function stateKindSql(kind, slimCanonical) {
  const column = slimCanonical && kind === "forensicTimeline" ? SLIM_FORENSIC_PAYLOAD : "payload";
  return "SELECT " + column + " AS payload FROM entities WHERE kind=? ORDER BY ordinal";
}

// pagedKind: a kind left as [] (at its own key position), read later page by page.
function readState(db, excludedKinds, slimCanonical, pagedKind) {
  const row = db.prepare("SELECT value FROM storage_meta WHERE key='investigation'").get();
  if (!row) return null;
  const state = JSON.parse(row.value);
  for (const kind of ARRAY_KINDS) {
    state[kind] = (excludedKinds || []).includes(kind) || kind === pagedKind
      ? []
      : db.prepare(stateKindSql(kind, slimCanonical)).all(kind).map((item) => JSON.parse(item.payload));
  }
  return state;
}

function loadState(dbPath, excludedKinds, slimCanonical) {
  if (!existsSync(dbPath)) return null;
  const db = openDatabase(dbPath);
  try { return readState(db, excludedKinds, slimCanonical); } finally { db.close(); }
}

// #3660: the paged whole-case read's sessions, by token.
const LOAD_SESSION_IDLE_MS = 60 * 1000;
const LOAD_SESSION_MAX_AGE_MS = 10 * 60 * 1000;
const LOAD_PAGED_KIND = "forensicTimeline";
const loadSessions = new Map();
let nextLoadSession = 1;

function loadSessionLost(token) {
  const error = new Error("the case read session " + token + " is closed");
  error.code = "DFIR_SQLITE_SESSION_LOST";
  return error;
}

// Idempotent. The iterator is finished before its connection closes, and never touched after.
function closeLoadSession(token) {
  const session = loadSessions.get(token);
  if (!session) return false;
  loadSessions.delete(token);
  clearTimeout(session.timer);
  try { session.rows.return && session.rows.return(); } catch {}
  session.db.close(); // a read-only connection rolls its transaction back
  return true;
}

function touchLoadSession(token, session) {
  clearTimeout(session.timer);
  session.timer = setTimeout(() => closeLoadSession(token), LOAD_SESSION_IDLE_MS);
  if (session.timer.unref) session.timer.unref();
}

// The overview (every kind but the forensic one, parsed here as the single read did) and a session
// for the forensic rows. { state: null } when there is no database or no saved state.
function loadStateOpen(dbPath, excludedKinds, slimCanonical) {
  if (!existsSync(dbPath)) return { state: null };
  const db = openDatabase(dbPath);
  try {
    if (!READ_ONLY) db.exec("BEGIN"); // a reader's connection is already in its transaction
    const state = readState(db, excludedKinds, slimCanonical, LOAD_PAGED_KIND);
    if (!state || (excludedKinds || []).includes(LOAD_PAGED_KIND)) {
      db.close();
      return { state };
    }
    const rows = db.prepare(stateKindSql(LOAD_PAGED_KIND, slimCanonical)).iterate(LOAD_PAGED_KIND);
    const token = nextLoadSession++;
    const session = { db, rows, pending: null, openedAt: Date.now(), timer: null };
    loadSessions.set(token, session);
    touchLoadSession(token, session);
    return { state, session: token };
  } catch (error) {
    try { db.close(); } catch {}
    throw error;
  }
}

// The next forensic rows as raw payload strings: at most maxRows, and past the first row no more
// than maxChars of text, so one oversized row comes alone. The last page closes the session.
function loadStatePage(token, maxRows, maxChars) {
  const session = loadSessions.get(token);
  if (!session) throw loadSessionLost(token);
  if (Date.now() - session.openedAt > LOAD_SESSION_MAX_AGE_MS) {
    closeLoadSession(token);
    throw loadSessionLost(token);
  }
  const rowCap = Number.isSafeInteger(maxRows) && maxRows > 0 ? maxRows : 1;
  const charCap = Number.isSafeInteger(maxChars) && maxChars > 0 ? maxChars : Number.MAX_SAFE_INTEGER;
  const payloads = [];
  let chars = 0;
  try {
    while (payloads.length < rowCap) {
      const next = session.pending || session.rows.next();
      session.pending = null;
      if (next.done) {
        closeLoadSession(token);
        return { payloads, done: true };
      }
      const payload = next.value.payload;
      if (payloads.length > 0 && chars + payload.length > charCap) {
        session.pending = next;
        break;
      }
      payloads.push(payload);
      chars += payload.length;
    }
  } catch (error) {
    closeLoadSession(token);
    throw error;
  }
  touchLoadSession(token, session);
  return { payloads, done: false };
}

function loadStateClose(token) {
  return closeLoadSession(token);
}

// Sessions open in this worker (tests and diagnostics).
function loadStateSessions() {
  return loadSessions.size;
}

function dispatchLoadState(message) {
  switch (message.op) {
    case "loadStateOpen": return loadStateOpen(message.dbPath, message.excludedKinds, message.slimCanonical === true);
    case "loadStatePage": return loadStatePage(message.session, message.maxRows, message.maxChars);
    case "loadStateClose": return loadStateClose(message.session);
    case "loadStateSessions": return loadStateSessions();
    default: return dispatchMerge(message);
  }
}
`;
