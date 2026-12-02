// The legacy investigation.json → SQLite migration's worker side. Spliced into caseSqliteWorker.ts's
// WORKER_SOURCE as plain text, so everything here runs inside the worker thread with that file's helpers
// in scope (openDatabase, writeState, readFileSync, existsSync, linkSync, renameSync, rmSync,
// randomUUID). Keep it backtick-free: the fragment is a String.raw template.
//
// #3186: one server process has one writer, but a maintenance script (scripts/reanalyze.ts and the
// like) is a second process with its own writer. Both could find no database, build their own temp
// copy and rename it into place — the second rename replaced the first database together with what the
// first had saved in between. The temp copy is now PUBLISHED with linkSync, which creates the name only
// if it is absent (EEXIST otherwise); the migrator that loses discards its copy and takes the
// existing-database branch. A filesystem without hard links (FAT/exFAT case folders on removable media)
// falls back to the rename, which is what every migration did before.
export const MIGRATE_WORKER_SOURCE = String.raw`
const LINK_UNSUPPORTED_CODES = new Set(["EPERM", "ENOTSUP", "ENOSYS", "EXDEV", "EOPNOTSUPP"]);

function migrateState(dbPath, jsonPath) {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(jsonPath, "utf8"));
  } catch (error) {
    if (error && error.code === "ENOENT") return false;
    throw error;
  }
  if (existsSync(dbPath)) return migrateIntoExisting(dbPath, parsed);

  const temporary = dbPath + ".migrating-" + randomUUID();
  try {
    const db = openDatabase(temporary);
    try {
      writeState(db, parsed);
      const check = db.prepare("PRAGMA integrity_check").get();
      if (!check || check.integrity_check !== "ok") throw new Error("SQLite integrity check failed during migration");
    } finally {
      db.close();
    }
    if (!publishMigrated(temporary, dbPath)) {
      rmSync(temporary, { force: true });
      return migrateIntoExisting(dbPath, parsed);
    }
    rmSync(temporary, { force: true });
    return true;
  } catch (error) {
    try { rmSync(temporary, { force: true }); } catch {}
    throw error;
  }
}

// Writes the legacy state only when the database has none yet (another migrator may have written it).
function migrateIntoExisting(dbPath, parsed) {
  const db = openDatabase(dbPath);
  try {
    if (!db.prepare("SELECT 1 AS x FROM storage_meta WHERE key='investigation'").get()) writeState(db, parsed);
    return true;
  } finally {
    db.close();
  }
}

// True when the temp database now IS dbPath; false when another migrator published first.
function publishMigrated(temporary, dbPath) {
  try {
    linkSync(temporary, dbPath);
    return true;
  } catch (error) {
    const code = error && error.code;
    if (code === "EEXIST") return false;
    if (!LINK_UNSUPPORTED_CODES.has(code)) throw error;
    renameSync(temporary, dbPath);
    return true;
  }
}
`;
