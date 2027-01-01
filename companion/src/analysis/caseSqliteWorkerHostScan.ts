// Worker source: the host-scope evidence scan's page read (superTimelineHostScan.ts is its caller).
// Concatenated into the worker program by caseSqliteWorker.ts, like the other fragments.

export const HOST_SCAN_WORKER_SOURCE = String.raw`
// scanSuper's pages for the host-scope evidence scan (superTimelineHostScan.ts): the same rows in the
// same order, but only the fields it counts, as one JSON array per row. A row whose envelope is not at
// the current version, or with an odd id, timestamp or finding links, is sent whole.
const HOST_EVIDENCE_FIELDS =
  "json_extract(e.payload,'$.id','$.asset','$.timestamp','$.severity','$.sources','$.relatedFindingIds'," +
  "'$.canonical.session.terminal','$.canonical.target'," +
  "'$.canonical.network.source.hostname','$.canonical.network.destination.hostname')";

function hostEvidencePage(dbPath, query) {
  if (!existsSync(dbPath)) return { rows: [], nextCursor: null };
  const db = openDatabase(dbPath);
  try {
    const undated = query.phase === "undated";
    const afterMs = Number.isFinite(query.afterMs) ? query.afterMs : -9007199254740992;
    const afterRowId = Number.isFinite(query.afterRowId) ? query.afterRowId : 0;
    const rows = db.prepare(
      "SELECT e.row_id, e.timestamp_ms AS sort_ms, CASE WHEN json_extract(e.payload,'$.canonical.schemaVersion')=? " +
      "AND json_type(e.payload,'$.relatedFindingIds')='array' AND json_type(e.payload,'$.id')='text' " +
      "AND json_type(e.payload,'$.timestamp')='text' THEN " + HOST_EVIDENCE_FIELDS + " ELSE e.payload END AS fields " +
      "FROM entities e WHERE e.kind='superTimeline' AND " +
      (undated
        ? "e.timestamp_ms IS NULL AND e.row_id>? ORDER BY e.row_id LIMIT ?"
        : "e.timestamp_ms IS NOT NULL AND (e.timestamp_ms>? OR (e.timestamp_ms=? AND e.row_id>?)) " +
          "ORDER BY e.timestamp_ms, e.row_id LIMIT ?")
    ).all(query.schemaVersion, ...(undated ? [afterRowId] : [afterMs, afterMs, afterRowId]), query.limit + 1);
    const hasMore = rows.length > query.limit;
    if (hasMore) rows.pop();
    const last = rows[rows.length - 1];
    let nextCursor = null;
    if (hasMore) {
      nextCursor = { phase: undated ? "undated" : "dated", afterMs: undated ? 0 : last.sort_ms, afterRowId: last.row_id };
    } else if (!undated) nextCursor = { phase: "undated", afterMs: 0, afterRowId: 0 };
    return { rows: rows.map((row) => row.fields), nextCursor };
  } finally {
    db.close();
  }
}
`;
