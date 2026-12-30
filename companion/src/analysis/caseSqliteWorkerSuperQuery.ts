// The super-timeline's indexed query (#1429): count, facets and one page straight from SQL.
// Spliced into caseSqliteWorker.ts's WORKER_SOURCE after SUPER_WORKER_SOURCE, so it runs inside
// the worker thread with that file's helpers (openDatabase, existsSync) and the super fragment's
// (superWindowClauses) in scope. Keep it backtick-free: the fragment is a String.raw template.
//
// Before this, SuperTimelineStore.query() answered every dashboard page by scanning the whole
// store — count, facets and page all fell out of one JSON-parsing pass over every row — so a
// first page of 100 rows cost 92 s at 100k rows and never returned at 446k. Everything here is
// answered from the entities columns the writer already projects (source = artifactName or the
// first source, host = asset, timestamp_ms) and the super_labels relation; only the page's own
// payloads are parsed. The JS predicates it mirrors live in superTimeline.ts (superOriginOf,
// superHostOf) and superTimelineStore.ts (query); tests/analysis/superTimelineStore.test.ts pins
// that the two paths agree on every filter.
export const SUPER_QUERY_WORKER_SOURCE = String.raw`
const SUPER_NO_HOST_FACET = "(no host)";
const SUPER_UNKNOWN_ORIGIN = "Unknown";
const SUPER_STARRED = "starred";

function superJsonList(values) {
  return JSON.stringify(Array.isArray(values) ? values.filter((v) => typeof v === "string") : []);
}

// The effective labels of a row are the tag map's when the map names its id, else the sidecar's.
// The map side is resolved in JS by the caller (ids that match, ids that are tagged, ids that
// are starred); the sidecar side is an EXISTS over super_labels. A row without an entity_id is
// never in the map and has no sidecar row, so it fails every label test — as the scan did.
function superLabelClause(where, params, mapIds, matchIds, sidecarCondition, sidecarParams) {
  where.push(
    "(e.entity_id IN (SELECT value FROM json_each(?)) OR " +
    "((e.entity_id IS NULL OR e.entity_id NOT IN (SELECT value FROM json_each(?))) AND " +
    "EXISTS (SELECT 1 FROM super_labels l WHERE l.event_id=e.entity_id AND " + sidecarCondition + ")))"
  );
  params.push(superJsonList(matchIds), superJsonList(mapIds), ...sidecarParams);
}

// #2070: the same precedence answered from the case's tag table (same database) instead of a map the
// caller built by loading every tag: a row with ANY event tag takes its tags' labels, every other
// row its sidecar's. Nothing is read into JS. The matching ids are IN-subqueries (built once per
// statement) rather than per-row correlated EXISTS: 41 ms vs 145 ms for a count over 70k rows with
// 50k tags. A NULL entity_id is never IN anything, so it fails every label test, as before.
const SUPER_EVENT_TAG = "SELECT 1 FROM tags t WHERE t.target_type='event' AND t.target_id=e.entity_id";

function superTagLabelSql(tagCondition, sidecarCondition) {
  return "(e.entity_id IN (SELECT t.target_id FROM tags t WHERE t.target_type='event' AND " + tagCondition + ") OR " +
    "(e.entity_id IN (SELECT l.event_id FROM super_labels l WHERE " + sidecarCondition + ") AND " +
    "NOT EXISTS (" + SUPER_EVENT_TAG + ")))";
}

function superTagLabelClause(where, params, tagCondition, sidecarCondition, conditionParams) {
  where.push(superTagLabelSql(tagCondition, sidecarCondition));
  params.push(...conditionParams, ...conditionParams);
}

// The tag table answers only once it exists and holds the case's tags: a tags.json the writer has
// not migrated yet means the caller must fall back to its map.
function superTagTableReady(db, query) {
  if (!hasTagsTable(db)) return false;
  return !(typeof query.tagsPath === "string" && !tagsMarkerSet(db) && existsSync(query.tagsPath));
}

function superTagFilterClauses(query, where, params) {
  const labels = Array.isArray(query.labels) ? query.labels : [];
  if (labels.length) {
    superTagLabelClause(where, params, "t.label IN (SELECT value FROM json_each(?))",
      "l.label IN (SELECT value FROM json_each(?))", [superJsonList(labels)]);
  }
  if (query.taggedOnly) superTagLabelClause(where, params, "t.label<>?", "l.label<>?", [SUPER_STARRED]);
  if (query.starred) superTagLabelClause(where, params, "t.label=?", "l.label=?", [SUPER_STARRED]);
  const hidden = Array.isArray(query.excludeLabels) ? query.excludeLabels : [];
  if (hidden.length) {
    // #2487: the NOT of the same precedence — a row is hidden when its effective labels (its event
    // tags, else its sidecar labels) carry any hidden label. A NULL entity_id carries no label.
    where.push("(e.entity_id IS NULL OR NOT (" + superTagLabelSql(
      "t.label IN (SELECT value FROM json_each(?))", "l.label IN (SELECT value FROM json_each(?))") + "))");
    params.push(superJsonList(hidden), superJsonList(hidden));
  }
}

function superFilterClauses(query, fromTags) {
  const { where, params } = superWindowClauses(query);
  const origins = Array.isArray(query.origins) ? query.origins : [];
  if (origins.length) {
    const named = origins.filter((o) => o !== SUPER_UNKNOWN_ORIGIN);
    const clauses = ["e.source IN (SELECT value FROM json_each(?))"];
    params.push(superJsonList(named));
    if (origins.includes(SUPER_UNKNOWN_ORIGIN)) clauses.push("e.source IS NULL", "e.source=''");
    where.push("(" + clauses.join(" OR ") + ")");
  }
  const exclude = Array.isArray(query.exclude) ? query.exclude : [];
  if (exclude.length) {
    const named = exclude.filter((o) => o !== SUPER_UNKNOWN_ORIGIN);
    if (exclude.includes(SUPER_UNKNOWN_ORIGIN)) where.push("e.source IS NOT NULL", "e.source<>''");
    // NULL NOT IN (...) is never true, so the unknown origin is kept explicitly.
    where.push("(e.source IS NULL OR e.source='' OR e.source NOT IN (SELECT value FROM json_each(?)))");
    params.push(superJsonList(named));
  }
  const excludeHosts = Array.isArray(query.excludeHosts) ? query.excludeHosts : [];
  if (excludeHosts.length) {
    const named = excludeHosts.filter((h) => h !== SUPER_NO_HOST_FACET);
    if (excludeHosts.includes(SUPER_NO_HOST_FACET)) where.push("e.host IS NOT NULL", "e.host<>''");
    where.push("(e.host IS NULL OR e.host='' OR e.host NOT IN (SELECT value FROM json_each(?)))");
    params.push(superJsonList(named));
  }
  if (fromTags) {
    superTagFilterClauses(query, where, params);
    return { where, params, map: {}, mapIds: [] };
  }
  const map = query.labelMap && typeof query.labelMap === "object" ? query.labelMap : {};
  const mapIds = Object.keys(map);
  const mapLabels = (id) => (Array.isArray(map[id]) ? map[id] : []);
  const labels = Array.isArray(query.labels) ? query.labels : [];
  if (labels.length) {
    superLabelClause(where, params, mapIds, mapIds.filter((id) => mapLabels(id).some((l) => labels.includes(l))),
      "l.label IN (SELECT value FROM json_each(?))", [superJsonList(labels)]);
  }
  if (query.taggedOnly) {
    superLabelClause(where, params, mapIds, mapIds.filter((id) => mapLabels(id).some((l) => l !== SUPER_STARRED)),
      "l.label<>?", [SUPER_STARRED]);
  }
  if (query.starred) {
    superLabelClause(where, params, mapIds, mapIds.filter((id) => mapLabels(id).includes(SUPER_STARRED)),
      "l.label=?", [SUPER_STARRED]);
  }
  const hidden = Array.isArray(query.excludeLabels) ? query.excludeLabels : [];
  if (hidden.length) {
    // #2487: the NOT of superLabelClause — the map's ids by their map labels, every other row by its sidecar.
    const hideIds = mapIds.filter((id) => mapLabels(id).some((l) => hidden.includes(l)));
    where.push(
      "(e.entity_id IS NULL OR (e.entity_id NOT IN (SELECT value FROM json_each(?)) AND " +
      "(e.entity_id IN (SELECT value FROM json_each(?)) OR NOT EXISTS (SELECT 1 FROM super_labels l " +
      "WHERE l.event_id=e.entity_id AND l.label IN (SELECT value FROM json_each(?))))))"
    );
    params.push(superJsonList(hideIds), superJsonList(mapIds), superJsonList(hidden));
  }
  return { where, params, map, mapIds };
}

// Facets keep the scan's semantics: the time window alone, never the origin/host/label selection.
function superFacets(db, query, map, mapIds, fromTags) {
  const { where, params, fromMs, toMs } = superWindowClauses(query);
  const windowSql = where.join(" AND ");
  const bounds = { fromMs, toMs };
  if (fromMs !== null || toMs !== null) {
    bounds.windowRows = superWindowRowCount(db, superWindowRanges(bounds),
      Math.max(SUPER_FACET_WINDOW_ROWS, SUPER_ORIGIN_HOST_WINDOW_ROWS));
  }
  const { origins, hosts } = superOriginHostFacet(db, windowSql, params, bounds);
  const labelsAvailable = fromTags
    ? superTagLabelFacet(db, windowSql, params, bounds)
    : superMapLabelFacet(db, windowSql, params, map, mapIds);
  return {
    origins: [...origins].sort(),
    hosts: [...hosts].sort(),
    labelsAvailable: [...labelsAvailable].sort(),
  };
}

// #3540: the distinct origins and hosts of the rows in the window. With no window each is a walk of
// its covering (kind, source) / (kind, host) index. With a window those walks fetched every super row
// in index order to test the window (no index serves its IS NULL OR form): ~0.6 s each at 370k rows,
// whatever the window. Now a window of up to SUPER_ORIGIN_HOST_WINDOW_ROWS rows is range-read by
// entities_time_idx (dated rows in range, then undated rows); a larger one is one table pass in
// rowid order, which costs the same whatever order the rows were imported in (a range read of a
// window whose time order differs from insert order turns into random reads and passes the table
// pass at about 40k-80k rows). Either way one statement reads the rows once and keeps each list's
// distinct values apart (two DISTINCT aggregates, never origin x host pairs, which a hunt across
// thousands of hosts would multiply), under the same window test, so the values are those the two
// DISTINCT queries listed. The table pass also reads every other kind's rows (cloud logs, the
// forensic timeline), so it is taken only while super rows are at least half of the table by
// entity_counts; otherwise the old per-list index walks run, at their old cost. The counts choose a
// strategy only, never what is listed.
const SUPER_ORIGIN_HOST_WINDOW_ROWS = 32768;

function superOriginHostFacet(db, windowSql, params, bounds) {
  const origins = new Set();
  const hosts = new Set();
  const addOrigin = (v) => origins.add(v === null || v === "" ? SUPER_UNKNOWN_ORIGIN : String(v));
  const addHost = (v) => hosts.add(v === null || v === "" ? SUPER_NO_HOST_FACET : String(v));
  const walks = () => {
    for (const row of db.prepare("SELECT DISTINCT e.source AS v FROM entities e WHERE " + windowSql).all(...params)) addOrigin(row.v);
    for (const row of db.prepare("SELECT DISTINCT e.host AS v FROM entities e WHERE " + windowSql).all(...params)) addHost(row.v);
    return { origins, hosts };
  };
  const small = bounds.windowRows !== undefined && bounds.windowRows <= SUPER_ORIGIN_HOST_WINDOW_ROWS;
  if (bounds.windowRows === undefined || (!small && !superMostlySuperRows(db))) return walks();
  let rowsSql;
  let args;
  if (small) {
    const { datedSql, datedParams, undatedSql } = superWindowRanges(bounds);
    rowsSql = "SELECT e.source AS s, e.host AS h FROM entities e WHERE " + datedSql +
      " UNION ALL SELECT e.source, e.host FROM entities e WHERE " + undatedSql;
    args = datedParams;
  } else {
    rowsSql = "SELECT e.source AS s, e.host AS h FROM entities e NOT INDEXED WHERE " + windowSql;
    args = params;
  }
  let lists;
  try {
    lists = db.prepare(
      "SELECT json_group_array(DISTINCT s) AS s, json_group_array(DISTINCT h) AS h FROM (" + rowsSql + ")"
    ).get(...args);
  } catch (err) {
    // JSON cannot carry a BLOB value (the writers store text, but a hand-edited case could hold one):
    // the walks list it exactly as they always did.
    if (/BLOB/i.test(String(err && err.message))) return walks();
    throw err;
  }
  const sources = JSON.parse(lists.s);
  const hostValues = JSON.parse(lists.h);
  // JSON keeps a NUL inside a value whole; a value read straight from SQLite may not come back so.
  // Such a value goes through the walks, so it is listed exactly as it always was.
  const hasNul = (v) => typeof v === "string" && v.includes("\u0000");
  if (sources.some(hasNul) || hostValues.some(hasNul)) return walks();
  for (const v of sources) addOrigin(v);
  for (const v of hostValues) addHost(v);
  return { origins, hosts };
}

// Whether super rows are at least half of the entities table, by the per-kind counts the writers keep.
// A case whose super count is not recorded is unknown, and unknown keeps the old walks.
function superMostlySuperRows(db) {
  const row = db.prepare(
    "SELECT max(CASE WHEN kind='superTimeline' THEN count END) AS sup, coalesce(sum(count), 0) AS total FROM entity_counts"
  ).get();
  return row.sup !== null && row.sup !== undefined && Number(row.sup) * 2 >= Number(row.total);
}

// #2070: the event tags' labels on rows in the window, plus the sidecar labels of rows with no event
// tag. The sidecar half is driven from the sidecar. The event-tag half: see superWindowTagLabels.
function superTagLabelFacet(db, windowSql, params, bounds) {
  const labels = new Set(db.prepare(
    "SELECT DISTINCT l.label AS v FROM super_labels l WHERE l.label<>? AND " +
    "NOT EXISTS (SELECT 1 FROM tags t WHERE t.target_type='event' AND t.target_id=l.event_id) AND " +
    "EXISTS (SELECT 1 FROM entities e WHERE e.entity_id=l.event_id AND " + windowSql + ")"
  ).all(SUPER_STARRED, ...params).map((row) => String(row.v)));
  const windowed = bounds && (bounds.fromMs !== null || bounds.toMs !== null);
  const tagged = windowed ? superWindowTagLabels(db, windowSql, params, bounds) : superTagLabelsByLabel(db, windowSql, params);
  for (const label of tagged) labels.add(label);
  return labels;
}

// One existence check per distinct event-tag label (~10 ms each). With no window the planner drives
// each check from the tags and stops at the first hit: 78 ms for 200k tags on 370k rows.
function superTagLabelsByLabel(db, windowSql, params) {
  return db.prepare(
    "SELECT d.label AS v FROM (SELECT DISTINCT label FROM tags WHERE target_type='event' AND label<>?) d " +
    "WHERE EXISTS (SELECT 1 FROM tags t JOIN entities e ON e.entity_id=t.target_id " +
    "WHERE t.target_type='event' AND t.label=d.label AND " + windowSql + ")"
  ).all(SUPER_STARRED, ...params).map((row) => String(row.v));
}

// #3523: with a window the per-label check above walks the rows in ordinal order (no index serves the
// window's IS NULL OR form), once per label, until a row in the window carries it: ~1 s for a window
// late in the case, ~10 s for a window holding no tagged row. Instead the window's own rows are read
// by entities_time_idx and their tags' labels collected (CROSS JOIN keeps the window as the outer
// loop). A window of up to SUPER_FACET_WINDOW_ROWS rows is read whole. A larger one probes
// SUPER_FACET_PROBE_ROWS rows three ways - its first dated rows by time, its first undated rows, and
// the window's rows among the case's first rows in insert order (where the old walk found its early
// hits) - then makes one pass over the event tags from the tags side, looking up the row only for a
// tag whose label the probe did not see: after a probe of a dense window those are the few rare
// labels' tags; a window with no tag pays one lookup per event tag.
// Either way it is one statement: one snapshot, and labels never leave SQLite until the answer is read.
const SUPER_FACET_WINDOW_ROWS = 16384;
const SUPER_FACET_PROBE_ROWS = 1024;

function superWindowTagLabels(db, windowSql, params, bounds) {
  const { datedSql, datedParams, undatedSql } = superWindowRanges(bounds);
  const windowRows = "SELECT id FROM (SELECT e.entity_id AS id FROM entities e WHERE " + datedSql +
    " ORDER BY e.timestamp_ms, e.row_id LIMIT ?) UNION ALL SELECT id FROM (SELECT e.entity_id AS id FROM entities e WHERE " +
    undatedSql + " ORDER BY e.row_id LIMIT ?)";
  const labelsOf = (rowsSql) => "SELECT DISTINCT t.label AS label FROM (" + rowsSql + ") w " +
    "CROSS JOIN tags t ON t.target_type='event' AND t.target_id=w.id WHERE t.label<>?";
  const rowCount = bounds.windowRows === undefined
    ? superWindowRowCount(db, { datedSql, datedParams, undatedSql }, SUPER_FACET_WINDOW_ROWS)
    : bounds.windowRows;
  if (rowCount <= SUPER_FACET_WINDOW_ROWS) {
    return db.prepare(labelsOf(windowRows)).all(...datedParams, -1, -1, SUPER_STARRED).map((row) => String(row.label));
  }
  const insertOrder = " UNION ALL SELECT e.entity_id FROM (SELECT row_id FROM entities WHERE kind='superTimeline' " +
    "ORDER BY ordinal LIMIT ?) o CROSS JOIN entities e ON e.row_id=o.row_id WHERE " + windowSql;
  const probe = SUPER_FACET_PROBE_ROWS;
  return db.prepare(
    "WITH probe(label) AS (" + labelsOf(windowRows + insertOrder) + ") SELECT label FROM probe UNION " +
    "SELECT t.label FROM tags t CROSS JOIN entities e ON e.kind='superTimeline' AND e.entity_id=t.target_id " +
    "WHERE t.target_type='event' AND t.label<>? AND t.label NOT IN (SELECT label FROM probe) AND " + windowSql
  ).all(...datedParams, probe, probe, probe, ...params, SUPER_STARRED, SUPER_STARRED, ...params)
    .map((row) => String(row.label));
}

// The window's two index ranges on entities_time_idx (kind, timestamp_ms, row_id): its dated rows,
// using only the bounds the caller gave, as the window clause has them (no sentinel for a missing
// one), and every undated row (in every window).
function superWindowRanges(bounds) {
  const dated = ["e.kind='superTimeline'", "e.timestamp_ms IS NOT NULL"];
  const datedParams = [];
  if (bounds.fromMs !== null) {
    dated.push("e.timestamp_ms>=?");
    datedParams.push(bounds.fromMs);
  }
  if (bounds.toMs !== null) {
    dated.push("e.timestamp_ms<=?");
    datedParams.push(bounds.toMs);
  }
  return { datedSql: dated.join(" AND "), datedParams, undatedSql: "e.kind='superTimeline' AND e.timestamp_ms IS NULL" };
}

// How many rows the window holds (its dated rows in range plus every undated row), counted only up to
// cap + 1: any answer above cap means "more than cap". Both counts read the covering entities_time_idx.
function superWindowRowCount(db, ranges, cap) {
  const capped = (sql, args, limit) => Number(db.prepare(
    "SELECT count(*) AS n FROM (SELECT 1 FROM entities e WHERE " + sql + " LIMIT ?)"
  ).get(...args, limit).n);
  const dated = capped(ranges.datedSql, ranges.datedParams, cap + 1);
  return dated > cap ? dated : dated + capped(ranges.undatedSql, [], cap + 1 - dated);
}

function superMapLabelFacet(db, windowSql, params, map, mapIds) {
  const labels = new Set(db.prepare(
    "SELECT DISTINCT l.label AS v FROM super_labels l JOIN entities e ON e.entity_id=l.event_id WHERE " +
    windowSql + " AND l.label<>? AND e.entity_id NOT IN (SELECT value FROM json_each(?))"
  ).all(...params, SUPER_STARRED, superJsonList(mapIds)).map((row) => String(row.v)));
  if (mapIds.length) {
    const present = db.prepare(
      "SELECT e.entity_id AS id FROM entities e WHERE " + windowSql + " AND e.entity_id IN (SELECT value FROM json_each(?))"
    ).all(...params, superJsonList(mapIds));
    for (const row of present) {
      for (const label of Array.isArray(map[row.id]) ? map[row.id] : []) if (label !== SUPER_STARRED) labels.add(label);
    }
  }
  return labels;
}

function querySuper(dbPath, query) {
  if (!existsSync(dbPath)) return { events: [], total: 0, origins: [], hosts: [], labelsAvailable: [] };
  const db = openDatabase(dbPath);
  try {
    const fromTags = !!(query && query.labelsFromTags === true);
    let sort = superSortOf(query && query.sort);
    const version = superContentVersion(db);
    const moved = (now) => !!sort && !!query.version && query.version !== now;
    if (moved(version)) return superStaleAnswer(version);
    if (fromTags && !superTagTableReady(db, query)) {
      return { events: [], total: 0, origins: [], hosts: [], labelsAvailable: [], tagTableMissing: true };
    }
    const { where, params, map, mapIds } = superFilterClauses(query || {}, fromTags);
    // #4389: the matches of a text search, already filtered in JS, ordered here like every other page.
    if (Array.isArray(query.sortIds)) {
      where.push("e.kind='superTimeline' AND e.entity_id IN (SELECT value FROM json_each(?))");
      params.push(superJsonList(query.sortIds));
    }
    const filterSql = where.join(" AND ");
    const count = (extra) => Number(db.prepare(
      "SELECT count(*) AS n FROM entities e WHERE " + filterSql + " AND " + extra
    ).get(...params).n);
    const dated = count("e.timestamp_ms IS NOT NULL");
    const undated = count("e.timestamp_ms IS NULL");
    const offset = Math.max(0, Math.floor(Number(query && query.offset) || 0));
    const limit = Math.max(0, Math.min(10000, Math.floor(Number(query && query.limit) || 0)));
    const sortRefused = !!sort && sort.key !== null && dated + undated > Number(query.sortMax);
    const column = !!sort && sort.key !== null && !sortRefused;
    const order = SUPER_TIME_ORDER[sort && sort.key === null ? "desc" : "asc"];
    // The store's order across the two kinds of row: every dated row (timestamp, then row_id)
    // before every undated one (row_id). One page can straddle the boundary.
    const payloads = [];
    if (column && limit > 0) payloads.push(...superSortedPayloads(db, filterSql, params, sort, limit, offset));
    if (!column && limit > 0 && offset < dated) {
      payloads.push(...db.prepare(
        "SELECT e.payload FROM entities e WHERE " + filterSql +
        " AND " + order.dated + " LIMIT ? OFFSET ?"
      ).all(...params, limit, offset).map((row) => row.payload));
    }
    if (!column && limit > payloads.length && offset + payloads.length >= dated) {
      payloads.push(...db.prepare(
        "SELECT e.payload FROM entities e WHERE " + filterSql +
        " AND " + order.undated + " LIMIT ? OFFSET ?"
      ).all(...params, limit - payloads.length, Math.max(0, offset - dated)).map((row) => row.payload));
    }
    const facets = superFacets(db, query || {}, map, mapIds, fromTags);
    // A write during this read: the rows may belong to two versions.
    if (query.version) {
      const now = superContentVersion(db);
      if (moved(now)) return superStaleAnswer(now);
    }
    return {
      version,
      events: payloads.map((payload) => JSON.parse(payload)),
      total: dated + undated,
      ...(sortRefused ? { sortRefused } : {}),
      origins: facets.origins,
      hosts: facets.hosts,
      labelsAvailable: facets.labelsAvailable,
    };
  } finally {
    db.close();
  }
}

// #3345: one lean page of the window for the second look's sweep, in querySuper's order (dated rows by
// timestamp then row_id, then undated rows by row_id) but on a keyset cursor, with no label join and
// no facets, and the window total counted once, on the first page. Payloads go back as the stored
// JSON strings: the caller parses them, which is far cheaper than cloning parsed objects out of the
// worker. A page tops up across the dated/undated boundary, so an empty page only ever means the
// window is exhausted.
function pageSuperWindow(dbPath, query) {
  if (!existsSync(dbPath)) return { payloads: [], nextCursor: null, total: 0 };
  const db = openDatabase(dbPath);
  try {
    const { where, params } = superWindowClauses(query || {});
    const limit = Math.max(1, Math.min(10000, Math.floor(Number(query && query.limit) || 1000)));
    const cursor = query && query.cursor && typeof query.cursor === "object" ? query.cursor : null;
    const num = (v, fallback) => (Number.isFinite(v) ? v : fallback);
    const select = (extra, order, extraParams, n) => db.prepare(
      "SELECT e.row_id, e.timestamp_ms, e.payload FROM entities e WHERE " + where.concat(extra).join(" AND ") +
      " ORDER BY " + order + " LIMIT ?"
    ).all(...params, ...extraParams, n);
    const page = [];
    if (!cursor || cursor.phase !== "undated") {
      const afterMs = cursor ? num(cursor.afterMs, -9007199254740992) : -9007199254740992;
      const afterRowId = cursor ? num(cursor.afterRowId, 0) : 0;
      const dated = select(["e.timestamp_ms IS NOT NULL", "(e.timestamp_ms>? OR (e.timestamp_ms=? AND e.row_id>?))"],
        "e.timestamp_ms, e.row_id", [afterMs, afterMs, afterRowId], limit + 1);
      if (dated.length > limit) {
        const last = dated[limit - 1];
        return superWindowPageOf(db, where, params, cursor, dated.slice(0, limit),
          { phase: "dated", afterMs: last.timestamp_ms, afterRowId: last.row_id });
      }
      page.push(...dated);
    }
    const undatedAfter = cursor && cursor.phase === "undated" ? num(cursor.afterRowId, 0) : 0;
    const room = limit - page.length;
    const undated = select(["e.timestamp_ms IS NULL", "e.row_id>?"], "e.row_id", [undatedAfter], room + 1);
    const taken = undated.slice(0, room);
    const next = undated.length > room
      ? { phase: "undated", afterMs: 0, afterRowId: taken.length ? taken[taken.length - 1].row_id : undatedAfter }
      : null;
    return superWindowPageOf(db, where, params, cursor, page.concat(taken), next);
  } finally {
    db.close();
  }
}

function superWindowPageOf(db, where, params, cursor, rows, nextCursor) {
  const out = { payloads: rows.map((row) => row.payload), nextCursor };
  if (cursor) return out;
  const total = Number(db.prepare("SELECT count(*) AS n FROM entities e WHERE " + where.join(" AND ")).get(...params).n);
  return { ...out, total };
}

// #2217: rows per origin over the whole store, for the Sigma coverage card. The same origin
// mapping as superFacets (null/empty source = SUPER_UNKNOWN_ORIGIN); super rows only.
function superOriginCounts(dbPath) {
  if (!existsSync(dbPath)) return [];
  const db = openDatabase(dbPath);
  try {
    const counts = new Map();
    for (const row of db.prepare(
      "SELECT e.source AS v, count(*) AS n FROM entities e WHERE e.kind='superTimeline' GROUP BY e.source"
    ).all()) {
      const origin = row.v === null || row.v === "" ? SUPER_UNKNOWN_ORIGIN : String(row.v);
      counts.set(origin, (counts.get(origin) || 0) + Number(row.n));
    }
    return [...counts].map(([origin, events]) => ({ origin, events }))
      .sort((a, b) => (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0));
  } finally {
    db.close();
  }
}

// #2129: the READ-side pre-check for migrateSuper (caseSqliteWorkerSuper.ts). The pool counts every
// writer op as a write, so a migrateSuper that does nothing still moved the case's write sequence on
// every super-timeline read and defeated the caches keyed on it (#2126, #2057). The store asks this
// first and posts migrateSuper only when it returns true. THIS PREDICATE MUST MIRROR THE EARLY
// RETURNS IN migrateSuper (ensureTagsMigrated, the super_migrated legacy import, reconcileSetAside,
// reconcileSuperProtection, ensureSuperContentStamp); when unsure it answers true.
// tests/analysis/superTimelineMigrateNoop.test.ts forces a migrateSuper wherever this says false and
// fails if anything changed. Any tags_protect_pending row counts as due: a reader has its own
// TAGS_WORKER_BOOT, so it cannot tell the writer's in-flight rows from a dead writer's.
function superMigrateNeeded(dbPath, tagsPath, setAsideMarkers, setAsideVersion) {
  if (!existsSync(dbPath)) return true;
  const db = openDatabase(dbPath);
  try {
    const meta = (key) => db.prepare("SELECT value FROM storage_meta WHERE key=?").get(key);
    if (!hasTagsTable(db)) return true;
    if (!tagsMarkerSet(db) && existsSync(tagsPath)) return true;
    if (!meta("super_migrated") || !meta("super_version")) return true;
    if (setAsideMatchSql(setAsideMarkers) && typeof setAsideVersion === "string" && setAsideVersion) {
      const synced = meta("super_set_aside_sync");
      if (!synced || synced.value !== setAsideVersion) return true;
    }
    if (db.prepare("SELECT 1 AS x FROM tags_protect_pending LIMIT 1").get()) return true;
    const protectedSync = meta("super_protected_sync");
    return !protectedSync || protectedSync.value !== tagsFingerprint(db);
  } finally {
    db.close();
  }
}
`;
