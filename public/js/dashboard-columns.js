// Timeline columns (#4389): the analyst's column choice for the forensic timeline and the
// super-timeline, the ready-made sets, the sort on a shown column and the CSV of those columns.
// The reader below mirrors companion/src/analysis/timelineColumns.ts (a parity test runs both):
// a value comes from a structured field of the row, never from its description.
//
// With no column chosen every render function returns "" / null, and both timelines draw as before.
(function () {
  "use strict";

  const col = (id, label, type, envelope = [], flat = []) => ({ id, label, type, envelope, flat });
  const COLUMNS = [
    col("time", "Time", "time", [], ["timestamp"]),
    col("severity", "Severity", "severity", [], ["severity"]),
    col("host", "Host", "text", [], ["asset"]),
    col("origin", "Origin", "text", [], ["artifactName", "sources.0"]),
    col("sources", "Sources", "text", [], ["sources"]),
    col("mitre", "MITRE", "text", [], ["mitreTechniques"]),
    col("source.ip", "Source", "ip", ["network.source.address"], ["srcIp", "viewFields.sourceAddress"]),
    col("source.port", "Source port", "number", ["network.source.port"]),
    col("destination.ip", "Destination", "ip", ["network.destination.address"], ["dstIp"]),
    col("destination.port", "Dest. port", "number", ["network.destination.port"], ["port"]),
    col("protocol", "Protocol", "text", ["network.protocol"], ["viewFields.protocol"]),
    col("action", "Action", "text", ["event.action"], ["viewFields.action"]),
    col("result", "Result", "text", ["event.outcome"]),
    col("user", "User", "text", ["account.name", "actor.name"], ["viewFields.user"]),
    col("application", "Application", "text", [], ["viewFields.application"]),
    col("process", "Process", "text", ["process.name"], ["processName"]),
    col("command_line", "Command line", "text", ["process.commandLine"], ["commandLine"]),
    col("parent", "Parent", "text", ["process.parent.name"], ["parentName"]),
    col("pid", "PID", "number", ["process.pid"], ["pid"]),
    col("path", "Path", "text", ["file.path"], ["path"]),
    col("sha256", "SHA-256", "text", ["file.sha256"], ["sha256"]),
    col("md5", "MD5", "text", ["file.md5"], ["md5"]),
    col("description", "Description", "text", [], ["description"]),
  ];
  const BY_ID = new Map(COLUMNS.map((c) => [c.id, c]));
  const FIXED = ["time", "severity"]; // always on screen, never in the checklist
  const SETS = {
    Firewall: ["source.ip", "destination.ip", "destination.port", "protocol", "action", "description"],
    "Sign-in": ["user", "source.ip", "result", "application", "description"],
    Process: ["host", "user", "process", "command_line", "parent", "description"],
  };
  const KEY = "dfir.timelineColumns";
  const LEGACY = "legacy-event-to-canonical";

  // ── Reading one value ──────────────────────────────────────────────────────
  const at = (value, path) => path.split(".").reduce((v, k) => (v == null ? undefined : v[k]), value);
  const text = (v) => (Array.isArray(v) ? v.join("|") : v == null ? "" : String(v).trim());

  function derivationOf(canonical, path) {
    const entry = (canonical.fieldProvenance || {})[path];
    if (!entry) return "";
    if (entry.derivation) return entry.derivation;
    const d = canonical.fieldProvenanceDefaults || {};
    return (entry.origin || d.origin) === "derived" ? d.derivation || "" : "";
  }

  function fromEnvelope(e, path) {
    const c = e.canonical;
    if (!c || (path === "actor.name" && !(c.actor && c.actor.kind === "account"))) return "";
    return derivationOf(c, path).startsWith(LEGACY) ? "" : text(at(c, path));
  }

  function timelineColumnValue(e, id) {
    const def = BY_ID.get(id);
    if (!def) return "";
    const envelope = def.envelope.map((p) => () => fromEnvelope(e, p));
    const flat = def.flat.map((p) => () => text(at(e, p)));
    for (const read of id === "action" ? [...flat, ...envelope] : [...envelope, ...flat]) {
      const value = read();
      if (value) return value;
    }
    return "";
  }

  // ── The choice, per browser ────────────────────────────────────────────────
  function load() {
    try {
      return JSON.parse(localStorage.getItem(KEY) || "{}") || {};
    } catch {
      return {};
    }
  }

  let state = load();

  function save(surface, patch) {
    state = { ...state, [surface]: { ...state[surface], ...patch } };
    try {
      localStorage.setItem(KEY, JSON.stringify(state));
    } catch {
      /* the choice lasts for this page */
    }
  }

  // Unknown ids are dropped, so a stored choice from another version cannot break a timeline.
  function timelineColumnIds(surface) {
    const ids = (state[surface] || {}).ids;
    const known = Array.isArray(ids) ? ids.filter((id) => BY_ID.has(id) && !FIXED.includes(id)) : [];
    return known.length ? known : null;
  }

  // Description is the last column.
  function toggled(ids, id, on) {
    const rest = (ids || ["description"]).filter((other) => other !== id);
    if (!on) return rest;
    const description = rest.includes("description");
    const others = rest.filter((other) => other !== "description");
    if (id === "description") return [...others, id];
    return [...others, id, ...(description ? ["description"] : [])];
  }

  // ── Sort ───────────────────────────────────────────────────────────────────
  const sortable = (surface, id) => {
    const ids = timelineColumnIds(surface);
    return !!ids && (FIXED.includes(id) || ids.includes(id));
  };

  // The forensic timeline's stored sort key: a column id, else today's date/severity.
  const timelineSortKey = (key) => (key === "severity" || BY_ID.has(key) ? key : "date");

  function forensicColumnSort() {
    const key = timelineSort.key;
    return key !== "date" && key !== "severity" && sortable("forensic", key) ? key : null;
  }

  // As superIpKey in the server's sort worker (a parity test runs both).
  function ipv6Hex(text) {
    let t = text.split("%")[0];
    if (!t.includes(":")) return null;
    const v4 = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(t);
    if (v4) {
      const o = v4[2].split(".").map(Number);
      if (o.some((n) => n > 255)) return null;
      t = v4[1] + (o[0] * 256 + o[1]).toString(16) + ":" + (o[2] * 256 + o[3]).toString(16);
    }
    const halves = t.split("::");
    if (halves.length > 2) return null;
    const head = halves[0] ? halves[0].split(":") : [];
    const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
    const gap = 8 - head.length - tail.length;
    if (halves.length === 2 ? gap < 1 : gap !== 0) return null;
    const groups = head.concat(new Array(gap).fill("0"), tail);
    return groups.every((g) => /^[0-9a-f]{1,4}$/.test(g)) ? groups.map((g) => g.padStart(4, "0")).join("") : null;
  }

  // IPv4 ("4"), then IPv6 ("6"), then any other text ("7"), each in numeric or text order.
  function ipKey(value) {
    const text = value.trim().toLowerCase();
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
    if (m) return "4" + m.slice(1).map((o) => o.padStart(3, "0")).join("");
    const hex = ipv6Hex(text);
    return hex === null ? "7" + text : "6" + hex;
  }

  function sortValue(e, id) {
    const value = timelineColumnValue(e, id);
    if (!value) return null;
    const type = BY_ID.get(id).type;
    if (type === "number") return Number(value) || 0;
    return type === "ip" ? ipKey(value) : value.toLowerCase();
  }

  const byTime = (a, b) => {
    const [x, y] = [a.timestamp || "", b.timestamp || ""];
    return !x || !y ? (x ? 0 : 1) - (y ? 0 : 1) : x.localeCompare(y);
  };

  // The loaded forensic rows in column order, or null when the sort is not a column sort. Blank
  // cells are last in both directions; ties stay in time order.
  function timelineColumnSorted(events) {
    const id = forensicColumnSort();
    if (!id) return null;
    const flip = timelineSort.dir === "desc" ? -1 : 1;
    return events
      .map((e) => ({ e, k: sortValue(e, id) }))
      .sort((a, b) => {
        if (a.k === null || b.k === null) return (a.k === null) - (b.k === null) || byTime(a.e, b.e);
        return (a.k < b.k ? -flip : a.k > b.k ? flip : 0) || byTime(a.e, b.e);
      })
      .map((row) => row.e);
  }

  const superSort = () => {
    const sort = (state.super || {}).sort;
    return sort && sortable("super", sort.column) ? sort : null;
  };

  function timelineSuperSortQuery() {
    const sort = superSort();
    return sort ? "&" + new URLSearchParams({ sort: sort.column, dir: sort.dir }) : "";
  }

  // A sorted page names the store version of the page before it. When the store has changed, the
  // server sends no rows and the list starts again at page 1, with a note.
  let shownVersion = "";
  let restarted = false;

  function timelineSuperPageQuery(offset) {
    if (offset > 0) restarted = false;
    return superSort() && offset > 0 && shownVersion ? "&" + new URLSearchParams({ version: shownVersion }) : "";
  }

  function timelineSuperStale(data) {
    if (!data.sortStale) return false;
    restarted = true;
    shownVersion = "";
    return true;
  }

  // ── Header and cells ───────────────────────────────────────────────────────
  const cellClass = (id) => `tlc-cell tlc-c-${id.replace(".", "-")}`;

  function arrows(surface, id, active) {
    const cls = surface === "forensic" ? "tl-arrow" : "tl-arrow tlc-arrow";
    return ["asc", "desc"]
      .map((dir) => {
        const title = `Sort by ${BY_ID.get(id).label.toLowerCase()}, ${dir === "asc" ? "ascending" : "descending"}`;
        const on = active && active.column === id && active.dir === dir ? " active" : "";
        return `<button type="button" class="${cls}${on}" data-sortkey="${id}" data-sortdir="${dir}" title="${escAttr(title)}" aria-label="${escAttr(title)}">${dir === "asc" ? "▲" : "▼"}</button>`;
      })
      .join("");
  }

  const headCell = (surface, id, active) =>
    `<div class="${cellClass(id)}"><span class="tlc-label">${esc(BY_ID.get(id).label)}</span><span class="tl-sortarrows">${arrows(surface, id, active)}</span></div>`;

  // A narrow screen has no header arrows: one list instead.
  function sortSelect(surface, ids, active) {
    const option = (id, dir) => {
      const on = active && active.column === id && active.dir === dir ? " selected" : "";
      return `<option value="${id}:${dir}"${on}>${esc(BY_ID.get(id).label)} ${dir === "asc" ? "▲" : "▼"}</option>`;
    };
    const all = [...new Set([...FIXED, ...ids])].flatMap((id) => [option(id, "asc"), option(id, "desc")]);
    return `<select class="tlc-sortsel tl-pagesize-sel" data-surface="${surface}" aria-label="Sort by"><option value="">Sort by…</option>${all.join("")}</select>`;
  }

  // Replaces the forensic header's "Message" cell.
  function timelineForensicHead() {
    const ids = timelineColumnIds("forensic");
    if (!ids) return "";
    const active = forensicColumnSort() ? { column: timelineSort.key, dir: timelineSort.dir } : null;
    return `<div class="tlc-cells tlc-head">${ids.map((id) => headCell("forensic", id, active)).join("")}${sortSelect("forensic", ids, active)}</div>`;
  }

  function timelineSuperHead(data) {
    shownVersion = (data && data.version) || "";
    const ids = timelineColumnIds("super");
    if (!ids) return "";
    const active = superSort();
    const notes = [
      data && data.sortRefused
        ? "Narrow the filter to 1,000,000 rows or fewer to sort by a column. The rows are in time order."
        : "",
      restarted ? "The super-timeline changed while you were paging, so the list is back at page 1." : "",
    ];
    const note = notes.filter(Boolean).map((text) => `<div class="tlc-note">${text}</div>`).join("");
    return (
      note +
      `<div class="ev-header-row tlc-superhead"><div class="ev-header-ctrl"></div>` +
      `<div class="ev-header-time">Time<span class="tl-sortarrows">${arrows("super", "time", active)}</span></div>` +
      `<div class="tlc-cells tlc-head">${["severity", ...ids].map((id) => headCell("super", id, active)).join("")}${sortSelect("super", ids, active)}</div></div>`
    );
  }

  // One row's cells; "" in the default layout. `titleHtml` is the row's own, already-safe title.
  function timelineCells(surface, e, titleHtml) {
    const chosen = timelineColumnIds(surface);
    if (!chosen) return "";
    const ids = surface === "super" ? ["severity", ...chosen] : chosen;
    const cells = ids.map((id) => {
      const body = id === "description" ? titleHtml : esc(timelineColumnValue(e, id));
      return `<div class="${cellClass(id)}" data-label="${escAttr(BY_ID.get(id).label)}">${body}</div>`;
    });
    return `<div class="tlc-cells">${cells.join("")}</div>`;
  }

  // ── The picker ─────────────────────────────────────────────────────────────
  function menuHtml(surface) {
    const ids = timelineColumnIds(surface) || [];
    const sets = ["Default layout", ...Object.keys(SETS)]
      .map((name) => `<button type="button" class="src-menu-link" data-tlcset="${escAttr(name)}">${esc(name)}</button>`)
      .join("");
    const boxes = COLUMNS.filter((c) => !FIXED.includes(c.id))
      .map(
        (c) =>
          `<label class="src-item"><input type="checkbox" class="tlc-cb" value="${c.id}"${ids.includes(c.id) ? " checked" : ""}><span>${esc(c.label)}</span></label>`,
      )
      .join("");
    const rows =
      surface === "super"
        ? "The CSV has the rows that match the current filters, in time order."
        : "The CSV has the rows of the forensic export: scope and false positives apply, the toolbar filters do not.";
    return (
      `<div class="src-menu-actions">${sets}</div>${boxes}` +
      `<div class="tlc-csv"><button type="button" class="ev-bulk-btn" data-tlccsv="1"${ids.length ? "" : " disabled"}>CSV (these columns)</button>` +
      `<div class="tlc-note">${esc(rows)}</div></div>`
    );
  }

  function paintMenu(wrap) {
    const surface = wrap.getAttribute("data-tlc");
    wrap.querySelector(".tlc-menu").innerHTML = menuHtml(surface);
    wrap.querySelector(".tlc-btn").classList.toggle("active", !!timelineColumnIds(surface));
  }

  function redraw(surface) {
    if (surface === "super") superPage(0);
    else if (DfirState.lastFt()) renderTimelineEvents(DfirState.lastFt());
  }

  function choose(wrap, ids) {
    const surface = wrap.getAttribute("data-tlc");
    save(surface, { ids });
    // A column that left the screen must not keep ordering it.
    if (surface === "forensic" && !["date", "severity"].includes(timelineSort.key) && !sortable(surface, timelineSort.key))
      setTimelineSort("date", "asc");
    paintMenu(wrap);
    redraw(surface);
  }

  function csvUrl(surface) {
    const columns = [...FIXED, ...timelineColumnIds(surface)].join(",");
    const caseId = encodeURIComponent(superCaseId());
    if (surface === "forensic") return `/cases/${caseId}/incident-timeline.csv?${new URLSearchParams({ columns })}`;
    const p = new URLSearchParams(superQueryString());
    p.delete("offset");
    p.delete("limit");
    p.set("columns", columns);
    return `/cases/${caseId}/super-timeline.csv?${p}`;
  }

  function download(surface) {
    if (!superCaseId() || !timelineColumnIds(surface)) return;
    // The forensic file is built whole, so a busy or refused answer is reported like the other exports.
    if (surface === "forensic" && typeof downloadViaFetch === "function")
      return downloadViaFetch(csvUrl(surface), "incident-timeline-columns.csv", "timeline CSV");
    const a = document.createElement("a");
    a.href = csvUrl(surface);
    a.download = "";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  function sortSuper(column, dir) {
    save("super", { sort: column ? { column, dir } : null });
    superPage(0);
  }

  function onClick(e) {
    const hit = (selector) => e.target.closest && e.target.closest(selector);
    const arrow = hit(".tlc-arrow");
    if (arrow) return sortSuper(arrow.getAttribute("data-sortkey"), arrow.getAttribute("data-sortdir"));
    const wrap = hit(".tlc-wrap");
    for (const menu of document.querySelectorAll(".tlc-menu"))
      if (!wrap || !wrap.contains(menu)) menu.hidden = true;
    if (!wrap) return;
    if (hit(".tlc-btn")) {
      const menu = wrap.querySelector(".tlc-menu");
      if (menu.hidden) paintMenu(wrap);
      menu.hidden = !menu.hidden;
      return;
    }
    const set = hit("[data-tlcset]");
    if (set) return choose(wrap, SETS[set.getAttribute("data-tlcset")] || null);
    if (hit("[data-tlccsv]")) download(wrap.getAttribute("data-tlc"));
  }

  function onChange(e) {
    const hit = (selector) => e.target.closest && e.target.closest(selector);
    const box = hit(".tlc-cb");
    if (box) {
      const wrap = hit(".tlc-wrap");
      const ids = toggled(timelineColumnIds(wrap.getAttribute("data-tlc")), box.value, box.checked);
      return choose(wrap, ids.length ? ids : null);
    }
    const select = hit(".tlc-sortsel");
    if (!select) return;
    const [column, dir] = select.value.split(":");
    if (select.getAttribute("data-surface") === "super") return sortSuper(column, dir);
    setTimelineSort(column || "date", dir || "asc");
    redraw("forensic");
  }

  function initTimelineColumns() {
    document.addEventListener("click", onClick);
    document.addEventListener("change", onChange);
    for (const wrap of document.querySelectorAll(".tlc-wrap"))
      wrap.querySelector(".tlc-btn").classList.toggle("active", !!timelineColumnIds(wrap.getAttribute("data-tlc")));
  }

  window.initTimelineColumns = initTimelineColumns;
  window.timelineCells = timelineCells;
  window.timelineColumnSorted = timelineColumnSorted;
  window.timelineColumnValue = timelineColumnValue;
  window.timelineForensicHead = timelineForensicHead;
  window.timelineSortKey = timelineSortKey;
  window.timelineSuperHead = timelineSuperHead;
  window.timelineSuperSortQuery = timelineSuperSortQuery;
  window.timelineSuperPageQuery = timelineSuperPageQuery;
  window.timelineSuperStale = timelineSuperStale;
})();
