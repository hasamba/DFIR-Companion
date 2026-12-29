// Client Baseline confirm-list table (#3427): the rows waiting for the client, one row per program
// name (#3435: the server folds every folder and evidence family of a program; .lnk shortcuts are left
// off). The Path cell shows the first folder and, when there are more, every folder in a list. Filters (extension, evidence, text), "Group by program", a sort by how many hosts saw
// the file, "Select all shown", a live tick count, and paging ("Show 500 more") so every row stays
// reachable without drawing thousands at once. A group with one file gets no heading: grouping never
// adds a row.
//
// Ticks are kept by row key, so a filter change never loses them; the count says how many ticked rows
// the filter hides. Every string is written with textContent, never innerHTML.
(function () {
  "use strict";

  const PAGE = 500;
  const NO_PATH_LABEL = "(no path — cannot be approved)";
  const EVIDENCE = [
    ["", "Any evidence"],
    ["execution", "Ran"],
    ["presence", "Present on disk"],
    ["autorun", "Autorun"],
    ["download", "Downloaded"],
    ["installed", "Installed program"],
  ];
  const SORTS = [
    ["", "List order"],
    ["hosts-asc", "Fewest hosts first"],
    ["hosts-desc", "Most hosts first"],
    ["name", "Program A–Z"],
  ];
  const COLUMNS = ["", "Program", "Extension", "Path", "Hosts", "Evidence", "Publisher (unverified)", "Why pending"];
  // One class per column; the widths live in dashboard-sections.css (table-layout: fixed).
  const COL_CLASSES = ["tick", "program", "ext", "path", "hosts", "evidence", "publisher", "reason"];
  const HOSTS_INLINE = 2;

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  function select(id, options) {
    const s = el("select", null, "toolbar-select");
    s.id = id;
    for (const [value, label] of options) {
      const o = el("option", label);
      o.value = value;
      s.appendChild(o);
    }
    return s;
  }

  function tickBox(checked, onChange) {
    const box = el("input");
    box.type = "checkbox";
    box.checked = checked;
    box.addEventListener("change", () => onChange(box.checked));
    return box;
  }

  const list = (v) => (Array.isArray(v) ? v : []);
  const reasonsOf = (r) => list(r.reasons).length ? list(r.reasons) : r.reason ? [r.reason] : [];

  function matches(r, f) {
    if (f.ext && (r.extension || "") !== f.ext) return false;
    if (f.evidence && !list(r.evidence).includes(f.evidence)) return false;
    if (!f.text) return true;
    return [r.program, ...foldersOf(r), ...list(r.parts).map((p) => p && p.pathPattern)].some(
      (v) => typeof v === "string" && v.toLowerCase().includes(f.text),
    );
  }

  /** The row's folders: `paths` (#3435), or its one shown path from an older server. */
  const foldersOf = (r) => (list(r.paths).length ? list(r.paths) : r.pathPattern ? [r.pathPattern] : []);

  /** First folder, "(+N more folders)", and every folder in a <details> list a keyboard can open. */
  function pathCell(r) {
    const folders = foldersOf(r);
    if (folders.length <= 1) return el("td", folders[0] || NO_PATH_LABEL);
    const td = el("td");
    const more = el("details");
    more.appendChild(el("summary", `${folders[0]} (+${folders.length - 1} more folders)`));
    const ul = el("ul");
    for (const f of folders) ul.appendChild(el("li", f));
    more.appendChild(ul);
    td.appendChild(more);
    return td;
  }

  /** "N hosts: a, b, c (+M more)", every listed host in a <details> list when there are more than two. */
  function hostsCell(r) {
    const names = list(r.hosts);
    const total = Math.max(Number(r.hostCount) || 0, names.length);
    const head = `${total} host${total === 1 ? "" : "s"}: ${names.slice(0, HOSTS_INLINE).join(", ")}`;
    if (total <= HOSTS_INLINE) return el("td", head);
    const td = el("td");
    const more = el("details");
    more.appendChild(el("summary", `${head} (+${total - HOSTS_INLINE} more)`));
    const ul = el("ul");
    for (const n of names) ul.appendChild(el("li", n));
    more.appendChild(ul);
    td.appendChild(more);
    return td;
  }

  function colgroup() {
    const g = el("colgroup");
    for (const c of COL_CLASSES) g.appendChild(el("col", null, `cb-col-${c}`));
    return g;
  }

  const hostsOf = (r) => Number(r.hostCount) || 0;
  const nameOf = (r) => String(r.program || "").toLowerCase();
  const byName = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

  /** A compare function for one sort choice over items with a host count and a name; null keeps list order. */
  function comparer(sort, hosts, name) {
    if (sort === "name") return (a, b) => byName(name(a), name(b));
    if (sort !== "hosts-asc" && sort !== "hosts-desc") return null;
    const dir = sort === "hosts-asc" ? 1 : -1;
    return (a, b) => (hosts(a) - hosts(b)) * dir || byName(name(a), name(b));
  }

  /** A sorted copy of the rows; the caller's array is never reordered. */
  function sortRows(rows, sort) {
    const cmp = comparer(sort, hostsOf, nameOf);
    return cmp ? [...rows].sort(cmp) : rows;
  }

  /**
   * The rows as sections: one untitled section, or one per program group. A group with one file is
   * untitled (no heading row). Grouped and sorted, groups order by their total host sightings.
   */
  function sections(rows, grouped, sort) {
    if (!grouped) return [{ title: null, rows }];
    const byGroup = new Map();
    for (const r of rows) {
      const g = r.group || nameOf(r);
      if (!byGroup.has(g)) byGroup.set(g, []);
      byGroup.get(g).push(r);
    }
    const groups = [...byGroup].map(([key, members]) => ({
      key,
      title: members.length > 1 ? key : null,
      rows: members,
      hosts: members.reduce((n, r) => n + hostsOf(r), 0),
    }));
    const cmp = comparer(sort, (g) => g.hosts, (g) => g.key);
    return cmp ? groups.sort(cmp) : groups;
  }

  function rowLine(r, picked, onPick) {
    const tr = el("tr");
    const td = el("td");
    td.appendChild(tickBox(picked.has(r.key), (on) => onPick([r], on)));
    tr.appendChild(td);
    tr.append(el("td", r.program, "cb-program"), el("td", r.extension || ""), pathCell(r), hostsCell(r));
    for (const v of [list(r.evidence).join(", "), list(r.publishers).join(" | "), reasonsOf(r).join("; ")])
      tr.appendChild(el("td", v));
    return tr;
  }

  function headingLine(s, shownRows, picked, onPick) {
    const tr = el("tr", null, "cb-group");
    const td = el("td");
    td.appendChild(tickBox(shownRows.length > 0 && shownRows.every((r) => picked.has(r.key)), (on) => onPick(shownRows, on)));
    tr.appendChild(td);
    const title = el("td", `${s.title} — ${s.rows.length} program${s.rows.length === 1 ? "" : "s"}, ${s.hosts} host sighting${s.hosts === 1 ? "" : "s"}`);
    title.colSpan = COLUMNS.length - 1;
    tr.appendChild(title);
    return tr;
  }

  /**
   * Draws the toolbar and table into `box`. `picked` is a Set of row keys the caller owns; `onChange`
   * runs after every tick change so the caller can show its own state.
   */
  function mount(box, rows, picked, onChange) {
    const f = { ext: "", evidence: "", text: "", grouped: false, sort: "", limit: PAGE };
    const exts = [...new Set(rows.map((r) => r.extension || ""))].sort();
    const extSel = select("cbFilterExt", [["", "Any extension"], ...exts.map((e) => [e, e || "(none)"])]);
    const evSel = select("cbFilterEvidence", EVIDENCE);
    const sortSel = select("cbSort", SORTS);
    sortSel.title = "Sort by how many hosts saw each file";
    const search = el("input", null, "toolbar-input");
    search.id = "cbFilterText";
    search.type = "search";
    search.placeholder = "Search program or path";
    const groupBox = el("input");
    groupBox.type = "checkbox";
    groupBox.id = "cbGroupByProgram";
    const groupLabel = el("label");
    groupLabel.append(groupBox, " Group by program");
    const selectAll = el("button", "Select all shown", "ev-bulk-btn");
    selectAll.type = "button";
    const count = el("span", null, "ev-sub cb-tick-count");
    const tools = el("div", null, "cb-filters");
    tools.append(extSel, evSel, search, sortSel, groupLabel, selectAll, count);

    const table = el("table", null, "cb-candidates");
    const wrap = el("div", null, "cb-table-wrap");
    wrap.appendChild(table);
    const more = el("button", `Show ${PAGE} more`, "ev-bulk-btn");
    more.type = "button";
    const shownNote = el("p", null, "ev-sub cb-shown");
    let shown = [];

    const pick = (changed, on) => {
      for (const r of changed) on ? picked.add(r.key) : picked.delete(r.key);
      draw();
      onChange();
    };

    function countText(filtered) {
      const visible = new Set(filtered.map((r) => r.key));
      const hidden = [...picked].filter((k) => !visible.has(k)).length;
      return `${picked.size} program${picked.size === 1 ? "" : "s"} ticked${hidden ? ` (${hidden} hidden by the filter)` : ""}`;
    }

    function draw() {
      const filtered = sortRows(
        rows.filter((r) => matches(r, f)),
        f.sort,
      );
      table.replaceChildren(colgroup());
      const head = el("tr");
      for (const h of COLUMNS) head.appendChild(el("th", h));
      table.appendChild(head);
      shown = [];
      for (const s of sections(filtered, f.grouped, f.sort)) {
        if (shown.length >= f.limit) break;
        const take = s.rows.slice(0, f.limit - shown.length);
        if (s.title !== null) table.appendChild(headingLine(s, take, picked, pick));
        for (const r of take) table.appendChild(rowLine(r, picked, pick));
        shown.push(...take);
      }
      shownNote.textContent = shown.length < filtered.length ? `Showing ${shown.length} of ${filtered.length} — narrow the filter or show more.` : `${filtered.length} of ${rows.length} shown.`;
      more.hidden = shown.length >= filtered.length;
      count.textContent = countText(filtered);
    }

    const refilter = () => {
      f.limit = PAGE;
      draw();
    };
    extSel.addEventListener("change", () => ((f.ext = extSel.value), refilter()));
    evSel.addEventListener("change", () => ((f.evidence = evSel.value), refilter()));
    search.addEventListener("input", () => ((f.text = search.value.trim().toLowerCase()), refilter()));
    sortSel.addEventListener("change", () => ((f.sort = sortSel.value), refilter()));
    groupBox.addEventListener("change", () => ((f.grouped = groupBox.checked), refilter()));
    selectAll.addEventListener("click", () => pick(shown, true));
    more.addEventListener("click", () => ((f.limit += PAGE), draw()));
    box.replaceChildren(tools, wrap, shownNote, more);
    draw();
  }

  window.mountClientBaselineTable = mount;
})();
