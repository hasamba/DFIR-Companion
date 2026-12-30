// Hunt Workbench → Check an indicator list (#4385): paste or upload a list, check every row of the
// case once, open the matching rows, and promote rows or add values to the case IOCs only when the
// analyst ticks them.
//
// An IIFE because it owns state. NOT AN ES MODULE: the case connect list calls the published name.
//
// Every value is attacker-shaped (the list comes from a third party, the rows from evidence), so the
// card is built with textContent only — never innerHTML. No AI is involved.
(function () {
  const POLL_MS = 1000;
  const PROMOTE_MAX = 500;
  const FILE_MAX_BYTES = 1024 * 1024;
  const CONFIRM_SHOWN = 5;
  const TYPE_LABEL = { ip: "IP", range: "Range", domain: "Domain", hash: "Hash", file: "File", url: "URL" };
  const WHERE_LABEL = { forensic: "Forensic", super: "Super only" };

  let currentCaseId = "";
  let loadGen = 0;
  let timer = null;
  let view = null;
  let runId = ""; // the check whose ticks and open rows are on screen
  let ui = null;
  const tickedValues = new Set();
  const openRows = new Map(); // value index -> { rows, listed, total, ticked }

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  function button(label, onClick) {
    const b = el("button", label);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function checkbox(checked, onChange, label) {
    const box = el("input");
    box.type = "checkbox";
    box.checked = checked;
    box.setAttribute("aria-label", label);
    box.addEventListener("change", () => onChange(box.checked));
    return box;
  }

  function row(cells, tag) {
    const tr = el("tr");
    for (const cell of cells) {
      const td = el(tag || "td");
      if (typeof cell === "object") td.appendChild(cell);
      else td.textContent = String(cell);
      tr.appendChild(td);
    }
    return tr;
  }

  const url = (suffix) => `/cases/${encodeURIComponent(currentCaseId)}${suffix}`;
  const say = (text) => {
    if (ui) ui.message.textContent = text;
  };

  async function call(path, body) {
    const init = body ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) } : undefined;
    const res = await fetch(url(path), init);
    let json = {};
    try {
      json = await res.json();
    } catch {
      json = {};
    }
    return { status: res.status, ok: res.ok, json };
  }

  // One request of the case on screen; an answer for a case the analyst left is dropped.
  async function ask(path, body) {
    const gen = loadGen;
    try {
      const out = await call(path, body);
      if (gen !== loadGen) return null;
      if (!out.ok) {
        say((out.json && out.json.error) || `request failed (${out.status})`);
        return null;
      }
      return out.json;
    } catch (e) {
      if (gen === loadGen) say(String((e && e.message) || e));
      return null;
    }
  }

  // A tick is a position in one check's results: another check's results make it name something else.
  function showRun(id) {
    if (id === runId) return;
    runId = id;
    tickedValues.clear();
    openRows.clear();
  }

  function needCase() {
    if (currentCaseId) return true;
    say("Open a case first.");
    return false;
  }

  async function preview() {
    if (!needCase()) return;
    const parsed = await ask("/indicator-check/parse", { list: ui.list.value });
    if (!parsed) return;
    say(`${parsed.values.length} value(s) recognised, ${parsed.unreadTotal} line(s) not read.`);
    ui.preview.textContent = "";
    if (parsed.values.length) {
      const table = el("table");
      table.appendChild(row(["Line", "Type", "Value"], "th"));
      for (const v of parsed.values) table.appendChild(row([v.line, v.ambiguous ? "File name or domain" : TYPE_LABEL[v.type], v.value]));
      ui.preview.appendChild(table);
    }
    paintUnread(ui.preview, parsed);
  }

  function paintUnread(into, data) {
    if (!data.unreadTotal) return;
    into.appendChild(el("div", `${data.unreadTotal} line(s) not read:`, "hq-help"));
    const list = el("ul");
    for (const u of data.unread) list.appendChild(el("li", `line ${u.line}: ${u.text} (${u.reason})`));
    into.appendChild(list);
  }

  async function check() {
    if (!needCase()) return;
    const author = (document.getElementById("hqAuthor") || {}).value || "";
    const started = await ask("/indicator-check", { list: ui.list.value, author });
    if (!started) return;
    ui.preview.textContent = "";
    say("");
    await refresh();
  }

  async function cancel() {
    if (await ask("/indicator-check/cancel", {})) say("Stopping…");
  }

  function schedule() {
    if (timer) clearTimeout(timer);
    timer = setTimeout(refresh, POLL_MS);
  }

  async function refresh() {
    if (!currentCaseId || !ui) return;
    const data = await ask("/indicator-check");
    if (!data) return;
    view = data;
    showRun((data.run && data.run.id) || "");
    if (view.run && view.list && !ui.list.value) ui.list.value = view.list;
    paint();
    if (view.verifying || (view.run && view.run.status === "running")) schedule();
  }

  const rank = (r) => {
    if (r.state === "found") return r.common.length ? 3 : 0;
    return r.state === "lab-only" ? 1 : 2;
  };

  function notices() {
    const out = [];
    const run = view.run;
    if (run.status !== "done" || run.changedDuringRun) {
      const why = run.changedDuringRun && run.status === "done" ? "the case changed during the check" : run.status;
      out.push(`Not fully checked (${why}${run.error ? `: ${run.error}` : ""}).`);
    }
    if (view.stale) out.push("The case changed since this check. Check again.");
    if (view.verifying) out.push("Checking whether the case changed since this check…");
    if (view.losses.length) out.push(`Not every row could be searched: ${view.losses.join("; ")}.`);
    if (!run.saved) out.push("The case is closed: this result is not kept with it.");
    return out;
  }

  const SUMMARY = [
    ["found", "found"],
    ["lab-only", "only in lab results"],
    ["not-found", "not found"],
  ];

  // The list scrolls, so what was not found and what was not read is also said above it. A state
  // that is not one of the three above was not fully checked, and never counts as "not found".
  function summaryText() {
    const count = (state) => view.results.filter((r) => r.state === state).length;
    const counts = SUMMARY.map(([state, label]) => [count(state), label]);
    counts.push([view.results.length - counts.reduce((sum, [n]) => sum + n, 0), "not fully checked"]);
    if (view.unreadTotal) counts.push([view.unreadTotal, "line(s) not read, listed below the results"]);
    return `${counts.filter(([n]) => n).map(([n, label]) => `${n} ${label}`).join(", ")}.`;
  }

  function resultText(r) {
    const tags = [];
    if (r.common.length) tags.push(`common: ${r.common.join(", ")}`);
    if (r.rows && r.subdomainRows === r.rows) tags.push("subdomain");
    else if (r.subdomainRows) tags.push(`${r.subdomainRows} subdomain row(s)`);
    if (r.ioc) tags.push(r.ioc.verdict ? `already a case IOC (${r.ioc.verdict})` : "already a case IOC");
    return tags.length ? `${r.text} · ${tags.join(" · ")}` : r.text;
  }

  function rowsText(r) {
    if (!r.rows) return "0";
    const lab = r.labRows ? `, lab ${r.labRows}` : "";
    const times = r.occurrences > r.rows ? `, ${r.occurrences} occurrences` : "";
    return `${r.rows} (forensic ${r.forensicRows}, super only ${r.superOnlyRows}${lab}${times})`;
  }

  const hostsText = (r) => (r.moreHosts ? `${r.hosts.join(", ")} and more than ${r.hosts.length}` : r.hosts.join(", "));
  const when = (t) => (t ? String(t).slice(0, 19).replace("T", " ") : "");

  function tickCell(r) {
    if (r.type === "range" || r.ioc) return "";
    return checkbox(tickedValues.has(r.index), (on) => (on ? tickedValues.add(r.index) : tickedValues.delete(r.index)), `Add ${r.value} to case IOCs`);
  }

  function resultRow(r) {
    const show = r.listedRows ? button(openRows.has(r.index) ? "Hide rows" : "Show rows", () => toggleRows(r.index)) : "";
    return row([tickCell(r), r.value, r.ambiguous ? "File name or domain" : TYPE_LABEL[r.type], resultText(r), rowsText(r), hostsText(r), when(r.firstSeen), when(r.lastSeen), show]);
  }

  function rowsPanel(index) {
    const state = openRows.get(index);
    const tr = el("tr");
    const td = el("td");
    td.colSpan = 9;
    tr.appendChild(td);
    if (state.listed < state.total) td.appendChild(el("div", `The first ${state.listed} of ${state.total} rows can be opened.`, "hq-help"));
    const table = el("table");
    table.appendChild(row(["", "Where", "Time", "Host", "Severity", "Event"], "th"));
    for (const e of state.rows) {
      const tick =
        e.where === "super"
          ? checkbox(state.ticked.has(e.id), (on) => (on ? state.ticked.add(e.id) : state.ticked.delete(e.id)), `Promote row ${e.id}`)
          : "";
      table.appendChild(row([tick, e.lab ? `${WHERE_LABEL[e.where]} · Lab` : WHERE_LABEL[e.where], when(e.timestamp), e.asset, e.severity, e.description]));
    }
    td.appendChild(table);
    const actions = el("div", null, "hq-row");
    if (state.rows.length < state.listed) actions.appendChild(button("Load more", () => loadRows(index)));
    if (state.rows.some((e) => e.where === "super")) actions.appendChild(button("Promote ticked rows", () => promote(index)));
    td.appendChild(actions);
    return tr;
  }

  async function loadRows(index) {
    const state = openRows.get(index);
    const run = runId;
    const page = await ask(`/indicator-check/rows?value=${index}&offset=${state.rows.length}`);
    if (!page || run !== runId) return;
    // Rows of another check: show that check instead.
    if (page.runId !== run) return refresh();
    openRows.set(index, { ...state, rows: state.rows.concat(page.rows), listed: page.listed, total: page.total });
    paint();
  }

  async function toggleRows(index) {
    if (openRows.has(index)) {
      openRows.delete(index);
      paint();
      return;
    }
    openRows.set(index, { rows: [], listed: 0, total: 0, ticked: new Set() });
    await loadRows(index);
  }

  async function promote(index) {
    const ids = [...openRows.get(index).ticked];
    if (!ids.length) return say("Tick the rows to promote first.");
    if (ids.length > PROMOTE_MAX) return say(`Promote at most ${PROMOTE_MAX} rows at once.`);
    const out = await ask("/super-timeline/promote", { eventIds: ids, indicatorRunId: runId });
    if (!out) return refresh();
    say(`Promoted ${out.promoted} row(s) to the forensic timeline.`);
    openRows.delete(index);
    await refresh();
    await toggleRows(index);
  }

  async function addIocs() {
    const chosen = view.results.filter((r) => tickedValues.has(r.index));
    if (!chosen.length) return say("Tick the values to add first.");
    const run = runId;
    const more = chosen.length > CONFIRM_SHOWN ? ` and ${chosen.length - CONFIRM_SHOWN} more` : "";
    const named = chosen.slice(0, CONFIRM_SHOWN).map((r) => r.value).join(", ") + more;
    const question = `Add ${chosen.length} value(s) to the case IOCs: ${named}? If auto-enrichment is on, this sends them to the configured lookup services.`;
    if (!confirm(question)) return;
    const gen = loadGen;
    let added = 0;
    let held = 0;
    const failed = [];
    for (const r of chosen) {
      const out = await call("/iocs", { type: r.type, value: r.value, indicatorRunId: run });
      if (gen !== loadGen) return;
      // A newer check also answers 409: that one is not "already there".
      if (out.status === 409 && String(out.json && out.json.error).includes("checked again")) {
        say(out.json.error);
        return refresh();
      }
      if (out.ok) added++;
      else if (out.status === 409) held++;
      else failed.push(`${r.value}: ${(out.json && out.json.error) || out.status}`);
    }
    tickedValues.clear();
    say(`Added ${added} IOC(s), ${held} already there.${failed.length ? ` Failed: ${failed.join("; ")}` : ""}`);
    await refresh();
  }

  function paintResults() {
    const table = el("table");
    table.appendChild(row(["IOC", "Value", "Type", "Result", "Rows", "Hosts", "First seen", "Last seen", "Rows"], "th"));
    for (const r of [...view.results].sort((a, b) => rank(a) - rank(b) || a.index - b.index)) {
      table.appendChild(resultRow(r));
      if (openRows.has(r.index)) table.appendChild(rowsPanel(r.index));
    }
    ui.results.appendChild(table);
    const actions = el("div", null, "hq-row");
    actions.appendChild(button("Add ticked values to case IOCs", addIocs));
    ui.results.appendChild(actions);
    paintUnread(ui.results, view);
  }

  function paint() {
    const running = !!(view && view.run && view.run.status === "running");
    ui.check.disabled = running;
    ui.cancel.hidden = !running;
    ui.results.textContent = "";
    if (!view || !view.run) return;
    if (running) {
      const progress = view.run.rowsTotal ? `Checking… ${view.run.rowsRead} of about ${view.run.rowsTotal} rows` : "Waiting to start…";
      ui.results.appendChild(el("div", progress, "hq-help"));
      return;
    }
    for (const text of notices()) ui.results.appendChild(el("div", text, "hq-status"));
    ui.results.appendChild(el("div", `Checked ${when(view.run.at)} UTC by ${view.run.author}.`, "hq-help"));
    ui.results.appendChild(el("div", summaryText(), "hq-status"));
    paintResults();
  }

  async function readFile(file) {
    if (!file) return;
    if (file.size > FILE_MAX_BYTES) return say("The file is larger than 1 MB.");
    ui.list.value = await file.text();
    await preview();
  }

  function build(box) {
    const list = el("textarea");
    list.rows = 6;
    list.cols = 80;
    list.placeholder = "One IP, range, domain, hash, file name or URL per line. Defanged values are accepted.";
    list.setAttribute("aria-label", "Indicator list");
    const file = el("input");
    file.type = "file";
    file.accept = ".txt,.csv,text/plain,text/csv";
    file.setAttribute("aria-label", "Upload list");
    file.addEventListener("change", () => readFile(file.files && file.files[0]));
    const actions = el("div", null, "hq-row");
    const run = button("Check", check);
    const stop = button("Cancel", cancel);
    stop.hidden = true;
    for (const node of [file, button("Preview", preview), run, stop]) actions.appendChild(node);
    const parts = { list, check: run, cancel: stop, message: el("div", "", "hq-status"), preview: el("div", null, "hq-results"), results: el("div", null, "hq-results") };
    box.textContent = "";
    for (const node of [list, actions, parts.message, parts.preview, parts.results]) box.appendChild(node);
    return parts;
  }

  function loadIndicatorCheck(caseId) {
    const box = document.getElementById("indicatorCheck");
    if (!box) return;
    // The panels of the case on screen load again on a reconnect: keep what the analyst typed.
    if (caseId && caseId === currentCaseId && ui) return void refresh();
    currentCaseId = caseId || "";
    loadGen++;
    if (timer) clearTimeout(timer);
    view = null;
    showRun("");
    ui = build(box);
    if (currentCaseId) refresh();
  }

  window.loadIndicatorCheck = loadIndicatorCheck;
})();
