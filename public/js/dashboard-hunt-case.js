// Threat Hunt panel (#2670): the #sec-hunt-case section of a hunt-mode case.
//
// Shows whether the case is a proactive threat hunt, the coverage its hunts recorded (hosts that
// answered cleanly versus targeted; "coverage unknown" for uploaded exports), the graded hunt items
// (policy / new / rare / download, one entry per program with its hosts), and two analyst actions:
//   - Convert to incident — offered whenever the hunt holds any High or Critical finding; it keeps
//     every piece of evidence and marks the AI conclusions out of date.
//   - Re-grade with current baseline — re-grades this case against the client's current baseline,
//     including rows that were demoted, and says how many rows the raw record no longer holds.
//
// Every server- or evidence-derived string is written with textContent, never innerHTML.
(function () {
  "use strict";

  const byId = (id) => document.getElementById(id);
  let huntCaseRenderGen = 0;

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  async function call(url, opts) {
    try {
      const res = await fetch(url, opts);
      let body = {};
      try {
        body = await res.json();
      } catch {
        body = {};
      }
      return { ok: res.ok, status: res.status, body };
    } catch (e) {
      return { ok: false, status: 0, body: { error: String((e && e.message) || e) } };
    }
  }

  const post = (url, body) =>
    call(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

  const caseUrl = (caseId, tail) => `/cases/${encodeURIComponent(caseId)}/hunt/${tail}`;

  function coverageText(c) {
    if (!c) return "";
    if (!c.known) return `Coverage: ${c.reason}. No absence can be claimed and no percentage stated.`;
    const of = c.targeted ? ` of ${c.targeted} targeted` : "";
    const gap = c.notAnswered > 0 ? `; ${c.notAnswered} did not answer (coverage gap)` : "";
    const names = Array.isArray(c.partialArtifactNames) ? c.partialArtifactNames : [];
    const notGraded = names.length ? ` (rarity not graded for the kinds of item they report: ${names.join(", ")})` : "";
    const partial = c.partialArtifacts > 0 ? `; ${c.partialArtifacts} partial artifact collection${c.partialArtifacts === 1 ? "" : "s"}${notGraded}` : "";
    return `Coverage: ${c.answered} host${c.answered === 1 ? "" : "s"}${of} answered cleanly${gap}${partial}.`;
  }

  // Plain-English names for the reason a program was flagged; an unknown kind is shown as sent.
  const KIND_LABEL = {
    policy: "Policy violation",
    new: "New since last hunt",
    rare: "Rare program",
    download: "Flagged download",
  };

  const ITEMS_CAPTION =
    "One row per program or file the hunt flagged, grouped across every host that has it. " +
    "Flagged because says which check caught it; Why explains it in one line.";

  function td(child, cls) {
    const cell = el("td", null, cls);
    cell.appendChild(child);
    return cell;
  }

  function hostsCell(i) {
    const cell = el("td", null, "hunt-hosts");
    const n = Number(i.hostCount) || 0;
    cell.appendChild(el("div", `${n} ${n === 1 ? "host" : "hosts"}`, "hunt-host-count"));
    const more = i.moreHosts > 0 ? ` (+${i.moreHosts} more)` : "";
    cell.appendChild(el("div", `${(i.hosts || []).join(", ")}${more}`, "hunt-host-names"));
    return cell;
  }

  function itemRow(i) {
    const tr = el("tr");
    tr.appendChild(el("td", KIND_LABEL[i.kind] || i.kind, "hunt-kind"));
    tr.appendChild(el("td", i.label, "hunt-item"));
    tr.appendChild(td(el("span", i.severity, `hunt-sev sev-${i.severity}`), "hunt-sev-cell"));
    tr.appendChild(hostsCell(i));
    tr.appendChild(el("td", i.reason, "hunt-why"));
    return tr;
  }

  const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"];
  const KIND_ORDER = ["policy", "new", "rare", "download"];

  function present(values, order) {
    const set = new Set(values);
    const known = order.filter((v) => set.has(v));
    return [...known, ...[...set].filter((v) => !order.includes(v)).sort()];
  }

  function selectFilter(label, cls, values, text) {
    const wrap = el("label", null, "aa-filter");
    wrap.appendChild(el("span", label));
    const sel = el("select", null, cls);
    const all = el("option", "All");
    all.value = "";
    sel.appendChild(all);
    for (const v of values) {
      const o = el("option", text(v));
      o.value = v;
      sel.appendChild(o);
    }
    wrap.appendChild(sel);
    return { wrap, sel };
  }

  // The text a row's search box matches: what it is, where it is, why it was flagged — lower case.
  const haystack = (i) =>
    [KIND_LABEL[i.kind] || i.kind, i.label, (i.hosts || []).join(" "), i.reason].join(" ").toLowerCase();

  // The list is cut at the server's kept limit (the most severe first): say how many were flagged,
  // and that the filters cannot reach the rest. null when every flagged item is listed.
  function cutShort(listed, total, known) {
    if (typeof total !== "number") return null;
    if (known !== false && total <= listed) return null;
    return { of: known === false ? `at least ${total}` : String(total), known: known !== false };
  }

  function cutNote(listed, cut) {
    const regrade = cut.known ? "" : " This grading did not record the total — Re-grade to count them all.";
    return (
      `The hunt flagged ${cut.of} items. Only the ${listed} most severe are kept and listed here, ` +
      `so the filters and search cover only these.${regrade}`
    );
  }

  function filterBar(items, rows, cut) {
    const bar = el("div", null, "aa-filter-bar hunt-filter-bar");
    const kind = selectFilter("Flagged because", "hunt-filter-kind", present(items.map((i) => i.kind), KIND_ORDER), (k) => KIND_LABEL[k] || k);
    const sev = selectFilter("Severity", "hunt-filter-sev", present(items.map((i) => i.severity), SEV_ORDER), (v) => v);
    const q = el("input", null, "hunt-filter-q");
    q.type = "search";
    q.placeholder = "Search program, host or reason";
    const countText = (shown) =>
      cut ? `Showing ${shown} of ${rows.length} listed (${cut.of} flagged)` : `Showing ${shown} of ${rows.length}`;
    const count = el("span", countText(items.length), "aa-hit-count hunt-filter-count");
    const apply = () => {
      const needle = String(q.value || "").trim().toLowerCase();
      let shown = 0;
      for (const r of rows) {
        const ok =
          (!kind.sel.value || r.item.kind === kind.sel.value) &&
          (!sev.sel.value || r.item.severity === sev.sel.value) &&
          (!needle || r.text.includes(needle));
        r.tr.hidden = !ok;
        if (ok) shown++;
      }
      count.textContent = countText(shown);
    };
    kind.sel.addEventListener("change", apply);
    sev.sel.addEventListener("change", apply);
    q.addEventListener("input", apply);
    for (const n of [kind.wrap, sev.wrap, q, count]) bar.appendChild(n);
    return bar;
  }

  function itemsTable(items, total, known) {
    const wrap = el("div", null, "hunt-items");
    if (!items || !items.length) {
      wrap.appendChild(el("p", "No hunt item is graded on this case yet.", "ev-sub"));
      return wrap;
    }
    wrap.appendChild(el("p", ITEMS_CAPTION, "ev-sub hunt-items-caption"));
    const cut = cutShort(items.length, total, known);
    if (cut) wrap.appendChild(el("p", cutNote(items.length, cut), "hunt-items-cut"));
    const table = el("table", null, "hunt-items-table");
    const thead = el("thead");
    const head = el("tr");
    for (const h of ["Flagged because", "Program / file", "Severity", "Hosts", "Why"]) head.appendChild(el("th", h));
    thead.appendChild(head);
    table.appendChild(thead);
    const tbody = el("tbody");
    const rows = items.map((item) => ({ item, tr: itemRow(item), text: haystack(item) }));
    for (const r of rows) tbody.appendChild(r.tr);
    table.appendChild(tbody);
    wrap.appendChild(filterBar(items, rows, cut));
    const scroll = el("div", null, "hunt-items-scroll");
    scroll.appendChild(table);
    wrap.appendChild(scroll);
    return wrap;
  }

  async function convert(caseId, status) {
    const ok = window.confirm(
      "Convert this threat hunt to an incident?\n\nAll evidence and analyst work is kept. The case switches to " +
        "incident framing, and the current AI conclusions are marked out of date until the next synthesis.",
    );
    if (!ok) return;
    status.textContent = "Converting…";
    const r = await post(caseUrl(caseId, "convert-to-incident"), {});
    status.textContent = r.ok ? "Converted to an incident. Run synthesis to re-frame the conclusions." : `Convert failed: ${r.body.error || r.status}`;
    if (r.ok) loadHuntCase(caseId);
  }

  async function regrade(caseId, status) {
    const ok = window.confirm(
      "Re-grade this case with the client's current baseline?\n\nThis is audit-logged. Rows already demoted are " +
        "re-read from the raw record; rows the raw record has evicted cannot be recovered without a re-import.",
    );
    if (!ok) return;
    status.textContent = "Re-grading…";
    const r = await post(caseUrl(caseId, "regrade"), {});
    if (!r.ok) {
      status.textContent = `Re-grade failed: ${r.body.error || r.status}`;
      return;
    }
    const b = r.body;
    const evicted = b.evicted > 0 ? ` ${b.evicted} row${b.evicted === 1 ? " is no longer in the raw record — re-import to recover it." : "s are no longer in the raw record — re-import to recover them."}` : "";
    status.textContent = `Re-graded against baseline version ${b.baselineVersion}: ${b.changed} row${b.changed === 1 ? "" : "s"} changed, ${b.entries} hunt item${b.entries === 1 ? "" : "s"}.${evicted}`;
    loadHuntCase(caseId);
  }

  function actions(caseId, s) {
    const bar = el("div", null, "hunt-actions");
    const status = el("span", "", "ev-sub");
    if (s.convertOffered) {
      const b = el("button", "Convert to incident", "hunt-convert-btn");
      b.type = "button";
      b.title = "The hunt holds a High or Critical finding — convert it to an incident (keeps all evidence)";
      b.addEventListener("click", () => convert(caseId, status));
      bar.appendChild(b);
    }
    if (s.regradeAvailable) {
      const b = el("button", "Re-grade with current baseline", "hunt-regrade-btn");
      b.type = "button";
      b.addEventListener("click", () => regrade(caseId, status));
      bar.appendChild(b);
    }
    bar.appendChild(status);
    return bar;
  }

  async function loadHuntCase(caseId) {
    const box = byId("huntCasePanel");
    if (!box || !caseId) return;
    const gen = ++huntCaseRenderGen;
    const r = await call(caseUrl(caseId, "status"));
    if (gen !== huntCaseRenderGen) return;
    box.replaceChildren();
    if (!r.ok) {
      box.appendChild(el("p", `Threat hunt status unavailable: ${r.body.error || r.status}`, "ev-sub"));
      return;
    }
    const s = r.body;
    if (s.convertedFrom) {
      box.appendChild(el("p", `Converted from a threat hunt to an incident on ${s.convertedAt || "an earlier date"}.`, "ev-sub"));
    }
    if (!s.hunt) {
      if (!s.convertedFrom) box.appendChild(el("p", "This case is not a threat hunt. Pick the “Threat hunt” template to switch it to hunt mode.", "ev-sub"));
      return;
    }
    if (s.clientName) box.appendChild(el("p", `Client: ${s.clientName}${s.clientArchived ? " (archived)" : ""}${s.baselineVersion ? ` · baseline version ${s.baselineVersion}` : ""}`));
    box.appendChild(el("p", coverageText(s.coverage)));
    box.appendChild(itemsTable(s.items, s.itemsTotal, s.itemsTotalKnown));
    box.appendChild(actions(caseId, s));
  }

  window.loadHuntCase = loadHuntCase;
})();
