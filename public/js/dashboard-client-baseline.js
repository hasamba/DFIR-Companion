// Client Baseline panel (#2670): the #sec-client-baseline section of a threat-hunt case.
//
// Link the case to a client profile, export the client's "please confirm" list (CSV / Markdown),
// mark candidates Approved / Not allowed / Unknown in bulk, import the client's filled CSV, and keep
// the client's blocked / approved download sources. Seeing a program never approves it: only a mark
// does, saved with who, when and its source. Editing a profile is the instance administrator's
// (the server answers 403 to anyone else); earlier hunts are listed only when the viewer may open them.
// Creating, editing, archiving and deleting a client (#2941) are shown to the administrator only.
//
// #3427: the confirm list arrives one row per file (rows), drawn by dashboard-client-baseline-table.js;
// a mark is saved per underlying item (row.parts), so a verdict covers exactly what it did before. The
// Mark / Import bar shows as soon as the client is known; the list loads after, with a loading line.
//
// Every server- or evidence-derived string is written with textContent, never innerHTML.
(function () {
  "use strict";

  const byId = (id) => document.getElementById(id);
  let baselineRenderGen = 0;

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

  const send = (method, url, body) =>
    call(url, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

  const huntUrl = (caseId, tail) => `/cases/${encodeURIComponent(caseId)}/hunt/${tail}`;
  const profileUrl = (pid, tail) => `/client-profiles/${encodeURIComponent(pid)}${tail ? `/${tail}` : ""}`;
  const failText = (r) => (r.status === 403 ? "only the instance administrator can edit a client profile" : r.body.error || r.status);

  // The bundled download-categories list (companion/data/hunt/download-categories.json), id → plain
  // label. The ids are the stored values; a test keeps this table in step with the JSON file.
  const DOWNLOAD_CATEGORY_LABELS = [
    ["torrent", "Torrent"],
    ["file-sharing", "File sharing"],
    ["cloud-storage", "Cloud storage"],
    ["paste-sites", "Paste sites"],
    ["remote-access", "Remote access"],
  ];
  const DOMAIN_HINT = "One domain per line; subdomains are included.";
  const MAX_MARKS_PER_SAVE = 5000; // the server's per-call limit (routes/clientProfiles.ts)
  const SKIPPED_SHOWN = 5;
  /** " Skipped: line 2: <reason>; …" for the first few skipped CSV rows, or "" when none. */
  const skippedText = (skipped) => {
    if (!Array.isArray(skipped) || !skipped.length) return "";
    const shown = skipped.slice(0, SKIPPED_SHOWN).map((s) => `line ${s.line}: ${s.reason}`).join("; ");
    const more = skipped.length > SKIPPED_SHOWN ? ` (+${skipped.length - SKIPPED_SHOWN} more)` : "";
    return ` Skipped: ${shown}${more}`;
  };

  function button(text) {
    const b = el("button", text, "ev-bulk-btn");
    b.type = "button";
    return b;
  }

  /** A labelled field: the label above its control, an optional hint below (the Settings .sfield look). */
  function field(labelText, control, hint) {
    const box = el("div", null, "sfield");
    const label = el("label", labelText);
    if (control.id) label.htmlFor = control.id;
    box.append(label, control);
    if (hint) box.appendChild(el("span", hint, "sfield-hint"));
    return box;
  }

  function askSource() {
    const s = window.prompt("Source of this answer (for the audit log), e.g. “client email 2026-11-20”:", "");
    return s && s.trim() ? s.trim() : null;
  }

  // #2941: client management is the instance administrator's (js/dashboard-client-admin.js).
  const isAdmin = () => typeof isClientAdmin === "function" && typeof clientAdminBar === "function" && isClientAdmin();
  const optionLabel = (c) => `${c.name}${c.archived ? " (archived)" : ""}`;
  let showArchived = false; // the administrator's "Show archived clients" tick box

  async function linkRow(caseId, info, status) {
    const admin = isAdmin();
    const list = await call(admin && showArchived ? "/client-profiles?includeArchived=1" : "/client-profiles");
    const clients = list.ok && Array.isArray(list.body) ? list.body.slice() : [];
    // An archived client stays visible while this case is linked to it, so the box shows the real link.
    if (info.client && !clients.some((p) => p.id === info.client.id)) clients.push(info.client);
    const select = el("select", null, "toolbar-select");
    select.id = "cbClientSelect";
    select.appendChild(el("option", "— pick a client —")).value = "";
    for (const p of clients) {
      const o = el("option", optionLabel(p));
      o.value = p.id;
      if (info.client && info.client.id === p.id) o.selected = true;
      select.appendChild(o);
    }
    if (info.client) select.value = info.client.id;
    const link = button("Link case to client");
    link.addEventListener("click", async () => {
      if (!select.value) return;
      const picked = clients.find((p) => p.id === select.value);
      if (picked && picked.archived) return void (status.textContent = "This client is archived. Unarchive it before linking a case to it.");
      const r = await send("POST", huntUrl(caseId, "client"), { clientId: select.value });
      status.textContent = r.ok ? "Linked." : `Link failed: ${r.status === 403 ? "linking needs case administrator rights" : r.body.error || r.status}`;
      if (r.ok) loadClientBaseline(caseId, status.textContent, { relinked: true });
    });
    const controls = el("div", null, "cb-link-row");
    controls.append(select, link);
    if (admin) {
      // #2735/#2941: creating a client is the instance administrator's, as in the New Case dialog.
      const create = button("New client…");
      create.addEventListener("click", async () => {
        const name = window.prompt("Client name (e.g. “Client A”):", "");
        if (!name || !name.trim()) return;
        const r = await send("POST", "/client-profiles", { name: name.trim() });
        status.textContent = r.ok ? `Client “${r.body.name}” created — link it above.` : `Create failed: ${failText(r)}`;
        if (r.ok) loadClientBaseline(caseId, status.textContent);
      });
      controls.appendChild(create);
    }
    const row = field("Client", controls);
    row.classList.add("cb-link");
    row.querySelector("label").htmlFor = select.id;
    const bar = admin
      ? clientAdminBar({
          select,
          clients,
          status,
          showArchived,
          onToggleArchived: (on) => {
            showArchived = on;
            loadClientBaseline(caseId);
          },
          onChanged: (note) => loadClientBaseline(caseId, note),
        })
      : null;
    if (bar) row.appendChild(bar);
    return row;
  }

  function summary(caseId, info) {
    const box = el("div", null, "cb-summary");
    const c = info.client;
    const head = el("p", `${optionLabel(c)} · baseline version ${info.currentVersion}${info.pinnedVersion !== null ? ` · this case graded against version ${info.pinnedVersion}` : ""} · `);
    head.appendChild(el("span", info.pending === null || info.pending === undefined ? "counting items waiting for the client…" : `${info.pending} item${info.pending === 1 ? "" : "s"} waiting for the client`, "cb-pending"));
    box.appendChild(head);
    if (info.pinnedVersion !== null && info.currentVersion !== info.pinnedVersion)
      box.appendChild(el("p", "The baseline changed since this case was graded. Use “Re-grade with current baseline” in the Threat Hunt panel to apply it here.", "ev-sub"));
    if (c.defaultServerSetId) box.appendChild(el("p", `Default server set for new hunt cases: ${c.defaultServerSetId}`, "ev-sub"));
    const exports = el("p");
    for (const [fmt, label] of [["csv", "Export confirm list (CSV)"], ["md", "Export confirm list (Markdown)"]]) {
      const a = el("a", label);
      a.href = huntUrl(caseId, `confirm-list.${fmt}`);
      a.setAttribute("download", "");
      exports.append(a, " ");
    }
    box.appendChild(exports);
    box.appendChild(el("p", "Filled automatically from this case's hunt results (programs, autoruns and downloads the client has not confirmed yet, rarest first) — nothing to type. Send the confirm list to the client and mark their answers below; the answers carry over to the client's next hunt cases.", "ev-sub cb-auto-hint"));
    if (info.earlierHunts && info.earlierHunts.length)
      box.appendChild(el("p", `Earlier hunts you can open: ${info.earlierHunts.map((h) => `${h.name} (${h.caseId})`).join(", ")}`, "ev-sub"));
    return box;
  }

  /** The marks one ticked row stands for: one per underlying item, each with its own identity (#2731, #3427). */
  function partsOf(row) {
    const parts = Array.isArray(row.parts) && row.parts.length ? row.parts : [row];
    return parts.map((p) => ({ family: p.family, program: p.program, pathPattern: p.pathPattern || "", sha256: p.sha256 || [], sha1: p.sha1 || [], approvableSigner: p.approvableSigner }));
  }

  /** `selected()` returns the ticked rows; it is empty until the list has loaded. */
  function markBar(caseId, pid, selected, status) {
    const bar = el("div", null, "cb-marks");
    for (const [verdict, label] of [["approved", "Mark Approved"], ["not-allowed", "Mark Not allowed"], ["unknown", "Reset to Unknown"]]) {
      const b = button(label);
      b.addEventListener("click", async () => {
        const rows = selected();
        if (!rows.length) return void (status.textContent = "Tick at least one item first.");
        const all = rows.flatMap(partsOf);
        // An approval with no path could never match and the server refuses it (#2747): leave those out and say why.
        const chosen = verdict === "approved" ? all.filter((c) => c.pathPattern) : all;
        const left = all.length - chosen.length;
        const why = left ? `${left} item${left === 1 ? " has no file path or hash and cannot be approved; mark it Not allowed or approve its file instead." : "s have no file path or hash and cannot be approved; mark them Not allowed or approve their files instead."}` : "";
        if (!chosen.length) return void (status.textContent = why);
        if (chosen.length > MAX_MARKS_PER_SAVE)
          return void (status.textContent = `${chosen.length} items are ticked; one save takes at most ${MAX_MARKS_PER_SAVE}. Tick fewer, or use the client's CSV.`);
        const source = askSource();
        if (!source) return;
        // The hashes (SHA-256 and the usable Amcache SHA1) and the verified signer go with the mark, or an approval could never match (#2731).
        const marks = chosen.map((c) => ({
          verdict,
          family: c.family,
          program: c.program,
          pathPattern: c.pathPattern,
          sha256: c.sha256 || [],
          sha1: c.sha1 || [],
          ...(c.approvableSigner ? { signer: c.approvableSigner } : {}),
        }));
        const r = await send("POST", profileUrl(pid, "marks"), { marks, source });
        const text = [r.ok ? `Saved as baseline version ${r.body.version}.` : `Save failed: ${failText(r)}`, why].filter(Boolean).join(" ");
        status.textContent = text;
        if (r.ok) loadClientBaseline(caseId, text);
      });
      bar.appendChild(b);
    }
    const file = el("input");
    file.type = "file";
    file.accept = ".csv,text/csv";
    file.hidden = true;
    file.addEventListener("change", async () => {
      const f = file.files && file.files[0];
      if (!f) return;
      const source = askSource();
      const csv = source ? await f.text() : "";
      file.value = ""; // #3430: picking the same file again (a retry) must fire "change" again
      if (!source) return;
      const r = await send("POST", profileUrl(pid, "marks/import"), { csv, source });
      // Name why rows were skipped (e.g. an Approved row with no path, #2747), on success and on a refusal alike.
      const said = r.ok ? `Imported ${r.body.imported} answer${r.body.imported === 1 ? "" : "s"}; ${r.body.skipped.length} row${r.body.skipped.length === 1 ? "" : "s"} skipped.` : `Import failed: ${failText(r)}.`;
      // #3430: answered rows past the read limit are named on their own, never hidden in the skipped preview.
      const notRead = r.body.notRead ? ` ${r.body.notRead} answered row${r.body.notRead === 1 ? " past the CSV read limit was not" : "s past the CSV read limit were not"} imported — split the file.` : "";
      const text = `${said}${notRead}${skippedText(r.body.skipped)}`;
      status.textContent = text;
      if (r.ok) loadClientBaseline(caseId, text);
    });
    const pick = button("Import the client's filled CSV…");
    pick.addEventListener("click", () => file.click());
    bar.append(pick, file);
    return bar;
  }

  /** Tick boxes for the bundled categories; a stored id outside the list stays as its own ticked box, so a save never drops it. */
  function categoryBoxes(stored) {
    const ids = DOWNLOAD_CATEGORY_LABELS.map(([id]) => id);
    const extra = stored.filter((id) => !ids.includes(id)).map((id) => [id, id]);
    const wrap = el("div", null, "cb-cats");
    const boxes = [];
    for (const [id, label] of [...DOWNLOAD_CATEGORY_LABELS, ...extra]) {
      const box = el("input");
      box.type = "checkbox";
      box.value = id;
      box.checked = stored.includes(id);
      const lab = el("label");
      lab.append(box, label);
      wrap.appendChild(lab);
      boxes.push(box);
    }
    const group = el("div", null, "sfield");
    group.append(el("label", "Blocked categories"), wrap);
    group.appendChild(el("span", "Each category is the bundled list of known sites of that kind.", "sfield-hint"));
    return { group, boxes };
  }

  function domainArea(id, label, values, example) {
    const t = el("textarea");
    t.id = id;
    t.rows = 3;
    t.placeholder = example;
    t.value = (values || []).join("\n");
    return { node: field(label, t, DOMAIN_HINT), area: t };
  }

  async function domainsEditor(pid, status) {
    const r = await call(profileUrl(pid));
    if (!r.ok) return el("p", "Blocked download categories and sites: editable by the instance administrator.", "ev-sub");
    const b = r.body.baseline || {};
    const box = el("div", null, "cb-policy");
    box.appendChild(el("h3", "Download policy (optional)", "cb-policy-title"));
    box.appendChild(
      el(
        "p",
        "Downloads from a blocked category or a blocked site are graded as policy violations; runnable or archive files (.exe, .msi, .zip …) downloaded from anywhere other than an approved source, or with no recorded source, are flagged.",
        "cb-policy-note",
      ),
    );
    box.appendChild(
      el(
        "p",
        "Typed in by you, from the client's own rules — never filled automatically. The grey text is only an example. Leave it empty if the client has no download policy: nothing is graded as a policy violation and the rest of the hunt works as usual.",
        "cb-policy-note cb-manual-hint",
      ),
    );
    const cats = categoryBoxes(b.blockedCategories || []);
    const blocked = domainArea("cbBlockedSites", "Blocked sites", b.blockedDomains, "files.example\nshare.example");
    const approved = domainArea("cbApprovedSources", "Approved download sources", b.approvedDomains, "downloads.example\nupdates.example");
    const save = button("Save download policy");
    const lines = (t) => t.value.split(/\s+/).map((x) => x.trim()).filter(Boolean);
    save.addEventListener("click", async () => {
      const source = askSource();
      if (!source) return;
      const blockedCategories = cats.boxes.filter((x) => x.checked).map((x) => x.value);
      const w = await send("PUT", profileUrl(pid, "domains"), { blockedCategories, blockedDomains: lines(blocked.area), approvedDomains: lines(approved.area), source });
      status.textContent = w.ok ? `Saved as baseline version ${w.body.version}.` : `Save failed: ${failText(w)}`;
    });
    box.append(cats.group, blocked.node, approved.node, save);
    return box;
  }

  /** `note` is shown in the fresh status line, so a message said before a reload is not lost. */
  // #2904: is `caseId` still the case on screen? Fails open when there is no #caseId to read.
  function baselineOnScreen(caseId) {
    const el = byId("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  // #2904: a load for another case blanks the previous case's panel at once. Every await below is
  // followed by a check that this render is still the newest for the case on screen: an older
  // render used to go on appending into the box after a newer one had cleared it.
  let baselineCase = null;
  // The client the drawing on screen belongs to (null: none drawn). Its Mark / Import / policy
  // controls captured that client's profile id, so they must go the moment the case links elsewhere.
  let baselineDrawnClient = null;
  function showBaselineLoading(box) {
    baselineDrawnClient = null;
    box.replaceChildren(el("p", "Loading client baseline…", "ev-sub cb-loading"));
  }
  // #2915: a cancelled or failed case load blanks the panel and retires any render still running; the
  // next open — the same case included — renders it again.
  function onBaselineReset(caseId) {
    if (caseId !== null) return;
    baselineRenderGen++;
    baselineCase = null;
    baselineDrawnClient = null;
    const box = byId("clientBaselinePanel");
    if (box) box.replaceChildren();
  }
  /** `opts.relinked`: the case was just linked to another client, so the old drawing goes at once. */
  async function loadClientBaseline(caseId, note = "", opts = {}) {
    const box = byId("clientBaselinePanel");
    if (!box || !caseId) return;
    if (!baselineOnScreen(caseId)) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onBaselineReset);
    if (baselineCase !== caseId || opts.relinked) {
      baselineCase = caseId;
      // #3450: the reads wait their turn in the case-open queue; say so instead of a blank box.
      showBaselineLoading(box);
    }
    const gen = ++baselineRenderGen;
    const live = () => gen === baselineRenderGen && baselineOnScreen(caseId);
    // #3427: both reads start at once; the lite client read does not count the confirm list (the table load does).
    const statusRead = call(huntUrl(caseId, "status"));
    const clientRead = call(huntUrl(caseId, "client?lite=1"));
    const st = await statusRead;
    if (!live()) return;
    if (!st.ok || !st.body.hunt) {
      baselineDrawnClient = null;
      box.replaceChildren(el("p", "Client baselines apply to threat-hunt cases only.", "ev-sub"));
      return;
    }
    const info = await clientRead;
    if (!live()) return;
    const status = el("p", note, "ev-sub");
    if (!info.ok) {
      baselineDrawnClient = null;
      box.replaceChildren(el("p", `Client baseline unavailable: ${info.body.error || "error"}`, "ev-sub"));
      return;
    }
    // A same-client refresh keeps the old drawing; another client drops it now (review of #3450).
    const clientId = info.body.client ? info.body.client.id : null;
    if (baselineDrawnClient !== null && baselineDrawnClient !== clientId) showBaselineLoading(box);
    const row = await linkRow(caseId, info.body, status);
    if (!live()) return;
    // The loading line (or the previous render) goes only once every read above has answered.
    box.replaceChildren(row);
    baselineDrawnClient = clientId;
    if (info.body.client) await renderLinked(box, caseId, info.body, status, live);
    else box.appendChild(status);
  }

  /** Summary, Mark / Import bar and a loading line at once; then the table, and the download policy beside it. */
  async function renderLinked(box, caseId, info, status, live) {
    const pid = info.client.id;
    const picked = new Set();
    let byKey = new Map();
    const summaryBox = summary(caseId, info);
    const tableBox = el("div", null, "cb-table");
    tableBox.appendChild(el("p", "Loading items waiting for the client…", "ev-sub cb-loading"));
    const policyBox = el("div");
    box.append(summaryBox, markBar(caseId, pid, () => [...picked].map((k) => byKey.get(k)).filter(Boolean), status), tableBox, policyBox, status);
    domainsEditor(pid, status).then((editor) => live() && policyBox.replaceWith(editor));
    const cands = await call(huntUrl(caseId, "candidates"));
    if (!live()) return;
    const pending = summaryBox.querySelector(".cb-pending");
    if (!cands.ok) {
      if (pending) pending.textContent = "items waiting for the client: not loaded";
      tableBox.replaceChildren(el("p", `Could not load the items waiting for the client: ${cands.body.error || cands.status}`, "ev-sub"));
      return;
    }
    const rows = Array.isArray(cands.body.rows) ? cands.body.rows : [];
    const total = typeof cands.body.total === "number" ? cands.body.total : rows.length;
    if (pending) pending.textContent = `${total} item${total === 1 ? "" : "s"} waiting for the client`;
    byKey = new Map(rows.map((r) => [r.key, r]));
    if (!rows.length) {
      tableBox.replaceChildren(el("p", "Nothing is waiting for the client's confirmation yet. Items appear here after a hunt imports program, autorun or download evidence (for example the Threat Hunt Starter bundle).", "ev-sub"));
      return;
    }
    window.mountClientBaselineTable(tableBox, rows, picked, () => {});
  }

  window.loadClientBaseline = loadClientBaseline;
})();
