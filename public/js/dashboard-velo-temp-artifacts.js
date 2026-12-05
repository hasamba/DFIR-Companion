// Settings → Server sets → "Clean up temporary artifacts" (#3334).
//
// Every hunt and single-host collection registers a temporary Custom.Hunt.Companion.* /
// Custom.Collect.Companion.* artifact on the Velociraptor server. This modal previews the ones THIS
// install launched on one server set, each marked "Will delete" or "Kept: <reason>", and deletes only
// the "Will delete" rows once the analyst confirms. The server re-checks every name before it deletes
// it. Names go to the server in batches of at most 500 (the route's limit); results are merged.
//
// Every server string (artifact names, reasons, error messages) is written with textContent, never as
// HTML: artifact labels and Velociraptor's own error text are not trusted markup.
(function () {
  const BATCH = 500;
  const byId = (id) => document.getElementById(id);
  let current = null; // { set, items, token }
  let opening = 0; // bumped by every open and close; a reply for an older one is ignored

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  async function readJson(res) {
    try {
      return await res.json();
    } catch {
      return {};
    }
  }

  function setMsg(text, isError) {
    const box = byId("veloTempMsg");
    if (!box) return;
    box.textContent = text || "";
    box.style.color = isError ? "var(--badge-danger-text)" : "";
  }

  function when(iso) {
    const t = Date.parse(iso);
    return Number.isFinite(t) ? new Date(t).toLocaleString() : String(iso || "");
  }

  /** The Status column: "Will delete", "Already removed" or "Kept: <reason>". */
  function statusText(item) {
    if (item.eligible) return "Will delete";
    if (item.reason === "already-removed") return "Already removed";
    return `Kept: ${item.text || item.reason || "unknown"}`;
  }

  function eligibleNames() {
    return current ? current.items.filter((i) => i.eligible).map((i) => i.name) : [];
  }

  function syncDeleteButton() {
    const btn = byId("veloTempDelete");
    if (!btn) return;
    const n = eligibleNames().length;
    btn.textContent = `Delete ${n} artifact${n === 1 ? "" : "s"}`;
    btn.disabled = n === 0;
  }

  function renderTable(items) {
    const body = byId("veloTempBody");
    if (!body) return;
    body.textContent = "";
    if (!items.length) {
      body.appendChild(el("p", "This install has not launched any temporary artifacts on this server set yet.", "server-set-note"));
      return;
    }
    const table = el("table", null, "velo-temp-table");
    const head = el("tr");
    for (const h of ["Artifact", "Last launched", "Launches", "Status"]) head.appendChild(el("th", h));
    table.appendChild(head);
    for (const item of items) {
      const row = el("tr", null, item.eligible ? "velo-temp-will-delete" : "velo-temp-kept");
      const name = el("td", item.label || item.name);
      name.title = item.name;
      row.appendChild(name);
      row.appendChild(el("td", when(item.lastLaunchedAt)));
      row.appendChild(el("td", Number(item.launches) || 0));
      row.appendChild(el("td", statusText(item)));
      table.appendChild(row);
    }
    body.appendChild(table);
  }

  function line(text, cls) {
    return el("div", text, cls || "velo-temp-result-line");
  }

  /** Deleted / kept / failed, with every server message as plain text. */
  function renderResult(r) {
    const box = byId("veloTempResult");
    if (!box) return;
    box.textContent = "";
    box.appendChild(line(`Deleted ${r.deleted.length}, kept ${r.kept.length}, failed ${r.failed.length}.`));
    for (const k of r.kept) box.appendChild(line(`Kept ${k.name}: ${k.text || k.reason}`));
    for (const f of r.failed) box.appendChild(line(`Failed ${f.name}: ${f.error}`, "velo-temp-result-error"));
    for (const w of [r.saveWarning, r.auditWarning].filter(Boolean)) box.appendChild(line(w, "velo-temp-result-error"));
  }

  function merge(into, part) {
    return {
      deleted: into.deleted.concat(part.deleted || []),
      kept: into.kept.concat(part.kept || []),
      failed: into.failed.concat(part.failed || []),
      saveWarning: part.saveWarning || into.saveWarning,
      auditWarning: part.auditWarning || into.auditWarning,
    };
  }

  async function postBatch(set, names) {
    const res = await fetch(`/server-sets/${encodeURIComponent(set.id)}/velo-temp-artifacts/cleanup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ names }),
    });
    const body = await readJson(res);
    if (!res.ok) return { deleted: [], kept: [], failed: names.map((name) => ({ name, error: body.error || `HTTP ${res.status}` })) };
    return body;
  }

  // The set, the names and the opening are fixed when the analyst confirms: every batch goes to that
  // set even if the modal is closed or reopened on another set while the delete runs.
  async function confirmDelete() {
    if (!current) return;
    const { set, token } = current;
    const names = eligibleNames();
    if (!names.length) return;
    const btn = byId("veloTempDelete");
    if (btn) btn.disabled = true;
    setMsg("Deleting…");
    let result = { deleted: [], kept: [], failed: [] };
    for (let i = 0; i < names.length; i += BATCH) {
      try {
        result = merge(result, await postBatch(set, names.slice(i, i + BATCH)));
      } catch (e) {
        const failed = names.slice(i, i + BATCH).map((name) => ({ name, error: e.message }));
        result = merge(result, { failed });
      }
    }
    if (token !== opening) return; // the modal now shows another opening
    setMsg("");
    renderResult(result);
    await loadPreview(set, token);
  }

  async function loadPreview(set, token) {
    setMsg("Checking the server…");
    let body;
    try {
      const res = await fetch(`/server-sets/${encodeURIComponent(set.id)}/velo-temp-artifacts`);
      body = await readJson(res);
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
    } catch (e) {
      if (token !== opening) return;
      current = { set, items: [], token };
      renderTable([]);
      syncDeleteButton();
      setMsg(`The preview could not be loaded: ${e.message}`, true);
      return;
    }
    if (token !== opening) return; // a reply for a closed or replaced opening
    current = { set, items: Array.isArray(body.items) ? body.items : [], token };
    renderTable(current.items);
    syncDeleteButton();
    setMsg("");
  }

  function closeVeloTempArtifacts() {
    const overlay = byId("veloTempOverlay");
    if (overlay) overlay.classList.remove("open");
    opening++;
    current = null;
  }

  /** Opens the modal on one server set and loads its preview. */
  async function openVeloTempArtifacts(set) {
    const overlay = byId("veloTempOverlay");
    if (!overlay || !set) return;
    const title = byId("veloTempTitle");
    if (title) title.textContent = `Temporary artifacts on '${set.name}'`;
    byId("veloTempDelete").onclick = confirmDelete;
    byId("veloTempClose").onclick = closeVeloTempArtifacts;
    overlay.onkeydown = (e) => {
      if (e.key === "Escape") closeVeloTempArtifacts();
    };
    const result = byId("veloTempResult");
    if (result) result.textContent = "";
    const token = ++opening;
    current = { set, items: [], token };
    renderTable([]);
    syncDeleteButton();
    overlay.classList.add("open");
    await loadPreview(set, token);
  }

  window.openVeloTempArtifacts = openVeloTempArtifacts;
  window.closeVeloTempArtifacts = closeVeloTempArtifacts;
})();
