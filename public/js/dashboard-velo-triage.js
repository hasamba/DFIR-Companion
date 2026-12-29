// Velociraptor triage — the bundle list, the client inventory, the hunt jobs and the collection they drive (#415).
// SEVEN BINDINGS CROSSED THE BOUNDARY AND NONE OF THEM IS PUBLISHED. Two already-extracted modules
// read them through the shared global lexical environment that a classic script's top-level `let`s
// live in, and the fix is different for each kind:
//
//   THREE WERE IN THE WRONG FILE (veloArtifactCache, veloEditingId, _veloEventArtifacts): moved to the one module using each.
//
//   FOUR ARE GENUINELY SHARED, so this module keeps the write and hands out the value:
//   veloBundlesList(), veloClientsList() and veloMonAutoBrowsed()/
//   setVeloMonAutoBrowsed(). Publishing the bindings would have kept the coupling and renamed it.
(function () {
  // ── Velociraptor triage bundles ──────────────────────────────────────────────
  // Build named bundles of CLIENT artifacts, run one as a hunt, then auto-collect → import →
  // synthesize after a delay. Bundles are global (shared across cases); the job is per-case.
  let veloCountdownTimer = null; // interval updating the running-job countdown
  let _veloBundles = null; // last-loaded bundle list
  let _veloClients = []; // last-loaded client inventory (host ↔ client id), for the monitor datalist
  let _veloMonAutoBrowsed = false; // one-shot: auto-populate the event-artifact picker when Velociraptor is on
  let veloTsPreviewSeq = 0; // monotonic counter guarding the time-scope preview against out-of-order responses

  function applyVeloEnabled() {
    const note = document.getElementById("veloDisabledNote");
    if (note) note.style.display = veloEnabled ? "none" : "block";
    if (_veloBundles) renderVeloBundles(_veloBundles); // re-render so the run list's buttons reflect state
    // As soon as Velociraptor is known-on, pre-load the CLIENT_EVENT picker (once) so it's not empty.
    if (veloEnabled && !_veloMonAutoBrowsed) {
      _veloMonAutoBrowsed = true;
      veloMonBrowse();
    }
  }

  // #3512: the read and its "could not load" line live in js/dashboard-velo-bundles-read.js; only a
  // real list replaces this one, so a failed read keeps both surfaces as they were.
  function loadVeloBundles() {
    const read = typeof veloBundlesRead === "function" ? veloBundlesRead(!!_veloBundles, loadVeloBundles)
      : fetch("/bundles").then((r) => (r.ok ? r.json() : null)).catch(() => null);
    return read.then((b) => Array.isArray(b) && renderVeloBundles((_veloBundles = b)));
  }

  function loadVeloTriage(caseId) {
    // The builder's selection belongs to js/dashboard-velo-bundles.js; ask it to clear.
    if (typeof resetVeloSelected === "function") resetVeloSelected();
    renderVeloSelected();
    loadVeloBundles();
    loadVeloHuntJobs(caseId);
    loadVeloClients();
    loadVeloMonitors(caseId);
  }

  function renderVeloClients(inv) {
    (_veloClients = inv.clients || []), (veloClientsFor = veloCaseId()); // #3502: whose list this is
    // Feed the live-monitor client datalist (hostname/fqdn → client id) so the analyst can pick a host.
    const dl = document.getElementById("veloMonClientList");
    if (dl)
      dl.innerHTML = _veloClients
        .map(
          (c) =>
            `<option value="${escAttr(c.clientId)}">${escAttr((c.hostname || c.fqdn || "") + " — " + c.clientId)}</option>`,
        )
        .join("");
    const msg = document.getElementById("veloClientsMsg");
    if (!msg) return;
    const n = _veloClients.length;
    const from = inv.setName ? ` in server set '${inv.setName}'` : "";
    msg.textContent = n
      ? `${n} enrolled client${n === 1 ? "" : "s"}${from} · updated ${veloClientsAge(inv.updatedAt)}${veloClientsCutNotice(inv) ? " · " + veloClientsCutNotice(inv) : ""}`
      : veloEnabled
        ? "no clients cached yet — click Refresh to snapshot the fleet"
        : "Velociraptor API not configured";
  }
  // The open case's id on a case-less Velociraptor call: the server then answers from the case's own
  // server set. With no case open, the call names no case and the server uses the default set.
  function veloCaseQuery() {
    const caseId = veloCaseId();
    return caseId ? `?caseId=${encodeURIComponent(caseId)}` : "";
  }
  function veloCaseBody(body) {
    const caseId = veloCaseId();
    return caseId ? { ...body, caseId } : body;
  }
  // #2937: only the newest client read paints, and only for the case it asked about.
  function loadVeloClients() { // #3502: a failed read keeps this case's list and says so (fails open without the helper)
    const seq = ++veloClientsSeq, c = veloCaseId(), url = `/velociraptor/clients${veloCaseQuery()}`;
    const LE = typeof DfirLoadError !== "undefined" ? DfirLoadError : null;
    (LE ? LE.read(url) : fetch(url).then((r) => r.json().then((d) => ({ r, d }))))
      .then((res) => {
        if (seq !== veloClientsSeq || veloCaseId() !== c) return;
        if (res.r && res.r.ok && res.d && Array.isArray(res.d.clients)) return renderVeloClients(res.d);
        const had = veloClientsFor === c && _veloClients.length > 0, msg = document.getElementById("veloClientsMsg");
        if (!had) renderVeloClients({ updatedAt: "", clients: [] });
        if (msg) msg.textContent = LE ? LE.text("the Velociraptor client list", res, had) : "Could not load the Velociraptor client list.";
      })
      .catch(() => {});
  }
  function doRefreshVeloClients() {
    const btn = document.getElementById("veloRefreshClientsBtn");
    const msg = document.getElementById("veloClientsMsg"), live = veloLive();
    if (!veloEnabled) {
      if (msg)
        msg.textContent =
          "Velociraptor API not configured — click Reconnect (after setting the API config path on Integrations)";
      return;
    }
    if (btn) btn.disabled = true;
    if (msg) msg.textContent = "querying the Velociraptor server…";
    fetch("/velociraptor/clients/refresh", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(veloCaseBody({})),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
      .then(({ ok, j }) => {
        if (!live()) return; // #2937: the analyst switched case, or cancelled and reopened it
        if (!ok || j.error) {
          if (msg) msg.textContent = "error: " + (j.error || "refresh failed") + " — try Reconnect if the server was down";
          return;
        }
        veloClientsSeq++; // #3502: an older GET (or its failure) cannot land on top of this refresh
        renderVeloClients({ updatedAt: j.updatedAt, clients: j.clients || [], setName: j.setName, truncated: j.truncated });
      })
      .catch((e) => live() && msg && (msg.textContent = "error: " + e.message))
      .finally(() => live() && btn && (btn.disabled = false));
  }
  // Save any unsaved field edits, then re-read .env, rebuild the Velociraptor client, and refresh
  // the inventory (the reachability probe). Works even when the API wasn't configured at boot or
  // the server was down — no companion restart.
  // Ids are parameters because Settings → Integrations carries a second copy of this control: one
  // implementation, so no copy can forget an after-effect (veloEnabled, clients, monitor picker).
  async function doVeloReconnect(btnId, msgId) {
    const btn = document.getElementById(btnId || "veloReconnectBtn");
    const msg = document.getElementById(msgId || "veloClientsMsg"), live = veloLive();
    if (btn) btn.disabled = true;
    if (msg) msg.textContent = "saving…";
    const saved = await saveSettings();
    if (!live()) return; // #2937: the owner change freed the button; reconnect nothing for a case left
    if (!saved) {
      if (msg) msg.textContent = "save failed — fix the error above and retry";
      if (btn) btn.disabled = false;
      return;
    }
    if (msg) msg.textContent = "reconnecting to the Velociraptor server…";
    // With a case open, reconnect that case's own server set — the same set its client list reads.
    fetch("/velociraptor/reconnect", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(veloCaseBody({})),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
      .then(({ ok, j }) => {
        if (!live()) return;
        if (!ok) {
          if (msg) msg.textContent = "error: " + (j.error || "reconnect failed") + " — restart the companion server if this 404s";
          return;
        }
        // Reflect the (possibly newly) configured client across the velo UI without a page reload.
        veloEnabled = typeof caseToolEnabled === "function" ? caseToolEnabled("velociraptor", !!j.configured) : !!j.configured; // an open case's own set decides
        applyVeloEnabled();
        if (!j.configured) {
          // The server names the set it checked, which may be the open case's set, not the default.
          if (msg)
            msg.textContent = j.error
              ? `${j.error} — add it in Settings → Server sets and reconnect`
              : "Velociraptor API not configured — set the API config path on the Integrations tab and reconnect";
          return;
        }
        if (!j.ok) {
          if (msg)
            msg.textContent =
              "⚠ configured but unreachable: " +
              (j.error || "the Velociraptor server is not responding");
          return;
        }
        if (msg)
          msg.textContent = `✓ connected — ${j.clients || 0} enrolled client${j.clients === 1 ? "" : "s"}${j.setName ? ` in server set '${j.setName}'` : ""}`;
        loadVeloClients();
        _veloMonAutoBrowsed = false; // re-populate the event-artifact picker against the (re)connected server
        loadVeloMonitors(veloCaseId());
      })
      .catch((e) => live() && msg && (msg.textContent = "error: " + e.message))
      .finally(() => live() && btn && (btn.disabled = false));
  }

  // Two surfaces from one load: the run list on the dashboard (js/dashboard-velo-collect.js, where
  // the case-scoped work lives) and the shared library in Settings → Velociraptor, rendered here.
  function renderVeloBundles(bundles) {
    if (typeof renderVeloRunList === "function") renderVeloRunList(bundles);
    const el = document.getElementById("veloBundleList");
    if (!el) return;
    if (!bundles.length) {
      el.innerHTML =
        "<div data-safe-style='color:var(--text-muted);font-size:12px'>No bundles yet — build one below.</div>";
      return;
    }
    el.innerHTML = bundles
      .map((b) => {
        const editBtn = `<button class="velo-edit-btn" data-id="${escAttr(b.id)}" title="Edit this bundle">Edit</button>`;
        const dupBtn = `<button class="velo-dup-btn" data-id="${escAttr(b.id)}" title="Copy into the builder as a new bundle">Duplicate</button>`;
        // Built-ins can be edited in place; "Reset to default" appears once an override exists. Custom
        // bundles get Delete.
        const tailBtn = b.builtIn
          ? b.customized
            ? `<button class="velo-reset-btn" data-id="${escAttr(b.id)}" title="Discard your edits and restore the shipped default" data-safe-style="background:var(--warning-bg-strong);color:var(--tag-orange-text)">Reset to default</button>`
            : ""
          : `<button class="velo-del-btn" data-id="${escAttr(b.id)}" data-safe-style="background:var(--info-bg);color:var(--tag-red-text)">Delete</button>`;
        const badge = b.builtIn
          ? ` <span data-safe-style='color:var(--accent);font-size:11px'>built-in${b.customized ? " · edited" : ""}</span>`
          : "";
        const tuned =
          (b.params ? Object.keys(b.params).length : 0) +
          (b.filters ? Object.keys(b.filters).length : 0);
        const expiryLbl =
          { 3600: "1h", 86400: "1d", 604800: "1w" }[b.expirySeconds || 3600] ||
          `${Math.round((b.expirySeconds || 3600) / 3600)}h`;
        const meta =
          (b.defaultWaitMinutes
            ? ` · wait ${esc(b.defaultWaitMinutes)}m`
            : "") +
          (b.timeoutSeconds ? ` · timeout ${esc(b.timeoutSeconds)}s` : "") +
          (b.cpuLimitPercent ? ` · CPU ${esc(b.cpuLimitPercent)}%` : "") +
          ` · expires ${expiryLbl}` +
          (tuned ? ` · ${tuned} tuned` : "");
        return `<div class="velo-bundle" data-safe-style="border:1px solid var(--border-color);border-radius:6px;padding:8px 10px;margin-bottom:8px">
        <div data-safe-style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div><strong>${esc(b.name)}</strong>${badge} <span data-safe-style="color:var(--text-muted);font-size:11px">${esc(b.artifacts.length)} artifact${b.artifacts.length === 1 ? "" : "s"}${meta}</span></div>
          <div data-safe-style="display:flex;gap:6px;flex-wrap:wrap">${editBtn}${dupBtn}${tailBtn}</div>
        </div>
        ${b.description ? `<div data-safe-style="color:var(--text-muted);font-size:12px;margin-top:4px">${esc(b.description)}</div>` : ""}
        <div data-safe-style="color:var(--text-dim);font-size:11px;margin-top:4px">${b.artifacts.map((a) => esc(a)).join(", ")}</div>
      </div>`;
      })
      .join("");
    el.querySelectorAll(".velo-edit-btn").forEach(
      (btn) => (btn.onclick = () => veloEdit(btn.dataset.id)),
    );
    el.querySelectorAll(".velo-dup-btn").forEach(
      (btn) => (btn.onclick = () => veloDuplicate(btn.dataset.id)),
    );
    el.querySelectorAll(".velo-del-btn").forEach(
      (btn) => (btn.onclick = () => veloDeleteBundle(btn.dataset.id)),
    );
    el.querySelectorAll(".velo-reset-btn").forEach(
      (btn) => (btn.onclick = () => veloResetBuiltin(btn.dataset.id)),
    );
  }

  // Show which artifacts the chosen window will actually bound, before anything is launched. A bad
  // auto-detected mapping must be visible here rather than silently under-collecting.
  function veloTimeScopePreview(bundleId, form) {
    const out = form.querySelector(".velo-ts-preview");
    if (veloTimeScopeIncomplete(form)) {
      out.textContent = "⚠ enter a start date to apply a custom time scope";
      return;
    }
    const body = veloTimeScopeBody(form);
    if (!body) {
      out.textContent = "";
      return;
    }
    out.textContent = "checking which artifacts can be scoped…";
    // Rapid dropdown/date changes fire overlapping fetches with no inherent ordering guarantee; a
    // monotonic sequence number lets a stale response recognize it's been superseded and no-op instead
    // of overwriting the preview with a mapping that doesn't match the currently selected scope.
    const mySeq = ++veloTsPreviewSeq, live = veloLive();
    fetch(
      `/velociraptor/bundles/${encodeURIComponent(bundleId)}/time-scope-preview`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(veloCaseBody(body)),
      },
    )
      .then((r) =>
        r
          .json()
          .then((j) => ({ ok: r.ok, j }))
          .catch(() => ({ ok: r.ok, j: {} })),
      )
      .then(({ ok, j }) => {
        if (mySeq !== veloTsPreviewSeq || !live()) return; // a newer request, a switch or a cancel
        if (!ok || j.error) {
          out.textContent = "⚠ " + (j.error || "preview failed");
          return;
        }
        const total = j.scoped.length + j.unscoped.length;
        // Each row's ".velo-ts-row-dirty" starts hidden and is only revealed by the `oninput` listener
        // wired below — it distinguishes "this is what's actually saved" from "this is what you just
        // typed", since the source label itself is computed once from this response and never updates
        // as the analyst edits the inputs.
        const detail = j.scoped
          .map(
            (
              s,
            ) => `<div class="velo-ts-row" data-artifact="${escAttr(s.artifact)}" data-safe-style="display:flex;gap:4px;align-items:center;flex-wrap:wrap;margin-bottom:2px">
          <span data-safe-style="min-width:260px">${esc(s.artifact)}</span>
          <input class="velo-ts-p-start" value="${escAttr(s.startParam || "")}" placeholder="start param" data-safe-style="width:130px;padding:2px;font-size:11px" />
          <input class="velo-ts-p-end" value="${escAttr(s.endParam || "")}" placeholder="end param" data-safe-style="width:130px;padding:2px;font-size:11px" />
          <span data-safe-style="color:var(--text-dim)">${esc(s.source)}${s.manual ? " · manually set" : ""}</span>
          <span class="velo-ts-row-dirty" data-safe-style="display:none;color:var(--tag-orange-text)"> · unsaved</span>
        </div>`,
          )
          .join("");
        const full = j.unscoped.map((u) => esc(u.artifact)).join(", ");
        out.innerHTML = `<details><summary data-safe-style="cursor:pointer">Time scope applies to <strong>${j.scoped.length} of ${total}</strong> artifact${total === 1 ? "" : "s"}${j.unscoped.length ? ` · ${j.unscoped.length} collect in full` : ""}${j.degraded ? ' · <span data-safe-style="color:var(--sev-high)">server reported no parameter metadata — coverage could not be verified</span>' : ""}</summary>
          <div data-safe-style="margin-top:4px">${detail || "<em>none</em>"}</div>
          ${full ? `<div data-safe-style="margin-top:4px;color:var(--text-muted)"><strong>Collects in full:</strong> ${full}</div>` : ""}
          <div data-safe-style="margin-top:6px"><button class="velo-ts-save" title="Save these parameter names on the bundle for future runs">Save mapping</button> <span class="velo-ts-save-msg" data-safe-style="color:var(--text-muted)"></span></div>
        </details>`;
        const saveBtn = out.querySelector(".velo-ts-save");
        if (saveBtn)
          saveBtn.onclick = () => veloSaveTimeScopeParamNames(bundleId, out);
        out.querySelectorAll(".velo-ts-row").forEach((row) => {
          const dirty = row.querySelector(".velo-ts-row-dirty");
          row
            .querySelectorAll(".velo-ts-p-start, .velo-ts-p-end")
            .forEach((inp) => {
              inp.oninput = () => {
                if (dirty) dirty.style.display = "inline";
              };
            });
        });
      })
      .catch((e) => mySeq === veloTsPreviewSeq && live() && (out.textContent = "⚠ " + e.message));
  }

  // Persist the previewed parameter names onto the bundle so a corrected mapping sticks for future
  // runs. The server route is a full REPLACE of timeScopeParamNames (see its doc comment) — it has no
  // way to know which artifacts you meant to leave alone versus never heard of. So this function MUST
  // start from the bundle's currently-stored corrections (already on hand in _veloBundles — GET
  // /bundles returns timeScopeParamNames unfiltered) and only overlay the artifacts that have a
  // rendered row in THIS preview. Building the body from rows alone is the bug this replaced: an
  // artifact whose saved correction supplies only `end` renders as "collects in full" under a relative
  // preset (which never carries an upper bound), so it has no row here — and a naive rows-only save
  // would silently delete that correction while "fixing" an unrelated row.
  function veloSaveTimeScopeParamNames(bundleId, out) {
    const msg = out.querySelector(".velo-ts-save-msg");
    const saveBtn = out.querySelector(".velo-ts-save");
    const stored =
      ((_veloBundles || []).find((b) => b.id === bundleId) || {})
        .timeScopeParamNames || {};
    const timeScopeParamNames = { ...stored };
    out.querySelectorAll(".velo-ts-row").forEach((row) => {
      const artifact = row.dataset.artifact;
      const start = row.querySelector(".velo-ts-p-start").value.trim();
      const end = row.querySelector(".velo-ts-p-end").value.trim();
      // A row with both fields blank is the analyst explicitly clearing that artifact's correction —
      // remove it rather than leaving the stale stored value in place.
      if (start || end)
        timeScopeParamNames[artifact] = {
          ...(start ? { start } : {}),
          ...(end ? { end } : {}),
        };
      else delete timeScopeParamNames[artifact];
    });
    if (saveBtn) saveBtn.disabled = true;
    msg.textContent = "saving…";
    fetch(
      `/velociraptor/bundles/${encodeURIComponent(bundleId)}/time-scope-param-names`,
      {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ timeScopeParamNames }),
      },
    )
      .then((r) =>
        r
          .json()
          .catch(() => ({}))
          .then((j) => ({ ok: r.ok, j })),
      )
      .then(({ ok, j }) => {
        if (!ok || j.error) {
          msg.textContent = "error: " + (j.error || "failed");
          return;
        }
        msg.textContent = "saved ✓";
        // Patch the saved bundle into the cached list IN PLACE rather than calling loadVeloBundles():
        // that fully re-renders the bundle list, which would collapse this open run form (and the
        // preview/rows/message the analyst needs to read right now) out from under them. Keeping
        // _veloBundles current still means the next preview and the built-in "· edited" badge see the
        // fresh timeScopeParamNames.
        if (typeof veloBundlesInvalidate === "function") veloBundlesInvalidate(); // #3512: an older GET cannot undo this
        if (_veloBundles) {
          const idx = _veloBundles.findIndex((b) => b.id === bundleId);
          if (idx !== -1) _veloBundles[idx] = j;
        }
        out.querySelectorAll(".velo-ts-row-dirty").forEach((d) => {
          d.style.display = "none";
        });
      })
      // On failure, deliberately do NOT touch _veloBundles or re-render anything — the analyst needs
      // to see the error message in place, and must not be left believing a correction is in force
      // when the save didn't happen.
      .catch((e) => {
        msg.textContent = "error: " + e.message;
      })
      .finally(() => {
        if (saveBtn) saveBtn.disabled = false;
      });
  }

  function veloRunBundle(bundleId, form) {
    const caseId = veloCaseId();
    const msg = form.querySelector(".velo-run-msg");
    if (!caseId) {
      msg.textContent = "connect to a case first";
      return;
    }
    // Never let a half-finished custom time scope silently launch unscoped — see veloTimeScopeIncomplete.
    if (veloTimeScopeIncomplete(form)) {
      msg.textContent = "⚠ enter a start date to apply a custom time scope";
      return;
    }
    const waitMinutes = Number(form.querySelector(".velo-wait").value) || 10;
    const expirySeconds =
      Number(form.querySelector(".velo-expiry").value) || undefined;
    const os = (form.querySelector(".velo-os") || {}).value || ""; // none for an OS-set bundle (#3336)
    const minSeverity = form.querySelector(".velo-minsev").value;
    const includeLabels = veloPickedLabels(form, "inc");
    const excludeLabels = veloPickedLabels(form, "exc");
    const go = form.querySelector(".velo-run-go"), live = veloLive();
    go.disabled = true;
    msg.textContent = "launching hunt…";
    // No timeoutSeconds here on purpose — the server uses the bundle's saved timeout (read fresh from disk).
    const body = {
      bundleId,
      waitMinutes,
      expirySeconds,
      // the run form's CPU limit (js/dashboard-velo-collect.js): starts at the bundle's, changeable per run
      cpuLimitPercent: typeof veloRunCpuLimit === "function" ? veloRunCpuLimit(form) : undefined,
      os,
      minSeverity,
      includeLabels,
      excludeLabels,
      timeScope: veloTimeScopeBody(form),
    };
    fetch(`/cases/${encodeURIComponent(caseId)}/velociraptor/run-bundle`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
      .then(({ ok, j }) => {
        if (!live()) return; // #2937: the owner change closed this form
        if (!ok || j.error) {
          msg.textContent = "error: " + (j.error || "failed");
          return;
        }
        // What the server dropped, and the tools it has not fetched yet — the wording and the two
        // very different reasons live in js/dashboard-velo-coverage.js.
        const launchNotes = veloLaunchNotesHtml(j);
        if (launchNotes) {
          msg.innerHTML = launchNotes;
        } else {
          msg.textContent = "";
          form.style.display = "none";
        }
        loadVeloHuntJobs(caseId);
      })
      .catch((e) => live() && (msg.textContent = "error: " + e.message + " — restart the companion server if this 404s"))
      .finally(() => live() && (go.disabled = false));
  }

  // Why an artifact needs importing again (#2700), in the analyst's words.
  const VELO_REIMPORT_REASONS = {
    "no-record": "no record from the earlier import",
    failed: "failed or did not finish last time",
    truncated: "cut short at the row cap",
    unread: "only partly read",
    settings: "imported with a different destination or severity floor",
    unknown: "can't tell whether it changed",
    live: "a host is still collecting it",
    changed: "the server has new rows since",
  };

  // The 409's per-artifact plan (#2700): what needs importing and why, "Import those" for just them.
  function veloReimportPlanHtml(prior) {
    const total = (prior.requested || []).length;
    const todo = prior.toImport || [];
    if (!todo.length) return `${total === 1 ? "The artifact is" : `All ${esc(total)} artifacts are`} up to date. `;
    const items = todo
      .map((t) => `<li>${esc(t.name)} — ${esc(VELO_REIMPORT_REASONS[t.reason] || t.reason)}</li>`)
      .join("");
    return (
      `${esc(todo.length)} of ${esc(total)} artifact${total === 1 ? "" : "s"} ${todo.length === 1 ? "needs" : "need"} importing:<ul>${items}</ul>` +
      `<button type="button" class="velo-reimport-changed-btn">Import those (${esc(todo.length)})</button> `
    );
  }

  // "Already pulled into this case" (#1965): the server answered 409 before reading any row. Say when,
  // and offer the re-import — a running hunt can have gained rows since, so this never blocks. A server
  // that sent the per-artifact plan (#2700) gets "Import those" for just the artifacts that need it.
  function veloShowAlreadyImported(msg, prior) {
    const what =
      prior.kind === "flow" ? `Flow ${esc(prior.flowId)}` : `Hunt ${esc(prior.huntId)}`;
    const when = esc(String(prior.lastImportedAt || "").replace("T", " ").slice(0, 16));
    const head = `${what} was already pulled into this case on ${when} UTC`;
    if (Array.isArray(prior.toImport)) {
      msg.innerHTML =
        `${head}. ${veloReimportPlanHtml(prior)}` +
        `<button type="button" class="velo-reimport-btn">Re-read everything</button>`;
      const changed = msg.querySelector(".velo-reimport-changed-btn");
      if (changed) changed.onclick = () => veloImportExternal("changed");
    } else {
      msg.innerHTML =
        `${head} (${esc((prior.artifacts || []).length)} artifact${(prior.artifacts || []).length === 1 ? "" : "s"}). Import again? It re-reads every row; ` +
        `do this if the hunt collected more since. ` +
        `<button type="button" class="velo-reimport-btn">Re-import anyway</button>`;
    }
    const btn = msg.querySelector(".velo-reimport-btn");
    if (btn) btn.onclick = () => veloImportExternal(true);
  }

  // Import the results of a hunt/flow launched directly in the Velociraptor GUI (paste id or URL).
  // The Import button passes its click event, so only a literal `true` (everything) or "changed"
  // (#2700: only what needs it) asks for a re-import.
  function veloImportExternal(reimport) {
    const caseId = veloCaseId();
    const msg = document.getElementById("veloExtMsg");
    if (!caseId) {
      msg.textContent = "connect to a case first";
      return;
    }
    const ref = document.getElementById("veloExtRef").value.trim();
    if (!ref) {
      msg.textContent = "paste a hunt id, flow, or Velociraptor URL";
      return;
    }
    const minSeverity = document.getElementById("veloExtMinsev").value;
    const superTimelineOnly = document.getElementById("veloExtSuper").checked;
    const go = document.getElementById("veloExtGo"), gen = veloExtGen, live = () => gen === veloExtGen && veloCaseId() === caseId;
    go.disabled = true;
    msg.textContent = "importing…";
    fetch(`/cases/${encodeURIComponent(caseId)}/velociraptor/import-external`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ref,
        minSeverity,
        superTimelineOnly,
        reimport: reimport === true || reimport === "changed" ? reimport : false,
      }),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
      .then(({ ok, j }) => {
        if (!live()) return; // #2933: the analyst switched case, or cancelled and reopened it
        if (j && j.alreadyImported) {
          veloShowAlreadyImported(msg, j.alreadyImported);
          return;
        }
        if (!ok || j.error) {
          msg.textContent = "error: " + (j.error || "failed");
          return;
        }
        const where =
          j.kind === "flow"
            ? `Flow ${esc(j.flowId)} on host ${esc(j.hostname || j.clientId)}`
            : `Hunt ${esc(j.huntId)}`;
        if (j.uploadsOnly) {
          // Uploads-only path (analyst pasted the GUI's Uploaded Files tab URL) — reports imported/
          // skipped FILE counts, not artifact counts, since rows were never fetched on this path.
          const counts = `+${j.addedEvents || 0} events, +${j.addedIocs || 0} IOCs`;
          const files =
            `imported ${(j.imported || []).length} file${(j.imported || []).length === 1 ? "" : "s"}` +
            ((j.skipped || []).length ? `, skipped ${j.skipped.length}` : "");
          msg.innerHTML =
            `${where} (uploaded files) — ${files}, ${counts}` +
            (j.note ? ` (${esc(j.note)})` : "") +
            veloReadGapsHtml({ held: j.heldUploads }, "");
          loadVeloHuntJobs(caseId);
          if (j.heldUploads && window.loadDropStatus) window.loadDropStatus(caseId); // the held files list
          return;
        }
        const dest = j.superTimelineOnly ? " → super-timeline" : "";
        // Super-only imports report their super-timeline event count and never add main-list IOCs, so
        // the "+IOCs" suffix (always 0 there) is dropped to avoid the misleading "+0 IOCs".
        const counts = j.superTimelineOnly
          ? `+${j.addedEvents || 0} events`
          : `+${j.addedEvents || 0} events, +${j.addedIocs || 0} IOCs`;
        // Reads that were not complete (#1645), worded like a collect's hunt card.
        const gaps = veloReadGapsHtml(
          { unread: j.unreadArtifacts, truncated: j.truncatedArtifacts, failed: j.failedArtifacts, held: j.heldArtifacts },
          "Import again once the server answers.",
        );
        const skipped = (j.upToDate || []).length ? `, ${esc(j.upToDate.length)} up to date (not re-read)` : "";
        msg.innerHTML =
          `${where}${dest} — imported ${(j.artifacts || []).length} artifact${(j.artifacts || []).length === 1 ? "" : "s"}${skipped}, ${counts}` +
          (j.note ? ` (${esc(j.note)})` : "") +
          gaps;
        loadVeloHuntJobs(caseId);
        if (j.heldArtifacts && window.loadDropStatus) window.loadDropStatus(caseId); // the held files list
      })
      .catch((e) => live() && (msg.textContent = "error: " + e.message + " — restart the companion server if this 404s"))
      .finally(() => live() && (go.disabled = false));
  }

  let veloJobsCase = null, veloJobsSeq = 0, veloExtGen = 0, veloClientsSeq = 0, veloClientsFor = null; // #2904: whose hunts are shown; newest load paints
  // #2933/#2937: veloExtGen is the module's owner generation. An owner change (a cancel too) retires the
  // action answers (external import, refresh, reconnect, preview, run), clears their lines (a re-import
  // prompt would import into the new case), frees their buttons and closes run forms (rebuilt on open).
  const veloLive = (gen = veloExtGen, c = veloCaseId()) => () => gen === veloExtGen && veloCaseId() === c;
  function veloExtNewOwner() {
    veloExtGen++;
    ["veloExtMsg", "veloClientsMsg", "veloSettingsReconnectMsg"].forEach((id) => { const m = document.getElementById(id); if (m) m.textContent = ""; });
    ["veloExtGo", "veloRefreshClientsBtn", "veloReconnectBtn", "veloSettingsReconnectBtn"].forEach((id) => { const b = document.getElementById(id); if (b) b.disabled = false; });
    document.querySelectorAll(".velo-run-form").forEach((f) => (f.style.display = "none"));
  }
  const veloJobsReset = (c) => (c === null || c !== veloJobsCase) && (veloJobsSeq++, veloExtNewOwner(), renderVeloJobs([]), (veloJobsCase = c)); // #2915 a cancel; #2940 another case, at the switch
  function loadVeloHuntJobs(caseId) {
    if (caseId && veloCaseId() !== caseId) return; // a late caller for a case the analyst has left
    if (caseId) typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(veloJobsReset);
    if (veloJobsCase !== caseId) veloExtNewOwner();
    if (veloJobsCase !== caseId || !caseId) renderVeloJobs([]); // the previous case's hunts go at once
    veloJobsCase = caseId;
    if (!caseId) return;
    const seq = ++veloJobsSeq;
    fetch(`/cases/${encodeURIComponent(caseId)}/velociraptor/hunt-jobs`)
      .then((r) => (r.ok ? r.json() : []))
      .then((j) => seq === veloJobsSeq && veloCaseId() === caseId && renderVeloJobs(Array.isArray(j) ? j : []))
      .catch(() => {});
  }
  // Render every tracked hunt (newest first) as its own card — concurrent hunts each show their
  // status, countdown, and a Collect-now button. One shared ticker updates all running countdowns.
  function renderVeloJobs(jobs) {
    const el = document.getElementById("veloJobCard");
    if (!el) return;
    if (veloCountdownTimer) {
      clearInterval(veloCountdownTimer);
      veloCountdownTimer = null;
    }
    if (!jobs.length) {
      el.style.display = "none";
      el.innerHTML = "";
      return;
    }
    el.style.display = "block";
    const statusColors = {
      running: "#6aa9ff",
      collecting: "#ffd93b",
      imported: "#4cd964",
      error: "#ff9f43",
      deleted: "#ff6b6b",
      unreachable: "#9aa4b2", cancelled: "#9aa4b2", // cancelled: js/dashboard-velo-hunt-cancel.js
    };
    el.innerHTML = jobs
      .map((job) => {
        const link = job.guiUrl
          ? ` · <a href="${escAttr(job.guiUrl)}" target="_blank" rel="noopener" data-safe-style="color:var(--accent)">open in Velociraptor ↗</a>`
          : "";
        const badge = `<span data-safe-style="color:${statusColors[job.status] || "#9aa4b2"};font-weight:600">${esc(job.status)}</span>`;
        let detail = veloCancelledDetail(job); // "" unless cancelled (js/dashboard-velo-hunt-cancel.js)
        if (job.status === "imported") {
          const ev = job.addedEvents || 0,
            io = job.addedIocs || 0;
          detail =
            ev || io
              ? `+${ev} event${ev === 1 ? "" : "s"}, +${io} IOC${io === 1 ? "" : "s"} imported`
              : job.stoppedEarly
                ? "this hunt was stopped before its scheduled expiry in Velociraptor — likely stopped or deleted; no results were collected"
                : "no new results collected yet — clients may not have checked in; collect again later";
        } else if (job.status === "error") {
          detail = "error: " + (job.error || "");
        } else if (job.status === "deleted") {
          detail =
            "this hunt was removed from Velociraptor — no results will be collected";
        } else if (job.status === "unreachable") {
          detail = "couldn't reach Velociraptor to check status — will retry";
        } else if (job.status === "collecting") {
          detail = veloCollectingDetail(job); // the one status with no text — that was the bug (#770)
        }
        // js/dashboard-velo-coverage.js — a STRANDED collect can be collected again, a live one cannot.
        const canCollect = veloCanCollect(job);
        // A collect in flight DISABLES the button, never removes it (#770); the class stays off it so
        // the click wiring below skips it.
        const collectBtn = canCollect
          ? `<button class="velo-collect-btn" data-hid="${escAttr(job.huntId)}">Collect now</button>`
          : job.status === "collecting"
            ? `<button disabled title="a collect is already running for this hunt">collecting…</button>`
            : "";
        const cd =
          job.status === "running" && job.collectAt
            ? `<span class="velo-countdown" data-collect-at="${escAttr(job.collectAt)}"${job.aiAgentRunId ? ' data-when-done="1"' : ""}></span> `
            : "";
        // Per-artifact accounting (failed / nothing-found / cut short at the row cap) —
        // public/js/dashboard-velo-coverage.js.
        const coverage = veloCoverageHtml(job);
        // The COLLECTION window this hunt ran with, when it was scoped. Part of the evidence record:
        // it tells a later reader that silence outside these bounds is a collection boundary, not a
        // quiet endpoint. `degraded` means we could not verify the split — don't let it read as "0".
        // Deliberately rendered as raw ISO (with trailing Z), NOT run through .toLocaleString() like most
        // other timestamps in this file: this is evidence metadata read by someone who may be in a
        // different timezone, possibly months later — an unambiguous UTC marker matters more here than
        // local-time familiarity. Do not "fix" this to local time.
        const tsLine = job.timeScope
          ? `<div data-safe-style="font-size:12px;color:var(--text-muted);margin-top:4px" title="Collection was bounded — absence of results outside this window is a collection boundary, not an absence of activity">⏱ scoped ${esc(job.timeScope.start)}${job.timeScope.end ? " → " + esc(job.timeScope.end) : " → (open)"} · ${esc(job.timeScope.scopedArtifacts)}/${esc(job.timeScope.totalArtifacts)} artifact${job.timeScope.totalArtifacts === 1 ? "" : "s"} bounded${job.timeScope.degraded ? ` · <span data-safe-style="color:var(--sev-high)">coverage unverified (server reported no parameter metadata)</span>` : ""}</div>`
          : "";
        return `<div class="synth-meta" data-safe-style="margin:0 0 8px;padding:8px 10px;border:1px solid var(--border-color);border-radius:6px">
        <div data-safe-style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div>🎯 <strong>${esc(job.bundleName)}</strong> · ${badge} · <code>${esc(job.huntId)}</code>${link}</div>
          <div>${collectBtn}${veloCancelHuntBtnHtml(job)}</div>
        </div>
        <div data-safe-style="font-size:12px;color:var(--text-muted);margin-top:4px">${cd}${esc(detail)}</div>
        ${coverage}
        ${tsLine}
      </div>`;
      })
      .join("");
    el.querySelectorAll(".velo-collect-btn").forEach(
      (btn) => (btn.onclick = () => veloCollectNow(btn.dataset.hid, btn)),
    );
    const tick = () => {
      const spans = el.querySelectorAll(".velo-countdown[data-collect-at]");
      if (!spans.length) {
        if (veloCountdownTimer) {
          clearInterval(veloCountdownTimer);
          veloCountdownTimer = null;
        }
        return;
      }
      spans.forEach((cd) => {
        const ms = new Date(cd.dataset.collectAt).getTime() - Date.now();
        if (ms <= 0) {
          cd.textContent = "collecting results… ·";
        } else {
          const m = Math.floor(ms / 60000),
            s = Math.floor((ms % 60000) / 1000);
          cd.textContent = `auto-collect ${cd.dataset.whenDone ? "when every endpoint finishes, at the latest " : ""}in ${m}m ${String(s).padStart(2, "0")}s ·`;
        }
      });
    };
    if (el.querySelector(".velo-countdown[data-collect-at]")) {
      tick();
      veloCountdownTimer = setInterval(tick, 1000);
    }
  }
  function veloCollectNow(huntId, btn) {
    const caseId = veloCaseId();
    if (!caseId) return;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "collecting…";
    }
    fetch(`/cases/${encodeURIComponent(caseId)}/velociraptor/collect`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ huntId }),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
      // `queued` = a collect was already running for this hunt, so this click was folded into a
      // follow-up pass that starts when it finishes (#195). It WILL run — just not this instant.
      .then(({ ok, j }) => {
        if (!ok) console.warn("collect failed", j);
        else if (j && j.queued && btn) {
          btn.textContent = "queued…";
          btn.title =
            "a collect is already running for this hunt — this one runs right after it";
        }
        loadVeloHuntJobs(caseId);
      })
      .catch((e) => console.warn("collect error", e));
  }

  // Accessors over the four shared bindings. The writes stay here, where the loads that refresh
  // them are.
  function veloBundlesList() {
    return _veloBundles || [];
  }
  function veloClientsList() {
    return _veloClients;
  }
  // A fresh inventory from outside this module (the run form's refresh, #2970). Bumping the sequence
  // drops any cached GET still in flight, so an older snapshot cannot land on top of this one.
  function acceptVeloClientInventory(inv) {
    veloClientsSeq++;
    renderVeloClients(inv);
  }
  function veloMonAutoBrowsed() {
    return _veloMonAutoBrowsed;
  }
  function setVeloMonAutoBrowsed(v) {
    _veloMonAutoBrowsed = v;
  }

  window.loadVeloTriage = loadVeloTriage;
  window.loadVeloBundles = loadVeloBundles;
  window.loadVeloClients = loadVeloClients;
  window.loadVeloHuntJobs = loadVeloHuntJobs;
  window.applyVeloEnabled = applyVeloEnabled;
  window.doRefreshVeloClients = doRefreshVeloClients;
  window.doVeloReconnect = doVeloReconnect;
  window.veloImportExternal = veloImportExternal;
  window.veloRunBundle = veloRunBundle;
  window.veloTimeScopePreview = veloTimeScopePreview;
  window.veloBundlesList = veloBundlesList;
  window.veloClientsList = veloClientsList;
  window.acceptVeloClientInventory = acceptVeloClientInventory;
  window.veloMonAutoBrowsed = veloMonAutoBrowsed;
  window.setVeloMonAutoBrowsed = setVeloMonAutoBrowsed;
})();
