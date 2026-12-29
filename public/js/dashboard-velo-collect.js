// The Fleet Collection panel's run list — every saved Velociraptor bundle with a ▶ Run button, and
// the per-run form that opens under it.
//
// SETTINGS CONFIGURES THE APPLICATION; RUNNING A BUNDLE ACTS ON THE CASE. Every Settings tab is
// global — except the Velociraptor tab, where "▶ Run" sat between Edit and Delete and launched a
// hunt into whichever case was connected. The analyst's mental model broke there: a bundle looked
// like a setting, but pressing Run collected from live endpoints into one case. So the run list
// moved out to the dashboard (#sec-fleet-collection), beside the Suggested Fleet Hunts it feeds,
// and Settings → Velociraptor keeps only the shared library (build / edit / duplicate / delete).
//
// PURE, AND HOLDS NOTHING. The bundle list and the fleet snapshot live in
// js/dashboard-velo-triage.js, which owns the loads that refresh them and hands them out through
// veloBundlesList() / veloClientsList(). That module also keeps veloRunBundle() and the time-scope
// preview, because both are the same request path the job card refreshes from. This file only
// renders and wires; the triage module calls renderVeloRunList() after every bundle load.

// One card per bundle: name, what it collects, and Run — or a disabled Run that says why
// (js/dashboard-velo-case.js decides the reason). No editing controls here on purpose.
function renderVeloRunList(bundles) {
  const el = document.getElementById("veloRunList");
  if (!el) return;
  if (!bundles.length) {
    el.innerHTML =
      "<div data-safe-style='color:var(--text-muted);font-size:12px'>No bundles yet — build one under <a href='#' class='velo-open-library' data-safe-style='color:var(--accent)'>Settings → Velociraptor</a>.</div>";
    veloWireOpenLibrary(el);
    return;
  }
  el.innerHTML =
    bundles
      .map((b) => {
        // Never disabled: a disabled button explains itself only on hover, so a press with no case
        // connected looked like nothing happened. A press says why instead (veloCardAction).
        const runBtn = `<button class="velo-run-btn" data-id="${escAttr(b.id)}" title="Run this bundle as a hunt on the configured Velociraptor server, into the connected case">▶ Run</button>`;
        // #3336: an offline collector for an endpoint the server cannot reach (js/dashboard-velo-collector.js).
        const colBtn = `<button class="velo-col-btn" data-id="${escAttr(b.id)}" title="Build an offline Velociraptor collector from this bundle, for an endpoint the server cannot reach">Create collector</button>`;
        // No connection to the server at all: the hunt or collector as VQL to paste into a notebook.
        const vqlBtn = `<button class="velo-vql-btn" data-id="${escAttr(b.id)}" title="No connection from DFIR Companion to the Velociraptor server? Get this bundle's hunt or offline collector as VQL to paste into a Velociraptor notebook">Copy as VQL</button>`;
        const badge = b.builtIn
          ? ` <span data-safe-style='color:var(--accent);font-size:11px'>built-in${b.customized ? " · edited" : ""}</span>`
          : "";
        // #3336: one bundle = one OS, named on the card (js/dashboard-velo-os.js).
        const osLabel = ` <span class="velo-bundle-os" data-safe-style="color:var(--text-muted);font-size:11px">${esc(veloBundleOsLabel(b))}</span>`;
        return `<div class="velo-bundle" data-safe-style="border:1px solid var(--border-color);border-radius:6px;padding:8px 10px;margin-bottom:8px">
        <div data-safe-style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div><strong>${esc(b.name)}</strong>${badge}${osLabel}</div>
          <div data-safe-style="display:flex;gap:6px;flex-wrap:wrap;align-items:center"><span class="velo-card-msg" role="alert" data-id="${escAttr(b.id)}" data-safe-style="font-size:12px;color:var(--tag-orange-text)"></span>${runBtn}${colBtn}${vqlBtn}</div>
        </div>
        ${b.description ? `<div data-safe-style="color:var(--text-muted);font-size:12px;margin-top:4px">${esc(b.description)}</div>` : ""}
        <details class="velo-artifacts" data-safe-style="margin-top:4px">
          <summary data-safe-style="cursor:pointer;color:var(--text-muted);font-size:11px">${esc(b.artifacts.length)} artifact${b.artifacts.length === 1 ? "" : "s"}</summary>
          <div data-safe-style="color:var(--text-dim);font-size:11px;margin-top:4px">${b.artifacts.map((a) => esc(a)).join(", ")}</div>
        </details>
        <div class="velo-run-form" data-id="${escAttr(b.id)}" data-safe-style="display:none;margin-top:8px;padding-top:8px;border-top:1px solid var(--border-color)"></div>
        <div class="velo-collector-form" data-id="${escAttr(b.id)}" data-safe-style="display:none;margin-top:8px;padding-top:8px;border-top:1px solid var(--border-color)"></div>
        <div class="velo-manual-form" data-id="${escAttr(b.id)}" data-safe-style="display:none;margin-top:8px;padding-top:8px;border-top:1px solid var(--border-color)"></div>
      </div>`;
      })
      .join("") +
    `<div data-safe-style="font-size:11px;color:var(--text-dim)">Build or edit bundles under <a href="#" class="velo-open-library" data-safe-style="color:var(--accent)">Settings → Velociraptor</a> — bundles are shared across cases; a run goes into this case.</div>`;
  el.querySelectorAll(".velo-run-btn").forEach(
    (btn) =>
      (btn.onclick = () => veloCardAction(btn.dataset.id, toggleVeloRunForm)),
  );
  // Copy as VQL needs a case but no server (js/dashboard-velo-manual.js).
  el.querySelectorAll(".velo-vql-btn").forEach(
    (btn) => (btn.onclick = () => veloManualCardAction(btn.dataset.id)),
  );
  el.querySelectorAll(".velo-col-btn").forEach(
    (btn) =>
      (btn.onclick = () =>
        veloCardAction(btn.dataset.id, toggleVeloCollectorForm)),
  );
  veloWireOpenLibrary(el);
}

// A card's Run / Create collector press: open the form, or — with no case connected or no server
// configured — say why on the card, where the analyst is looking. Returns whether it opened.
/* exported veloCardAction */
function veloCardAction(id, open) {
  const reason = veloRunBlockedReason(veloEnabled, veloCaseId());
  const msg = [...document.querySelectorAll(".velo-card-msg")].find(
    (m) => m.dataset.id === id,
  );
  if (msg) msg.textContent = reason ? `⚠ ${reason}` : "";
  if (reason) return false;
  open(id);
  return true;
}

// Copy as VQL's press: the form opens with only a case connected; otherwise say why on the card.
function veloManualCardAction(id) {
  const reason = veloManualBlockedReason(veloCaseId());
  const msg = [...document.querySelectorAll(".velo-card-msg")].find((m) => m.dataset.id === id);
  if (msg) msg.textContent = reason ? `⚠ ${reason}` : "";
  if (!reason) toggleVeloManualForm(id);
}

// The run form's CPU limit choices: no limit, then 10–100% in steps of 10, starting at the bundle's own
// value. A bundle saved with an off-grid value (through the API) keeps it as an extra choice.
/* exported veloCpuOptionsHtml */
function veloCpuOptionsHtml(selected) {
  const cur = Number(selected) > 0 ? Number(selected) : 0;
  const steps = [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
  const values = steps.includes(cur) ? steps : [...steps, cur].sort((a, b) => a - b);
  return values
    .map(
      (v) =>
        `<option value="${v}"${v === cur ? " selected" : ""}>CPU limit: ${v ? `${v}%` : "none"}</option>`,
    )
    .join("");
}

// The CPU limit this run sends: the form's choice (0 = no limit), or undefined to leave the bundle's.
/* exported veloRunCpuLimit */
function veloRunCpuLimit(form) {
  const sel = form.querySelector(".velo-cpu");
  return sel ? Number(sel.value) || 0 : undefined;
}

function veloWireOpenLibrary(el) {
  el.querySelectorAll(".velo-open-library").forEach(
    (a) =>
      (a.onclick = (e) => {
        e.preventDefault();
        openSettingsTab("velociraptor");
      }),
  );
}

// Start the run form's time scope at the case scope window (#1969), so a collect is bounded at the
// source and the row cap is spent inside the incident window. Returns true when it filled the form.
// The inputs are read as UTC (see veloTimeScopeBody), so the ISO bounds are sliced, not localised.
/* exported veloPrefillTimeScope */
function veloPrefillTimeScope(form, scope) {
  const utc = (v) => {
    const ms = typeof v === "string" ? Date.parse(v) : NaN;
    return Number.isNaN(ms) ? "" : new Date(ms).toISOString().slice(0, 16);
  };
  const start = utc(scope && scope.start);
  if (!start) return false;
  form.querySelector(".velo-timescope").value = "custom";
  form.querySelector(".velo-ts-start").value = start;
  form.querySelector(".velo-ts-end").value = utc(scope.end);
  form.querySelector(".velo-ts-custom").style.display = "inline-flex";
  return true;
}

// The run form's OS: a bundle with an OS hunts that OS — a fixed label, and the server enforces it
// too. A bundle with no OS ("OS not set") keeps the free select, defaulting to any OS (#3336).
function veloRunOsControl(bundle) {
  const fixed = veloHuntOsText(bundle);
  if (fixed)
    return `<span class="velo-os-fixed" data-safe-style="font-size:12px;color:var(--text-muted)">${esc(fixed)}</span>`;
  return `<select class="velo-os" title="Restrict to a client OS"><option value="">any OS</option><option value="windows">windows</option><option value="linux">linux</option><option value="darwin">darwin</option></select>`;
}

function veloRunForm(id) {
  const forms = document.querySelectorAll(".velo-run-form");
  for (const f of forms) if (f.dataset.id === id) return f;
  return null;
}

function toggleVeloRunForm(id) {
  const bundle = veloBundlesList().find((b) => b.id === id);
  const form = veloRunForm(id);
  if (!form || !bundle) return;
  if (form.style.display === "block") {
    form.style.display = "none";
    return;
  }
  document
    .querySelectorAll(".velo-run-form")
    .forEach((f) => (f.style.display = "none"));
  const defWait = bundle.defaultWaitMinutes || 10;
  // The collection timeout is a BUNDLE property (set in the editor) — the run uses it, not a re-prompt.
  const timeoutNote = bundle.timeoutSeconds
    ? `${esc(bundle.timeoutSeconds)}s`
    : "600s (Velociraptor default)";
  // Expiry defaults to the bundle's own default (1 hour when unset); it's overridable per run.
  const defExpiry = bundle.expirySeconds || 3600;
  // Only labels the cached fleet really carries; js/dashboard-velo-labels.js says why it is a picker.
  const fleetLabels = veloFleetLabels(veloClientsList());
  const expiryOpts = [
    [3600, "1 hour"],
    [86400, "1 day"],
    [604800, "1 week"],
  ]
    .map(
      ([v, lbl]) =>
        `<option value="${v}"${v === defExpiry ? " selected" : ""}>expires: ${lbl}</option>`,
    )
    .join("");
  form.innerHTML = `
      <div data-safe-style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <label data-safe-style="font-size:12px;color:var(--text-muted)">Wait <input type="number" class="velo-wait" min="1" max="1440" value="${esc(defWait)}" data-safe-style="width:64px;padding:4px" /> min</label>
        <select class="velo-expiry" title="How long the hunt keeps scheduling on clients that check in later (Velociraptor's own default is a week)">${expiryOpts}</select>
        <select class="velo-cpu" title="CPU Limit Percent for this hunt on each endpoint, as on Velociraptor's Create Hunt. Starts at the bundle's own setting.">${veloCpuOptionsHtml(bundle.cpuLimitPercent)}</select>
        ${veloRunOsControl(bundle)}
        <select class="velo-minsev" title="Only import events at or above this severity (keeps volume down). Telemetry with no severity is always kept."><option value="">all severities</option><option value="info">info+</option><option value="low">low+</option><option value="medium">medium+</option><option value="high">high+</option><option value="critical">critical only</option></select>
        <select class="velo-timescope" title="Collect only data from this window. Applied AT THE SOURCE via each artifact's own date parameters — not filtered after collection.">
          <option value="">All time</option>
          <option value="24h">last 24 hours</option>
          <option value="7d">last 7 days</option>
          <option value="30d">last 30 days</option>
          <option value="90d">last 90 days</option>
          <option value="custom">custom range…</option>
        </select>
        <span class="velo-ts-custom" data-safe-style="display:none;gap:4px;align-items:center">
          <input type="datetime-local" class="velo-ts-start" title="Collect from (UTC)" data-safe-style="padding:4px" />
          <span data-safe-style="font-size:10px;color:var(--text-muted)">UTC</span>
          <span data-safe-style="color:var(--text-dim)">–</span>
          <input type="datetime-local" class="velo-ts-end" title="Collect until (UTC) — leave empty to keep collecting forward" data-safe-style="padding:4px" />
          <span data-safe-style="font-size:10px;color:var(--text-muted)">UTC</span>
        </span>
        <span class="velo-lbl-wrap" data-safe-style="display:contents">${veloLabelPickersHtml(fleetLabels)}</span>
        <button class="velo-lbl-refresh" title="Read the client list from Velociraptor again and redraw the label pickers">↻ Refresh labels</button>
        <span class="velo-lbl-note" data-safe-style="font-size:11px;color:var(--text-dim)"></span>
        <button class="velo-run-go">Run hunt</button>
        <span class="velo-run-msg" data-safe-style="font-size:12px;color:var(--text-muted)"></span>
      </div>
      <div data-safe-style="font-size:11px;color:var(--text-dim);margin-top:4px">Runs across all enrolled clients unless you set a label/OS filter. Collection timeout: <strong>${timeoutNote}</strong> — set it on the bundle (Settings → Velociraptor → <em>Edit</em>) for slow artifacts like THOR. Results (+ any uploaded JSON report) are auto-collected after the wait, then imported + synthesized — or click <em>Collect now</em> on the job card.</div>
      <div class="velo-ts-preview" data-safe-style="font-size:11px;color:var(--text-dim);margin-top:4px"></div>`;
  form.style.display = "block";
  veloWireLabelPickers(form);
  form.querySelector(".velo-run-go").onclick = () => veloRunBundle(id, form);
  form.querySelector(".velo-lbl-refresh").onclick = () =>
    veloRefreshRunFormLabels(form);
  const ts = form.querySelector(".velo-timescope");
  const custom = form.querySelector(".velo-ts-custom");
  ts.onchange = () => {
    custom.style.display = ts.value === "custom" ? "inline-flex" : "none";
    veloTimeScopePreview(id, form);
  };
  form.querySelector(".velo-ts-start").onchange = () =>
    veloTimeScopePreview(id, form);
  form.querySelector(".velo-ts-end").onchange = () =>
    veloTimeScopePreview(id, form);
  const caseScope = window.DfirScope ? window.DfirScope.get() : null;
  if (veloPrefillTimeScope(form, caseScope)) veloTimeScopePreview(id, form);
  veloRefreshRunFormLabels(form);
}

// Refresh the client list as the run form opens and redraw its label pickers from it (#2970). The
// pickers used to show whatever the last manual Settings refresh cached, so a label added or removed
// on the server since then was wrong in the one place it decides which endpoints a hunt reaches.
//
// A reply is applied only to the form instance that asked, still open, in the same case: a close,
// a re-open (new token), a re-rendered list (detached form) or a case switch all drop it. A failed
// refresh leaves the cached list in place and says so — a stale picker beats an empty one.
let veloLblSeq = 0;
function veloRefreshRunFormLabels(form) {
  const note = form.querySelector(".velo-lbl-note");
  const caseId = veloCaseId();
  if (!veloEnabled || !caseId) return Promise.resolve();
  const token = String(++veloLblSeq);
  form.dataset.lblSeq = token;
  const live = () =>
    form.isConnected !== false &&
    form.style.display === "block" &&
    form.dataset.lblSeq === token &&
    veloCaseId() === caseId;
  const say = (st) => {
    if (note) note.textContent = veloLabelFreshnessText(st);
  };
  say({ pending: true });
  // The CASE's refresh, not Settings' global one: under team auth that stays the administrator's,
  // while this one needs case write — the same right that launching the hunt needs.
  return fetch(`/cases/${encodeURIComponent(caseId)}/ai-agent/endpoints/refresh`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  })
    .then((r) => r.json().then((j) => ({ ok: r.ok, j: j || {} })))
    .then(({ ok, j }) => {
      if (!live()) return;
      if (!ok || j.error) return say({ ok: false, error: j.error || "" });
      if (typeof acceptVeloClientInventory === "function") acceptVeloClientInventory(j);
      const st = veloLabelPickerState(form);
      const labels = veloFleetLabels(j.clients || []);
      const wrap = form.querySelector(".velo-lbl-wrap");
      if (wrap) wrap.innerHTML = veloLabelPickersHtml(labels, st, true);
      veloWireLabelPickers(form);
      say({ ok: true, updatedAt: j.updatedAt, truncated: j.truncated });
    })
    .catch((e) => live() && say({ ok: false, error: (e && e.message) || "" }));
}

// ── "Collect on HOST" for a collect request with a UTC window (#3312) ──────────────────────────
// The .collect-deploy button carries the request's window; the click handler (timeline controls)
// prefills it for the analyst to keep, widen or clear, and the server applies it AT THE SOURCE
// through the artifact's own date parameters. A launch it cannot bound is refused (409) and only
// made after the analyst agrees (veloCollectFallback).

/* exported veloCollectWindowAttrs */
function veloCollectWindowAttrs(c) {
  if (!c || !c.windowStart || !c.windowEnd) return "";
  return ` data-window-start="${escAttr(c.windowStart)}" data-window-end="${escAttr(c.windowEnd)}"`;
}

// Epoch ms for a complete calendar date-time (no shorthand like "8", no 31 November); a value with
// no zone is read as UTC (the product is UTC throughout, as collectWindow.ts). NaN otherwise.
function veloCollectUtcMs(value) {
  const iso = String(value || "").trim().replace(" ", "T");
  const m = /^(\d{4})-(\d{2})-(\d{2})T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:?\d{2})?$/i.exec(iso);
  if (!m) return NaN;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  if (d.getUTCFullYear() !== +m[1] || d.getUTCMonth() !== +m[2] - 1 || d.getUTCDate() !== +m[3]) return NaN;
  return Date.parse(/(?:z|[+-]\d{2}:?\d{2})$/i.test(iso) ? iso : `${iso}Z`);
}

// Full ISO, so accepting the default sends back the exact instants of the request (no minute cut).
/* exported veloCollectWindowPrefill */
function veloCollectWindowPrefill(start, end) {
  const iso = (v) => {
    const ms = veloCollectUtcMs(v);
    return Number.isNaN(ms) ? String(v || "") : new Date(ms).toISOString();
  };
  return `${iso(start)} / ${iso(end)}`;
}

// The analyst's answer → { timeScope: {start,end} } | { timeScope: null } (cleared) | { error }.
/* exported veloParseCollectWindow */
function veloParseCollectWindow(text) {
  const t = String(text == null ? "" : text).trim();
  if (!t) return { timeScope: null };
  const parts = t.split("/").map((p) => p.trim());
  if (parts.length !== 2 || !parts[0] || !parts[1])
    return { error: "Enter the window as START / END (UTC), or clear it to collect without a time filter." };
  const s = veloCollectUtcMs(parts[0]);
  const e = veloCollectUtcMs(parts[1]);
  if (Number.isNaN(s) || Number.isNaN(e))
    return { error: "The window has a date that cannot be read. Use e.g. 2026-11-02T08:00Z / 2026-11-02T18:00Z." };
  if (s >= e) return { error: "The window's start must be before its end." };
  return { timeScope: { start: new Date(s).toISOString(), end: new Date(e).toISOString() } };
}

// A 409 refusal → the question to ask and the body to resend if the analyst agrees, else null.
/* exported veloCollectFallback */
function veloCollectFallback(refusal, timeScope) {
  if (!refusal || (refusal.fallback !== "partial" && refusal.fallback !== "full")) return null;
  const partial = refusal.fallback === "partial";
  const what = partial
    ? `collect only ${refusal.label || "the bound the artifact takes"}`
    : "collect without a time filter (all time)";
  return {
    question: `${refusal.error || "The window cannot be applied"}.\n\nOK: ${what}.\nCancel: do not collect.`,
    // Echo the exact bound offered: the server refuses again if it would now apply a different one.
    body: partial ? { timeScope, acceptScope: refusal.effective || {} } : {},
  };
}

/* exported veloCollectDoneText */
function veloCollectDoneText(reply, askedWindow) {
  const name = (reply && reply.artifact) || "collection";
  if (reply && reply.window && reply.window.label) return `✓ ${name} launched for ${reply.window.label}`;
  return askedWindow ? `✓ ${name} launched without a time filter` : `✓ ${name} launched`;
}

window.renderVeloRunList = renderVeloRunList;
window.veloRunOsControl = veloRunOsControl;
window.toggleVeloRunForm = toggleVeloRunForm;
window.veloRefreshRunFormLabels = veloRefreshRunFormLabels;
