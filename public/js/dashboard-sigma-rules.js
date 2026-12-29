// Settings → Sigma rules (#2204): the SigmaHQ release the import-time engine runs, its settings,
// updates (check / preview / install / install from file / roll back), the disabled-rules list and
// per-rule exclusions (#2218).
//
// A CLASSIC SCRIPT, like every js/dashboard-*.js file. It wires itself once the page has loaded —
// its buttons, and its own tab button (to load the tab when opened) — so the frozen inline script in
// dashboard.html does not grow (#384 size ledger).
//
// Every string from the server is rendered with textContent, never innerHTML: a release installed
// from a file carries rule titles and reasons nobody vetted.

// The largest release zip the server accepts. Matches SIGMA_RELEASE_MAX_ZIP_BYTES in
// companion/src/analysis/sigmaReleaseArchive.ts; dashboardSigmaRules.test.ts pins the two together.
const SIGMA_MAX_ZIP_BYTES = 32 * 1024 * 1024;

function sigmaEl(tag, text, cls) {
  const el = document.createElement(tag);
  if (text !== undefined && text !== null) el.textContent = String(text);
  if (cls) el.className = cls;
  return el;
}

function sigmaMsg(text, isError) {
  const box = document.getElementById("sigmaMessage");
  if (!box) return;
  box.textContent = text || "";
  box.style.color = isError ? "var(--danger, #e5534b)" : "";
}

async function sigmaFetch(url, init) {
  const res = await fetch(url, init);
  let body = {};
  try {
    body = await res.json();
  } catch {
    body = {};
  }
  if (!res.ok) throw new Error(body.error || `request failed (${res.status})`);
  return body;
}

function sigmaReleaseLine(r) {
  if (!r) return "none";
  const src = r.source === "bundled" ? "bundled with the Companion" : r.source === "github" ? "downloaded from GitHub" : "installed from a file";
  const verified = r.source === "file" ? " — not checked against GitHub" : r.verified ? " — SHA-256 verified" : "";
  const when = r.installedAt ? `, ${r.installedAt.slice(0, 10)}` : "";
  return `${r.release} (${src}${when}${verified})`;
}

// Each statuses field is a plain env input the generic Settings save posts; its three checkboxes
// are a view of it, kept in step both ways. One group for the SigmaHQ rules, one for the Suzaku
// rules (#2499), each with its own default.
const SIGMA_STATUS_GROUPS = [
  { input: "env-DFIR_SIGMA_RULE_STATUSES", selector: "[data-sigma-status]", key: "sigmaStatus", fallback: "stable,test" },
  {
    input: "env-DFIR_SIGMA_SUZAKU_STATUSES",
    selector: "[data-sigma-suzaku-status]",
    key: "sigmaSuzakuStatus",
    fallback: "stable,test,experimental",
  },
];

function sigmaSyncStatusBoxes() {
  for (const g of SIGMA_STATUS_GROUPS) {
    const input = document.getElementById(g.input);
    if (!input) continue;
    const set = new Set((input.value || g.fallback).split(",").map((s) => s.trim().toLowerCase()));
    document.querySelectorAll(g.selector).forEach((box) => {
      box.checked = set.has(box.dataset[g.key]);
    });
  }
}

function sigmaStatusBoxChanged(event) {
  const g = SIGMA_STATUS_GROUPS.find((x) => event && event.target && event.target.matches(x.selector));
  const input = g && document.getElementById(g.input);
  if (!input) return;
  const picked = [...document.querySelectorAll(g.selector)].filter((b) => b.checked).map((b) => b.dataset[g.key]);
  input.value = picked.join(",");
}

function sigmaRenderCounts(id, counts) {
  const box = document.getElementById(id);
  if (!box) return;
  box.textContent = "";
  for (const [src, row] of Object.entries(counts || {})) {
    if (src === "other") continue;
    const parts = Object.entries(row).map(([k, n]) => `${n} ${k === "status" ? "filtered by status" : k}`);
    box.appendChild(sigmaEl("div", `${src}: ${parts.join(", ")}`));
  }
}

function sigmaRenderStatus(s) {
  document.getElementById("sigmaActive").textContent = sigmaReleaseLine(s.active);
  document.getElementById("sigmaPrevious").textContent = s.previous ? sigmaReleaseLine(s.previous) : "none";
  // Each rule set's counts under its own heading (servers before #2508 send only the combined counts).
  const byOrigin = s.countsByOrigin || { SigmaHQ: s.counts || {} };
  sigmaRenderCounts("sigmaCounts", byOrigin.SigmaHQ);
  sigmaRenderCounts("suzakuCounts", byOrigin.Suzaku);
  const notes = [];
  if (!s.enabled) notes.push("Sigma grading is switched off (DFIR_SIGMA_RULES=off).");
  for (const p of s.problems || []) notes.push(p);
  const st = s.settings && s.settings.statuses;
  if (st && st.ignored && st.ignored.length) notes.push(`Ignored statuses: ${st.ignored.join(", ")} — only stable, test and experimental can be used.`);
  if (s.settings && s.settings.minLevel && s.settings.minLevel.invalid) notes.push(`"${s.settings.minLevel.invalid}" is not a level; using high.`);
  const sz = s.settings && s.settings.suzaku;
  if (sz && sz.statuses && sz.statuses.ignored && sz.statuses.ignored.length) notes.push(`Ignored Suzaku statuses: ${sz.statuses.ignored.join(", ")} — only stable, test and experimental can be used.`);
  if (sz && sz.minLevel && sz.minLevel.invalid) notes.push(`"${sz.minLevel.invalid}" is not a level; Suzaku rules raise severity at critical.`);
  if (sz && !sz.enabled) notes.push("Suzaku rules are switched off (DFIR_SIGMA_SUZAKU_RULES=off).");
  const lc = s.lastCheck;
  if (lc && lc.updateAvailable) notes.push(`New Sigma release available: ${lc.latest}. Use Check for updates to preview it.`);
  const box = document.getElementById("sigmaNotes");
  box.textContent = "";
  for (const n of notes) box.appendChild(sigmaEl("div", n));
  const demo = !!s.demoMode;
  ["sigmaCheckBtn", "sigmaFileBtn", "sigmaRollbackBtn", "sigmaMainBtn"].forEach((id) => {
    const b = document.getElementById(id);
    if (b) b.disabled = demo || (id === "sigmaRollbackBtn" && !s.previous);
  });
  document.getElementById("sigmaDemo").hidden = !demo;
  suzakuRender(s);
  // #2389: keep the Detection rules box's Sigma line in step after a check, install or roll back.
  if (window.DfirDetectionRules) window.DfirDetectionRules.drSetSigma(s);
}

// True in the public demo, where the server refuses every change (#2216). It reads the notice
// sigmaRenderStatus shows, so this file keeps no state. Every button that changes something uses it.
const SIGMA_DEMO_TITLE = "Not available in the public demo";
function sigmaDemoActive() {
  const n = document.getElementById("sigmaDemo");
  return !!n && !n.hidden;
}

// Analyst-facing names for the log-source ids the server sends; an unknown id shows as sent.
const SIGMA_SOURCE_LABELS = {
  "aws-cloudtrail": "AWS CloudTrail",
  "azure-signinlogs": "Entra ID sign-in",
  "azure-auditlogs": "Entra ID audit",
  "web-server": "Web server",
  "web-proxy": "Web proxy",
};
const SIGMA_STATE_LABELS = { loaded: "Loaded", status: "Filtered by status", disabled: "Disabled", refused: "Refused" };

function sigmaRenderRules(list) {
  const body = document.getElementById("sigmaRulesBody");
  body.textContent = "";
  const shown = list.filter((r) => r.source);
  for (const r of shown) {
    const tr = document.createElement("tr");
    tr.dataset.state = r.outcome;
    const ruleSet = r.origin || "SigmaHQ"; // #2499: which rule set the rule comes from
    tr.dataset.origin = ruleSet;
    const source = SIGMA_SOURCE_LABELS[r.source] || r.source;
    // Search matches what the row shows (rule set, source name) and the id the server log uses.
    tr.dataset.search = `${r.title} ${ruleSet} ${source} ${r.source} ${(r.reasons || []).join(" ")}`.toLowerCase();
    const rule = sigmaEl("td", null, "sigma-rule-cell");
    rule.appendChild(sigmaEl("div", r.title, "sigma-rule-title"));
    const why = (r.reasons || []).join("; ");
    if (why) rule.appendChild(sigmaEl("div", why, "sigma-rule-why"));
    sigmaAppendExclusions(rule, r);
    tr.appendChild(rule);
    tr.appendChild(sigmaEl("td", ruleSet, "sigma-rule-origin"));
    tr.appendChild(sigmaEl("td", source, "sigma-rule-source"));
    const state = sigmaEl("td");
    const label = r.outcome === "disabled" ? `Disabled (${r.disabledBy || "analyst"})` : SIGMA_STATE_LABELS[r.outcome] || r.outcome;
    state.appendChild(sigmaEl("span", label, `sigma-state sigma-state-${r.outcome}`));
    tr.appendChild(state);
    const act = sigmaEl("td", null, "sigma-rule-actions");
    if (r.outcome === "loaded") act.appendChild(sigmaRuleButton("Exclude…", () => sigmaExcludeRule(r.id)));
    if (r.outcome === "loaded" || r.outcome === "disabled")
      act.appendChild(sigmaRuleButton(r.outcome === "loaded" ? "Disable" : "Enable", () => sigmaToggleRule(r.id, r.outcome === "loaded")));
    tr.appendChild(act);
    body.appendChild(tr);
  }
  sigmaFillStateFilter(shown);
  sigmaFilterRules();
  document.getElementById("sigmaRulesCount").textContent = `(${shown.length} rules for the log sources the Companion grades)`;
}

// The state filter lists only the states present, each with its count, and keeps the analyst's pick.
function sigmaFillStateFilter(shown) {
  const sel = document.getElementById("sigmaRulesState");
  if (!sel) return;
  const keep = sel.value;
  const counts = {};
  for (const r of shown) counts[r.outcome] = (counts[r.outcome] || 0) + 1;
  sel.textContent = "";
  const all = sigmaEl("option", `All states (${shown.length})`);
  all.value = "";
  sel.appendChild(all);
  for (const key of Object.keys(SIGMA_STATE_LABELS)) {
    if (!counts[key]) continue;
    const opt = sigmaEl("option", `${SIGMA_STATE_LABELS[key]} (${counts[key]})`);
    opt.value = key;
    sel.appendChild(opt);
  }
  sel.value = counts[keep] ? keep : "";
}

// Hide the rows that do not match the search text and the state filter; say how many remain.
function sigmaFilterRules() {
  const body = document.getElementById("sigmaRulesBody");
  if (!body || !body.querySelectorAll) return;
  const text = (document.getElementById("sigmaRulesFilter")?.value || "").trim().toLowerCase();
  const state = document.getElementById("sigmaRulesState")?.value || "";
  const origin = document.getElementById("sigmaRulesOrigin")?.value || "";
  let visible = 0;
  const rows = body.querySelectorAll("tr");
  for (const tr of rows) {
    const show =
      (!state || tr.dataset.state === state) &&
      (!origin || tr.dataset.origin === origin) &&
      (!text || tr.dataset.search.includes(text));
    tr.hidden = !show;
    if (show) visible++;
  }
  const empty = document.getElementById("sigmaRulesEmpty");
  if (empty) empty.hidden = visible > 0 || rows.length === 0;
}

// A mini button for the rules table, disabled in the public demo (#2216).
function sigmaRuleButton(label, onClick) {
  const btn = sigmaEl("button", label, "btn-mini");
  btn.type = "button";
  btn.disabled = sigmaDemoActive();
  if (btn.disabled) btn.title = SIGMA_DEMO_TITLE;
  btn.addEventListener("click", onClick);
  return btn;
}

// #2218: each exclusion under its rule, as text, with a Remove button.
function sigmaAppendExclusions(cell, r) {
  for (const x of r.exclusions || []) {
    const line = sigmaEl("div", `${x.field} = ${x.value} — ${x.reason}`, "sfield-hint");
    line.appendChild(sigmaRuleButton("Remove", () => sigmaRemoveExclusion(r.id, x.field, x.value)));
    cell.appendChild(line);
  }
}

async function loadSigmaRules() {
  sigmaSyncStatusBoxes();
  try {
    sigmaRenderStatus(await sigmaFetch("/sigma/status"));
    sigmaRenderRules((await sigmaFetch("/sigma/rules")).rules || []);
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

function sigmaRenderPreview(p) {
  const box = document.getElementById("sigmaPreview");
  box.textContent = "";
  box.hidden = false;
  // The token lives on the preview itself, so this file holds no state of its own.
  box.dataset.token = p.token;
  box.appendChild(sigmaEl("div", `Release: ${sigmaReleaseLine(p.release)}`));
  box.appendChild(sigmaEl("div", `SHA-256: ${p.release.sha256 || "—"}`));
  const d = p.diff;
  box.appendChild(sigmaEl("div", `For the log sources the Companion grades: ${d.added.length} added, ${d.changed.length} changed, ${d.removed.length} removed. ${d.otherSources} rules for other log sources are not compared.`));
  const loads = Object.entries(p.loads || {}).map(([k, n]) => `${k} ${n}`).join(", ");
  box.appendChild(sigmaEl("div", `Rules that would load with the current settings: ${loads || "none"}`));
  for (const [label, items] of [["Added", d.added], ["Changed", d.changed], ["Removed", d.removed]]) {
    if (!items.length) continue;
    const det = document.createElement("details");
    det.appendChild(sigmaEl("summary", `${label} (${items.length})`));
    const ul = document.createElement("ul");
    for (const r of items) ul.appendChild(sigmaEl("li", r.title));
    det.appendChild(ul);
    box.appendChild(det);
  }
  for (const pr of p.problems || []) box.appendChild(sigmaEl("div", pr, "sfield-hint"));
  const btn = sigmaEl("button", "Install this release", "btn-mini");
  btn.type = "button";
  btn.disabled = !p.usable || sigmaDemoActive();
  if (sigmaDemoActive()) btn.title = SIGMA_DEMO_TITLE;
  btn.addEventListener("click", sigmaInstall);
  box.appendChild(btn);
  sigmaAppendMeasure(box, p);
}

// #2209: "Measure against this case" beside Install, only with a case open. It runs the case's
// re-grade preview (#2206) with the staged release, on click only, and changes nothing.
function sigmaAppendMeasure(box, p) {
  if (!sigmaRegradeCaseId()) return;
  const btn = sigmaEl("button", "Measure against this case", "btn-mini");
  btn.type = "button";
  btn.disabled = !p.usable || sigmaDemoActive();
  if (sigmaDemoActive()) btn.title = SIGMA_DEMO_TITLE;
  btn.addEventListener("click", sigmaMeasureRelease);
  box.appendChild(btn);
}

async function sigmaMeasureRelease() {
  const preview = document.getElementById("sigmaPreview");
  const token = preview && preview.dataset.token;
  const caseId = sigmaRegradeCaseId();
  if (!token || !caseId || sigmaDemoActive()) return;
  sigmaMsg(`Measuring the release against ${caseId}…`);
  try {
    const url = `/cases/${encodeURIComponent(caseId)}/sigma/regrade?release=${encodeURIComponent(token)}`;
    sigmaRenderMeasure(await sigmaFetch(url));
    sigmaMsg("Measured. Nothing was changed.");
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

function sigmaMeasureLines(r) {
  if (!r.enabled) return r.notes || [];
  const files = r.files || [];
  if (!files.length) return [`This case has no CloudTrail, Entra, M365 or web log import — release ${r.release} cannot change it.`];
  const c = r.counts || {};
  const n = (k) => Number(c[k]) || 0;
  const skipped = files.filter((f) => f.status === "skipped").length;
  const lines = [
    `On this case, release ${r.release} would raise ${n("raised")} row${n("raised") === 1 ? "" : "s"}, lower ${n("lowered")} and leave ${n("unchanged")} unchanged; ${n("entersForensic")} would join the forensic timeline and ${n("leavesForensic")} would leave it (scanned ${files.length - skipped} of ${files.length} Sigma-graded import${files.length === 1 ? "" : "s"}).`,
  ];
  if (skipped) lines.push(`${skipped} import${skipped === 1 ? " was not scanned" : "s were not scanned"} — the stored file is missing, changed, too large to re-read or unreadable — so ${skipped === 1 ? "its" : "their"} rows are not counted.`);
  if (n("lowered")) lines.push("A lowered row loses only the Sigma grade: it never drops below the importer's own grade, and a row the analyst promoted stays in the forensic timeline.");
  return lines;
}

function sigmaRenderMeasure(r) {
  const box = document.getElementById("sigmaPreview");
  if (!box) return;
  // A second click replaces the earlier measure rather than stacking it.
  box.querySelector?.("[data-sigma-measure]")?.remove();
  const out = sigmaEl("div");
  out.dataset.sigmaMeasure = "1";
  for (const line of sigmaMeasureLines(r)) out.appendChild(sigmaEl("div", line));
  if (r.enabled) for (const note of r.notes || []) out.appendChild(sigmaEl("div", note, "sfield-hint"));
  out.appendChild(sigmaEl("div", "Nothing was changed. Install the release, then use Re-grade this case to apply it.", "sfield-hint"));
  box.appendChild(out);
}

// #2518: what the check found on SigmaHQ's main branch, in plain words. PURE.
function sigmaMainSentence(main) {
  if (!main) return "";
  if (main.error) return ` Could not check SigmaHQ's main branch: ${main.error}`;
  if (main.stale) return " The installed rules changed since SigmaHQ's main branch was checked — check again.";
  if (!main.gradedChanges) return " No newer changes on SigmaHQ's main branch touch the rules this companion grades.";
  return ` SigmaHQ's main branch has ${main.gradedChanges} newer change${main.gradedChanges === 1 ? "" : "s"} to the rules this companion grades (newest ${main.date}). They are unreleased; "Install SigmaHQ main-branch rules…" reviews them.`;
}

// #2518: never just "up to date" — name the release, its date, and any unreleased changes. PURE.
function sigmaCheckSentence(check) {
  const when = check.publishedAt ? ` (published ${String(check.publishedAt).slice(0, 10)})` : "";
  return `The newest SigmaHQ release is ${check.latest}${when}; you have ${check.installed}.${sigmaMainSentence(check.main)}`;
}

async function sigmaPreviewMain() {
  sigmaMsg("Downloading SigmaHQ's main branch and checking every file against GitHub…");
  try {
    const r = await sigmaFetch("/sigma/preview", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source: "main" }) });
    sigmaMsg(`Review SigmaHQ main-branch rules ${r.preview.release.release} below. They are unreleased; nothing is installed until you click Install.`);
    sigmaRenderPreview(r.preview);
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

async function sigmaCheck() {
  sigmaMsg("Checking SigmaHQ for a newer release…");
  try {
    const r = await sigmaFetch("/sigma/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    if (!r.check.updateAvailable) sigmaMsg(sigmaCheckSentence(r.check));
    else {
      sigmaMsg(`Release ${r.check.latest} is available. Review the changes below; nothing is installed until you click Install.`);
      sigmaRenderPreview(r.preview);
    }
    await loadSigmaRules();
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

function sigmaBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

async function sigmaInstallFile() {
  const input = document.getElementById("sigmaFile");
  const file = input && input.files && input.files[0];
  if (!file) return sigmaMsg("Choose a SigmaHQ release zip first (for example sigma_all_rules.zip).", true);
  // Refuse before reading (#2213): base64-encoding a multi-GB file freezes or crashes the tab.
  if (file.size > SIGMA_MAX_ZIP_BYTES) {
    const mb = (file.size / 1048576).toFixed(1);
    return sigmaMsg(
      `${file.name} is ${mb} MB — too large for a SigmaHQ release zip (limit 32 MB). Choose sigma_all_rules.zip or a similar release file.`,
      true,
    );
  }
  sigmaMsg(`Reading ${file.name}…`);
  try {
    const zipBase64 = sigmaBase64(await file.arrayBuffer());
    const r = await sigmaFetch("/sigma/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: "file", name: file.name, zipBase64 }),
    });
    sigmaMsg(`Review ${file.name} below; nothing is installed until you click Install.`);
    sigmaRenderPreview(r.preview);
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

async function sigmaInstall() {
  const preview = document.getElementById("sigmaPreview");
  const token = preview && preview.dataset.token;
  if (!token) return;
  try {
    const r = await sigmaFetch("/sigma/install", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    delete preview.dataset.token;
    preview.hidden = true;
    sigmaMsg(`Installed ${r.active.release}. It grades the next import; existing cases keep their grading.`);
    await loadSigmaRules();
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

async function sigmaRollback() {
  if (!confirm("Switch back to the previous Sigma release? It grades the next import; existing cases keep their grading.")) return;
  try {
    const r = await sigmaFetch("/sigma/rollback", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    sigmaMsg(`Rolled back to ${r.active.release}.`);
    await loadSigmaRules();
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

// ── Suzaku rule updates (#2508) ──────────────────────────────────────────────────────────────
// Suzaku publishes no releases: the unit is a commit, compared by its watched rule folders. Every string
// below comes from GitHub or the server and is rendered with textContent.

function suzakuMsg(text, isError) {
  const box = document.getElementById("suzakuMessage");
  if (!box) return;
  box.textContent = text || "";
  box.style.color = isError ? "var(--danger, #e5534b)" : "";
}

function suzakuVersionLine(v) {
  if (!v) return "none";
  return v.source === "bundled" ? `${v.release} (bundled with the app)` : `${v.release} (downloaded from GitHub${v.installedAt ? `, ${v.installedAt.slice(0, 10)}` : ""})`;
}

function suzakuRender(s) {
  const sz = s && s.settings && s.settings.suzaku;
  const active = document.getElementById("suzakuActive");
  if (!active) return;
  active.textContent = sz && sz.active ? suzakuVersionLine(sz.active) : "not available on this server";
  document.getElementById("suzakuPrevious").textContent = sz && sz.previous ? suzakuVersionLine(sz.previous) : "none";
  const demo = !!(s && s.demoMode);
  const check = document.getElementById("suzakuCheckBtn");
  const back = document.getElementById("suzakuRollbackBtn");
  if (check) check.disabled = demo || !(sz && sz.active);
  if (back) back.disabled = demo || !(sz && sz.previous);
}

function suzakuRenderPreview(p) {
  const box = document.getElementById("suzakuPreview");
  box.textContent = "";
  box.hidden = false;
  box.dataset.token = p.token;
  const d = p.diff || {};
  const m = p.measure || {};
  box.appendChild(sigmaEl("div", `Version: ${p.release.release} (commit ${String(p.release.commit).slice(0, 12)})`));
  box.appendChild(sigmaEl("div", `${(d.added || []).length} rule${((d.added || []).length) === 1 ? "" : "s"} added, ${(d.changed || []).length} changed, ${(d.removed || []).length} removed.`));
  box.appendChild(sigmaEl("div", `${m.loads || 0} rule${(m.loads || 0) === 1 ? "" : "s"} would load with the current settings; ${m.raises || 0} of them can raise severity at the current Suzaku minimum level.`));
  if (!p.usable) {
    box.appendChild(sigmaEl("div", "None of these rules would load with the current settings, so this version cannot be installed."));
    return;
  }
  const btn = sigmaEl("button", "Install", "btn-mini");
  btn.type = "button";
  btn.addEventListener("click", suzakuInstall);
  box.appendChild(btn);
}

async function suzakuCheck() {
  suzakuMsg("Checking GitHub for newer Suzaku rules…");
  try {
    const r = await sigmaFetch("/sigma/suzaku/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    if (!r.check.updateAvailable) suzakuMsg(`Up to date: ${r.check.installed} is the newest Suzaku version.`);
    else if (r.preview) {
      suzakuMsg(`${r.check.latest} is available. Review the changes below; nothing is installed until you click Install.`);
      suzakuRenderPreview(r.preview);
    } else suzakuMsg(`${r.check.latest} is available, but it could not be downloaded: ${r.previewError || "unknown error"}`, true);
    await loadSigmaRules();
  } catch (e) {
    suzakuMsg(e.message, true);
  }
}

async function suzakuInstall() {
  const preview = document.getElementById("suzakuPreview");
  const token = preview && preview.dataset.token;
  if (!token) return;
  try {
    const r = await sigmaFetch("/sigma/suzaku/install", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }) });
    delete preview.dataset.token;
    preview.hidden = true;
    suzakuMsg(`Installed ${r.active.release}. It grades the next import; existing cases keep their grading.`);
    await loadSigmaRules();
  } catch (e) {
    suzakuMsg(e.message, true);
  }
}

async function suzakuRollback() {
  if (!confirm("Switch back to the previous Suzaku rules? It grades the next import; existing cases keep their grading.")) return;
  try {
    const r = await sigmaFetch("/sigma/suzaku/rollback", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    suzakuMsg(`Rolled back to ${r.active.release}.`);
    await loadSigmaRules();
  } catch (e) {
    suzakuMsg(e.message, true);
  }
}

async function sigmaToggleRule(id, disable) {
  if (sigmaDemoActive()) return;
  let reason = "";
  if (disable) {
    reason = prompt("Why switch this rule off? (shown next to it)", "noisy in this environment");
    if (reason === null) return;
  }
  try {
    await sigmaFetch("/sigma/disabled", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, disabled: disable, reason }),
    });
    await loadSigmaRules();
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

async function sigmaPutExclusion(body) {
  await sigmaFetch("/sigma/exclusions", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

// #2218: keep the rule on but skip one known-benign value. Applies from the next import only.
async function sigmaExcludeRule(id) {
  if (sigmaDemoActive()) return;
  const field = prompt("Exclude records by which field? (a field the rule's log source has, for example userIdentity.arn)", "");
  if (field === null || !field.trim()) return;
  const value = prompt(`Skip this rule when ${field.trim()} equals… (* and ? are wildcards; letter case is ignored)`, "");
  if (value === null || !value.trim()) return;
  const reason = prompt("Why is this value benign here? (shown next to the rule)", "known-benign in this environment");
  if (reason === null) return;
  try {
    await sigmaPutExclusion({ id, field: field.trim(), value: value.trim(), reason });
    sigmaMsg("Exclusion saved. It applies from the next import; events already imported keep their grading.");
    await loadSigmaRules();
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

async function sigmaRemoveExclusion(id, field, value) {
  if (sigmaDemoActive()) return;
  try {
    await sigmaPutExclusion({ id, field, value, remove: true });
    sigmaMsg("Exclusion removed. It applies from the next import; events already imported keep their grading.");
    await loadSigmaRules();
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

// #2206: re-grade the open case with the current rules. A preview first (it changes nothing), then
// an Apply button, disabled in the public demo like every other change here.
function sigmaRegradeCaseId() {
  const input = document.getElementById("caseId");
  return ((input && input.value) || "").trim();
}

const SIGMA_REGRADE_STATUS = {
  current: "already graded with the current rules",
  other: "graded with another release or setting",
  never: "never graded by Sigma",
  skipped: "skipped — the stored file is missing, changed, too large to re-read or unreadable",
};

function sigmaRegradeCountsText(c) {
  const parts = [`${Number(c.rows) || 0} row${(Number(c.rows) || 0) === 1 ? "" : "s"} graded by Sigma: ${Number(c.raised) || 0} raised, ${Number(c.lowered) || 0} lowered, ${Number(c.unchanged) || 0} unchanged`];
  if (c.tokenOnly) parts.push(`${c.tokenOnly} only re-stamped with the current release`);
  parts.push(`${Number(c.entersForensic) || 0} join the forensic timeline, ${Number(c.leavesForensic) || 0} leave it`);
  return `${parts.join("; ")}.`;
}

function sigmaRenderRegrade(r, caseId, applied) {
  const box = document.getElementById("sigmaRegrade");
  if (!box) return;
  box.textContent = "";
  box.hidden = false;
  if (!r.enabled) {
    for (const n of r.notes || []) box.appendChild(sigmaEl("div", n));
    return;
  }
  const c = r.counts || {};
  const rules = r.rules || `SigmaHQ ${r.release}`; // #2499: names Suzaku too when it graded
  const head = applied
    ? `Re-graded with ${rules}.`
    : r.current && !((Number(c.changed) || 0) + (Number(c.tokenOnly) || 0))
      ? `Already graded with the current rules (${rules}). A re-grade changes nothing.`
      : `A re-grade with ${rules} would change:`;
  box.appendChild(sigmaEl("div", head));
  box.appendChild(sigmaEl("div", sigmaRegradeCountsText(c)));
  if (applied && r.demoted) box.appendChild(sigmaEl("div", `${r.demoted} row${r.demoted === 1 ? "" : "s"} left the forensic timeline; they stay in the super-timeline.`));
  for (const f of r.files || []) box.appendChild(sigmaEl("div", `${f.file} (${f.importer}): ${SIGMA_REGRADE_STATUS[f.status] || f.status}`, "sfield-hint"));
  for (const n of r.notes || []) box.appendChild(sigmaEl("div", n, "sfield-hint"));
  if (applied || !((Number(c.changed) || 0) + (Number(c.tokenOnly) || 0))) return;
  const btn = sigmaEl("button", "Apply re-grade", "btn-mini");
  btn.type = "button";
  btn.disabled = sigmaDemoActive();
  if (btn.disabled) btn.title = SIGMA_DEMO_TITLE;
  btn.addEventListener("click", () => sigmaRegradeApply(caseId));
  box.appendChild(btn);
}

async function sigmaRegradePreview() {
  const caseId = sigmaRegradeCaseId();
  if (!caseId) {
    sigmaMsg("Open a case to re-grade it.", true);
    return;
  }
  try {
    sigmaRenderRegrade(await sigmaFetch(`/cases/${encodeURIComponent(caseId)}/sigma/regrade`), caseId, false);
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

async function sigmaRegradeApply(caseId) {
  if (sigmaDemoActive()) return;
  // The Apply button is bound to the case it was previewed for (#2442); a different case is open now.
  if (caseId !== sigmaRegradeCaseId()) {
    sigmaMsg("The open case changed — preview the re-grade again.", true);
    const box = document.getElementById("sigmaRegrade");
    if (box) box.hidden = true;
    return;
  }
  try {
    const r = await sigmaFetch(`/cases/${encodeURIComponent(caseId)}/sigma/regrade`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    sigmaRenderRegrade(r, caseId, true);
    sigmaMsg("Re-grade done. No AI run started; the case's conclusions are marked out of date.");
  } catch (e) {
    sigmaMsg(e.message, true);
  }
}

function initSigmaRules() {
  // Load the tab when its own button is clicked (a listener, not a deep link — see openSettingsTab).
  document.querySelectorAll(".stab").forEach((b) => {
    if (b.dataset.stab === "sigma") b.addEventListener("click", loadSigmaRules);
  });
  document.getElementById("sigmaCheckBtn")?.addEventListener("click", sigmaCheck);
  document.getElementById("sigmaFileBtn")?.addEventListener("click", sigmaInstallFile);
  document.getElementById("sigmaRollbackBtn")?.addEventListener("click", sigmaRollback);
  document.getElementById("sigmaMainBtn")?.addEventListener("click", sigmaPreviewMain);
  document.getElementById("suzakuCheckBtn")?.addEventListener("click", suzakuCheck);
  document.getElementById("suzakuRollbackBtn")?.addEventListener("click", suzakuRollback);
  document.getElementById("sigmaRegradeBtn")?.addEventListener("click", sigmaRegradePreview);
  document.getElementById("sigmaRulesFilter")?.addEventListener("input", sigmaFilterRules);
  document.getElementById("sigmaRulesState")?.addEventListener("change", sigmaFilterRules);
  document.getElementById("sigmaRulesOrigin")?.addEventListener("change", sigmaFilterRules);
  document
    .querySelectorAll("[data-sigma-status], [data-sigma-suzaku-status]")
    .forEach((box) => box.addEventListener("change", sigmaStatusBoxChanged));
}

// Self-start, the way js/hunt-workbench.js does: guarded so a page-less test context loads it cleanly.
if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initSigmaRules, { once: true });
  else initSigmaRules();
}
