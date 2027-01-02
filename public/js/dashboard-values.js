// Pure value derivations: labels, keys, lookups and predicates (#415).
//
// NOT AN ES MODULE, AND NOT DEFERRED. See js/dashboard-escape.js for the whole argument; the
// short form is that dashboard.html's inline script calls these by bare name at 427 sites, one of
// them while the page is still parsing, so the declarations have to be real globals that exist
// before <script nonce> at line 6538 runs.
//
// The cohesion rule here is mechanical rather than thematic -- each of these maps data to a scalar
// (a label, a storage key, a boolean, a small record) with no DOM reach and no shared dashboard
// state. Several take an ELEMENT as an argument (swCanvasXY, paletteVisible, isSectionDataOpen,
// stabHidden, updateJobRow, veloTimeScopeBody); receiving a node is not the same as reaching for
// one, and it is what makes them testable against a stub.

// 1–2 letter initials for the assignee chip: first+last initial for a full name, else first two chars.
function _workflowInitials(name) {
  const parts = String(name).trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

function pbLocalStats(tasks) {
  const total = tasks.length, done = tasks.filter(t => t.status === "done").length;
  return { total, done, completionPct: total ? Math.round(done / total * 100) : 0 };
}

// Rewrites a block and keeps the <details> the analyst opened, matched by their summary: a live
// update repaints these blocks while they are being read.
function setHtmlKeepingOpen(el, html) {
  const title = (d) => d.querySelector("summary")?.textContent || "";
  const open = new Set(Array.from(el.querySelectorAll?.("details") || []).filter((d) => d.open).map(title));
  el.innerHTML = html;
  if (!open.size) return;
  for (const d of el.querySelectorAll("details")) if (open.has(title(d))) d.open = true;
}

// --- Push findings to a ticket system (#297) -------------------------------------
// `target` is the route segment — "jira" or "servicenow". Both routes are idempotent per
// finding: a re-push UPDATES the ticket the Companion already opened rather than duplicating it.
function ticketLabel(target) { return target === "jira" ? "Jira" : "ServiceNow"; }

// Read the run form's time-scope control into the request body shape the server expects.
// Returns undefined for "All time" (the default) so an unscoped run is byte-identical to before.
// The datetime-local inputs are wall-clock with no zone, so they're read as UTC to match the label
// (and the visible "UTC" badges beside them). NOTE: appending ":00" to make a full-second timestamp
// is only safe because these inputs have no `step` attribute and therefore never return seconds —
// if a future edit adds step="1" for sub-minute precision, this needs to stop assuming :00.
// veloTimeScopeBody also returns undefined when mode is "custom" but no start date has been entered
// yet — that is NOT "All time" and must never be treated as one; see veloTimeScopeIncomplete below,
// which both the preview and the launch path check separately since this return value alone can't
// distinguish the two cases.
function veloTimeScopeBody(form) {
  const mode = form.querySelector(".velo-timescope").value;
  if (!mode) return undefined;
  if (mode !== "custom") return { preset: mode };
  const start = form.querySelector(".velo-ts-start").value;
  const end = form.querySelector(".velo-ts-end").value;
  if (!start) return undefined;
  return { start: start + ":00Z", ...(end ? { end: end + ":00Z" } : {}) };
}

// True when "custom range…" is selected but no start date has been entered — a half-finished
// scope that must never silently fall through to an unscoped ("All time") run. Without this check,
// an analyst who picks "custom", forgets the date, and clicks Run gets a fully unscoped hunt with no
// warning; the only trace is the ABSENCE of a "⏱ scoped" line on the resulting job card, which reads
// exactly like "no activity occurred" rather than "you forgot to set a date".
function veloTimeScopeIncomplete(form) {
  return form.querySelector(".velo-timescope").value === "custom" && !form.querySelector(".velo-ts-start").value;
}

// The extension of a picked file, matching the server's `extname` exactly (see
// integrations/tools/toolConfig.js `uploadExtensionOf`). "" when the name has no suffix: a bare
// `evtx` is a file someone named after a format, and `.evtx` is a stemless dotfile — neither is an
// EVTX file. The old `"." + name.split(".").pop()` read both as `.evtx` and offered Hayabusa for a
// file the server then refused with a 400 (#673).
function uploadExtOf(name) {
  const s = String(name || "");
  const dot = s.lastIndexOf(".");
  return dot > 0 ? s.slice(dot).toLowerCase() : "";
}

// A picked file this codebase parses byte-native (#1013, #1301): the macOS login-item containers.
// Mirrors the server's own name gate (analysis/macBinaryDetect.ts looksLikeMacLoginItemFilename)
// so the unified import sends these as bytes to /import-binary instead of reading them as text,
// which corrupts a binary plist. The server still requires the real bplist00 magic — a text file
// merely named like one gets the route's own 400, never a corrupt text import.
function looksLikeBinaryImportName(name) {
  const s = String(name || "");
  return (
    /backgrounditems\.btm$/i.test(s) ||
    /BackgroundItems-v\d+\.btm$/i.test(s) ||
    /com\.apple\.LSSharedFileList\.SessionLoginItems\.sfl2$/i.test(s) ||
    /com\.apple\.loginitems\.plist$/i.test(s)
  );
}

// A binary login-item container this codebase KNOWS but does not decode (#1360): the v1
// SessionLoginItems.sfl that macOS 10.11–10.12 wrote. It is neither sent as bytes (the byte-native
// routes would only 400 it) nor read as text (a text-read of the bplist was sniffed as a binary
// launchd plist and minted as a "not read, run plutil" row — the wrong artifact, and a dead end).
// Word for word the sentence the server's text path returns (analysis/importKindHints.ts
// undecodedBinaryImportHint), so the picked file is refused before it is read at all.
function undecodedBinaryImportHint(name) {
  const s = String(name || "");
  if (!/com\.apple\.LSSharedFileList\.SessionLoginItems\.sfl$/i.test(s)) return null;
  return (
    `"${s}": SessionLoginItems.sfl (v1, macOS 10.11–10.12) is not decoded; the .sfl2 list ` +
    "(macOS 10.13 and later) is — nothing in this file was read or assessed"
  );
}

// Resolve which CONFIGURED tool handles a file extension (server preference order), from /tools/status.
function toolForExt(ext, status) {
  const t = (status && status.tools || []).find((x) => x.configured && (x.extensions || []).includes(ext));
  return t ? t.id : null;
}

function suggestToolForExt(ext, status) {
  const t = (status && status.tools || []).find((x) => (x.extensions || []).includes(ext));
  return t ? t.id : null;
}

// Every CONFIGURED tool claiming this extension, not just the first. SO-CRATES and a local
// Suricata run different rulesets, so an analyst may legitimately want both verdicts.
function toolsForExt(ext, status) {
  return ((status && status.tools) || []).filter((t) => t.configured && (t.extensions || []).includes(ext));
}

// The kinds of held job the dashboard can start again from the jobs menu. Each one maps to a
// button the analyst already has (see rerunJob in js/dashboard-jobs.js).
const RERUN_JOB_KINDS = ["synthesis", "deep-pass", "second-opinion"];

// #2386: the hover for a row whose Sigma match did not set the severity — the reason the grader wrote
// as "Sigma note: not graded — …" in the message. "" when there is none (a graded row, or a row
// imported before the note existed).
function sigmaNotGradedHint(e) {
  const m = /^Sigma note: not graded — (.+)$/m.exec(String((e && e.message) || ""));
  return m ? `Sigma rule did not set the severity: ${m[1]}` : "";
}

// #2386: a row title whose Sigma match did not grade, wrapped so the reason shows on hover. `html` is
// the already-escaped title; escAttr comes from js/dashboard-escape.js at call time.
function sigmaHinted(e, html) {
  const hint = sigmaNotGradedHint(e);
  return hint ? `<span class="sigma-hint" title="${escAttr(hint)}">${html}</span>` : html;
}

// #2391: the super-timeline's "Group repeats" view — consecutive rows with the same origin, severity
// and description, each within `windowMs` of the previous one, as one run. A view only: every row is
// kept, in order, and a row without a timestamp is never folded. PURE.
function superRepeatGroups(events, windowMs) {
  const keyOf = (e) => [e.artifactName || (Array.isArray(e.sources) && e.sources[0]) || "", e.severity || "", e.description || ""].join("\u0000");
  const groups = [];
  for (const e of events) {
    const t = Date.parse(e.timestamp || "");
    const run = groups[groups.length - 1];
    const last = run && run[run.length - 1];
    const lastT = last ? Date.parse(last.timestamp || "") : NaN;
    const joins = run && Number.isFinite(t) && Number.isFinite(lastT) && keyOf(last) === keyOf(e) && Math.abs(t - lastT) <= windowMs;
    if (joins) run.push(e);
    else groups.push([e]);
  }
  return groups;
}

// #2391: a run of identical rows as its first row plus a ×N badge; the other rows wait, hidden, in a
// members block the badge opens. Every record keeps its own row and controls. `rowHtml(e, badge)`
// builds one row (the super-timeline's own renderer); esc comes from js/dashboard-escape.js.
function superGroupedHtml(rows, rowHtml, windowMs) {
  return superRepeatGroups(rows, windowMs).map((g, i) => {
    if (g.length === 1) return rowHtml(g[0]);
    const id = `stgrp-${i}`;
    const from = String(g[0].timestamp || ""), to = String(g[g.length - 1].timestamp || "");
    const range = from.slice(0, 10) === to.slice(0, 10) ? `${from.slice(11, 19)}–${to.slice(11, 19)}` : `${from}–${to}`;
    const badge = `<button type="button" class="st-group-badge" data-act="stGroupExpand" data-target="${id}" title="${g.length} identical records in a row — show each one">×${g.length} (${esc(range)}) ▶</button> `;
    return rowHtml(g[0], badge) + `<div id="${id}" class="st-group-members" hidden>${g.slice(1).map((e) => rowHtml(e)).join("")}</div>`;
  }).join("");
}

// How long until an ETA, in words. A bare clock time ("ETA 16:44:07") was read as "16 hours 44 min".
function etaLeftText(etaMs, nowMs) {
  const mins = Math.round((etaMs - nowMs) / 60000);
  if (mins < 1) return "in under a minute";
  if (mins < 60) return `in about ${mins} min`;
  return `in about ${Math.floor(mins / 60)} h ${mins % 60} min`;
}

function etaText(etaAt, nowMs) {
  const at = new Date(etaAt);
  if (Number.isNaN(at.getTime())) return "";
  const clock = at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return ` · ETA ${clock} (${etaLeftText(at.getTime(), nowMs)})`;
}

// opts.gateCleared: no gate holds the case now. opts.newestOfKind: no later job of the same kind
// exists. Both default to false, so a caller that does not know offers no Re-run. opts.now: the
// clock to measure the ETA against (tests); defaults to Date.now().
function jobMenuView(j, opts = {}) {
  const cancel = (j.status === "running" || j.status === "queued") && j.cancellable;
  const resume = j.resumable && (j.status === "interrupted" || (j.status === "failed" && j.failure && j.failure.retryable));
  // #2384: a total of 0 means "unknown" (a cloud download with no estimate yet) — no "0/0".
  const progress = j.progress && Number(j.progress.total) > 0 ? ` ${j.progress.done}/${j.progress.total}` : "";
  const speed = j.throughputPerSecond ? ` · ${Number(j.throughputPerSecond).toFixed(1)}/s` : "";
  const eta = j.etaAt ? etaText(j.etaAt, typeof opts.now === "number" ? opts.now : Date.now()) : "";
  const checkpoint = j.lastCheckpoint ? ` · durable checkpoint ${j.lastCheckpoint.progress.done}/${j.lastCheckpoint.progress.total}` : "";
  const warnings = Array.isArray(j.warnings) && j.warnings.length ? ` · ${j.warnings.length} warning${j.warnings.length === 1 ? "" : "s"}` : "";
  // A finished multi-file job's detail is only the LAST file it processed, and the file list already
  // names them all. While the job runs, the name says which file it is on, so it stays.
  const active = j.status === "running" || j.status === "queued";
  const name = !active && Array.isArray(j.files) && j.files.length > 1 ? "" : countText(j.detail);
  const detail = name || progress || j.error ? `${name || j.error || ""}${progress}${speed}${eta}${checkpoint}${warnings}`.trim() : "";
  // #1801: a gate hold ends `cancelled`, but nobody pressed Cancel — the row says what happened.
  const held = j.status === "cancelled" && !!j.failure && j.failure.code === "held_for_analyst";
  // A hold is final: the job never resumes. Once the gate clears, the row says so, and the newest
  // held run of a kind the dashboard can start offers Re-run. #1599: the analyst starts it.
  const cleared = held && opts.gateCleared === true;
  const rerun = cleared && opts.newestOfKind === true && RERUN_JOB_KINDS.includes(j.kind);
  const statusText = cleared ? "was held — gate cleared" : held ? "held for analyst" : j.status;
  return { job: j, cancel, resume, rerun, detail, when: jobWhen(j), statusText };
}

// A job timestamp as the analyst reads it: date and time to the second, local zone. "" for a
// missing or unparseable value, so a row from an older server shows nothing rather than "Invalid Date".
function jobTime(iso) {
  const t = Date.parse(iso || "");
  if (!Number.isFinite(t)) return "";
  return new Date(t).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

// When a job happened: queued, started, ended, and how long it ran. Every row carries
// it, so the analyst can tell WHEN the last re-synthesis ran, not only that one did.
function jobWhen(j) {
  const queued = jobTime(j.queuedAt);
  const started = jobTime(j.startedAt);
  const ended = jobTime(j.endedAt);
  if (!started) return queued ? `queued ${queued}` : "";
  if (!ended) return `started ${started}`;
  // mcpJobDuration is a global from js/dashboard-time.js, loaded before this file.
  const ms = Date.parse(j.endedAt) - Date.parse(j.startedAt);
  const took = Number.isFinite(ms) && ms >= 0 ? mcpJobDuration(ms) : "";
  return `started ${started} · ended ${ended}${took ? ` (${took})` : ""}`;
}

// The newest synthesis job in the list (newest first, as the server sends it), as one line for the
// popover header and the badge tooltip. The job list keeps a bounded history per case, so "none"
// means none in that history — the sentence says so.
function lastSynthesisLine(jobs) {
  const j = (jobs || []).find((x) => x && x.kind === "synthesis");
  if (!j) return "Last synthesis: none in this case's job history";
  if (j.status === "running") return `Last synthesis: running since ${jobTime(j.startedAt) || "—"}`;
  if (j.status === "queued") return `Last synthesis: queued ${jobTime(j.queuedAt) || "—"}`;
  const at = jobTime(j.endedAt) || jobTime(j.startedAt) || jobTime(j.queuedAt) || "—";
  return `Last synthesis: ${at} — ${jobMenuView(j).statusText}`;
}

// The bar's fill, 0–100, for a RUNNING job that reports progress; null otherwise (#1428). Only while
// running: a finished job at 100% is a full bar under a "succeeded" badge, which says nothing the
// badge does not, and a queued one has no progress to show yet.
function jobBarPercent(j) {
  if (j.status !== "running" || !j.progress) return null;
  const total = Number(j.progress.total);
  if (!(total > 0)) return null;
  return Math.min(100, Math.max(0, Math.round((Number(j.progress.done) / total) * 100)));
}

function updateJobRow(row, view) {
  const status = row.querySelector(".job-st");
  const detail = row.querySelector(".job-detail");
  const model = row.querySelector(".job-model");
  const bar = row.querySelector(".job-bar");
  const fill = row.querySelector(".job-bar-fill");
  row.querySelector(".job-kind").textContent = view.job.kind;
  row.querySelector(".job-label").textContent = view.job.label || "";
  if (model) {
    // #1601: same rule as jobRowHtml — the served-version label first, the bare alias as fallback.
    const modelText = view.job.modelLabel || view.job.model || "";
    model.textContent = modelText;
    model.style.display = modelText ? "" : "none";
  }
  status.className = `job-st job-${view.job.status}`;
  status.textContent = view.statusText || view.job.status;
  const pct = jobBarPercent(view.job);
  if (bar && fill) {
    bar.style.display = pct === null ? "none" : "";
    bar.setAttribute("aria-valuenow", String(pct === null ? 0 : pct));
    fill.style.width = `${pct === null ? 0 : pct}%`;
  }
  const when = row.querySelector(".job-when");
  if (when) {
    when.textContent = view.when || "";
    when.style.display = view.when ? "" : "none";
  }
  detail.textContent = view.detail;
  detail.style.display = view.detail ? "" : "none";
}

function deepPassResultKey(cid) { return `dfir.deepPassResult:${cid}`; }

function swCanvasXY(e, canvas) {
  const rect = canvas.getBoundingClientRect();
  return {
    x: (e.clientX - rect.left) * (canvas.width / rect.width),
    y: (e.clientY - rect.top) * (canvas.height / rect.height),
  };
}

// Real navigable URL for a "cited event" badge (issue #222 follow-up) — without a genuine href,
// browsers won't offer "Open link in new tab/window" on right-click, only a plain non-link
// context menu. Left-click is still intercepted (see the delegated .ev-jump handlers) and jumps
// in place; opening this URL fresh reloads the case then jumpToEventFromHash() finishes the jump.
function eventDeepLink(caseId, id) {
  return `?caseId=${encodeURIComponent(caseId)}#event=${encodeURIComponent(id)}`;
}

function rvStatusLabel(workflow) {
  const status = workflow?.status || "draft";
  return status === "peer-review" ? "Peer review" : status[0].toUpperCase() + status.slice(1);
}

function analysisRunLabel(run) {
  const model = run.configuration?.provider
    ? ` · ${run.configuration.provider}${run.configuration.model ? "/" + run.configuration.model : ""}`
    : "";
  return `${run.kind}${model} · ${new Date(run.startedAt).toLocaleString()}`;
}

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).split(",", 2)[1] || "");
    r.onerror = () => reject(new Error("read failed"));
    r.readAsDataURL(file);
  });
}

// display:none / detached elements have no client rects; offsetParent would report the same for
// these but lies about position:fixed ancestors, and the toolbar may end up inside one.
function paletteVisible(el) {
  return !!el && el.getClientRects().length > 0;
}

// Panel labels double as their own keywords, so "swimlane" or "kill chain" finds the section
// even though every label is prefixed with the same "Go to".
function paletteSectionKeywords(label) {
  return label.toLowerCase().split(/[^a-z0-9]+/).filter(w => w.length > 1);
}

// A few sections only make sense once the case actually holds the evidence they read (e.g.
// Memory Next Steps needs Volatility/Rekall events). Those carry a data-gate-open attribute
// that their own render path sets to "1"; an absent attribute means the section has no gate.
// Both conditions must hold to show it: the user hasn't hidden it AND its data exists.
function isSectionDataOpen(el) {
  const gate = el.dataset.gateOpen;
  return gate === undefined || gate === "1";
}

// Deliberately attribute-based, not offsetParent-based: this runs while the modal is still
// closed (openSettingsModal sets the mode before adding .open), when nothing has a layout box.
function stabHidden(btn, mode) {
  return mode === "essential" && !btn.hasAttribute("data-essential");
}

// ── Generic step rendering (every non-AI step) ──
function wizFieldId(envKey) { return "wizf-" + envKey; }

function ntfChannelToBody(ch) {
  const body = { type: ch.type, name: ch.name, enabled: ch.enabled, minSeverity: ch.minSeverity, events: ch.events };
  if (ch.type === "email" && ch.smtp) {
    body.smtp = { host: ch.smtp.host, port: ch.smtp.port, secure: !!ch.smtp.secure, from: ch.smtp.from, to: ch.smtp.to, username: ch.smtp.username || "", password: "" };
    if (ch.smtp.rejectUnauthorized !== undefined) body.smtp.rejectUnauthorized = ch.smtp.rejectUnauthorized;
  } else if (ch.type === "telegram" && ch.telegram) {
    body.telegram = { botToken: "", chatId: ch.telegram.chatId }; // blank token → server keeps the saved (redacted) value
  } else {
    body.webhookUrl = ""; // blank → server keeps the saved (redacted) URL
  }
  return body;
}

// Turn the chats the war-room bot is bound to into what the Chat ID box shows: the first as a
// pre-filled value, all of them as pickable options labelled with the case each is bound to. The
// label carries the case because a bare chat id is unrecognisable — "12345678" tells you nothing,
// "12345678 — bound to demo" tells you which conversation it is.
function ntfChatPrefill(chats) {
  const list = Array.isArray(chats) ? chats.filter((c) => c && c.chatId) : [];
  return {
    value: list.length ? String(list[0].chatId) : "",
    options: list.map((c) => ({
      value: String(c.chatId),
      label: c.caseId ? `${c.chatId} — bound to ${c.caseId}` : String(c.chatId),
    })),
  };
}

function ntfEventsSummary(ev) {
  const on = [];
  if (ev.critical_finding) on.push("findings");
  if (ev.playbook_update) on.push("playbook");
  if (ev.milestone) on.push("milestones");
  if (ev.mention) on.push("mentions");
  if (ev.import) on.push("imports");
  return on.length ? on.join(", ") : "nothing";
}

// Published for the inline script and the other helper modules. EVERY function this file
// defines is listed: a helper that stays private here but is still called by name from
// dashboard.html is a ReferenceError, which is the mistake #414 shipped and then fixed.
window.DfirValues = {
  _workflowInitials,
  pbLocalStats,
  ticketLabel,
  uploadExtOf,
  looksLikeBinaryImportName,
  undecodedBinaryImportHint,
  toolForExt,
  suggestToolForExt,
  toolsForExt,
  sigmaNotGradedHint,
  sigmaHinted,
  superRepeatGroups,
  superGroupedHtml,
  etaLeftText,
  etaText,
  jobMenuView,
  jobBarPercent,
  jobTime,
  jobWhen,
  lastSynthesisLine,
  updateJobRow,
  deepPassResultKey,
  swCanvasXY,
  eventDeepLink,
  rvStatusLabel,
  analysisRunLabel,
  fileToBase64,
  paletteVisible,
  paletteSectionKeywords,
  isSectionDataOpen,
  stabHidden,
  wizFieldId,
  veloTimeScopeBody,
  veloTimeScopeIncomplete,
  ntfChannelToBody,
  ntfChatPrefill,
  ntfEventsSummary,
  setHtmlKeepingOpen,
};
