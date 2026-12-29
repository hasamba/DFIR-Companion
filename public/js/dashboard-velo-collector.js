// Fleet Collection → a bundle card's "Create collector" (#3336): build an offline Velociraptor
// collector from the bundle, for an endpoint the server cannot reach. The server builds it
// (Server.Utils.CreateCollector) and keeps it; the companion records its size and SHA-256 and
// re-reads + re-verifies it on every download.
//
// THE AUTO PASSWORD IS SHOWN ONCE. The build request's reply is the only place it appears; it is
// written into a read-only field with a Copy button and never stored by the page. A reload shows
// that it is saved in the case instead — the import of the returned zip reads it server-side.

const VELO_COLLECTOR_POLL_MS = 3000;
const veloCollectorPolls = new Map(); // buildId → timer

// The status line of one build, in the analyst's words. Pure — tested on its own.
function veloCollectorStatusText(b) {
  if (!b) return "";
  if (b.state === "building" && b.finalizing) return "Checking the collector…"; // #3357
  if (b.state === "building") return "Building on the Velociraptor server…";
  if (b.state === "ready" && b.manual)
    return "Copied as VQL: built on the Velociraptor server by hand · download it there (Server Artifacts → Uploaded Files)";
  if (b.state === "ready") {
    const mb = b.size ? ` (${(b.size / 1048576).toFixed(1)} MB)` : "";
    const pkg = b.kind === "package" ? " · Generic collector: run it with the Velociraptor program" : ""; // #3377
    return `Ready: ${b.fileName || "collector"}${mb} · SHA-256 ${b.sha256 || "?"}${pkg}`;
  }
  if (b.state === "cancelled") return "Cancelled";
  return `Failed: ${b.error || "no reason given"}`;
}

// What an offline run of this bundle cannot do, said before the analyst builds (pure).
function veloCollectorNotesText(opts) {
  const out = [];
  const f = (opts && opts.filtersNotApplied) || [];
  if (f.length)
    out.push(
      `Hunt filters are not applied by an offline collector (${f.length} artifact${f.length === 1 ? "" : "s"}: ${f.join(", ")}) — the collection holds every row.`,
    );
  const n = (opts && (opts.osExcludedCount ?? (opts.osExcludedArtifacts || []).length)) || 0;
  if (n) out.push(`${n} ${n === 1 ? "artifact for another OS is" : "artifacts for another OS are"} left out of this collector.`);
  return out;
}

function veloCollectorForm(id) {
  return document.querySelector(`.velo-collector-form[data-id="${CSS.escape(id)}"]`);
}

function veloCollectorUrl(caseId, rest) {
  return `/cases/${encodeURIComponent(caseId)}/velociraptor/${rest}`;
}

// Each open of a form gets a token, so an answer to an earlier open can never overwrite a newer one (#3376).
const veloCollectorOpenSeq = new Map(); // bundle id → latest open token

async function toggleVeloCollectorForm(id) {
  const form = veloCollectorForm(id);
  const caseId = veloCaseId();
  if (!form) return;
  const token = (veloCollectorOpenSeq.get(id) || 0) + 1;
  veloCollectorOpenSeq.set(id, token);
  if (form.style.display === "block") {
    form.style.display = "none";
    return;
  }
  form.style.display = "block";
  form.textContent = "Contacting the Velociraptor server…"; // a slow, unreachable host is not "nothing happening"
  const opts = await veloFetchCollectorOptions(caseId, id);
  if (veloCollectorOpenSeq.get(id) !== token || form.style.display !== "block") return;
  form.innerHTML = veloCollectorFormHtml(opts) + `<div class="velo-col-history" data-safe-style="margin-top:6px"></div>`;
  veloLoadCollectorHistory(caseId, id, form.querySelector(".velo-col-history"));
  if (opts.blocked || opts.serverError || !opts.arches.length) return;
  const ts = form.querySelector(".velo-timescope");
  const custom = form.querySelector(".velo-ts-custom");
  ts.onchange = () => (custom.style.display = ts.value === "custom" ? "inline-flex" : "none");
  const mode = form.querySelector(".velo-col-pwmode");
  const pwbox = form.querySelector(".velo-col-pwbox");
  mode.onchange = () => (pwbox.style.display = mode.value === "analyst" ? "inline-flex" : "none");
  form.querySelector(".velo-col-go").onclick = () => veloCollectorBuild(id, form);
}

// The options answer, or a { blocked } stand-in for every way it can fail — a rejected fetch, a
// non-2xx, a body that is not JSON — so the form always ends in a visible warning (#3376).
async function veloFetchCollectorOptions(caseId, id) {
  let r;
  try {
    r = await fetch(veloCollectorUrl(caseId, `bundles/${encodeURIComponent(id)}/collector-options`));
  } catch (e) {
    return { arches: [], blocked: `Could not load the collector options: ${(e && e.message) || "request failed"}` };
  }
  const j = await r.json().catch(() => null);
  if (!r.ok || !j || typeof j !== "object")
    return { arches: [], blocked: (j && j.error) || `Could not load the collector options (HTTP ${r.status})` };
  return { ...j, arches: Array.isArray(j.arches) ? j.arches : [] };
}

function veloCollectorWarningHtml(text) {
  return `<div class="velo-col-warn" role="alert" data-safe-style="font-size:12px;color:var(--warning,#d97706)">${esc(text)}</div>`;
}

function veloCollectorFormHtml(opts) {
  if (opts.blocked || opts.serverError) return veloCollectorWarningHtml(opts.blocked || opts.serverError);
  if (!opts.arches.length) return veloCollectorWarningHtml("The server offers no CPU type for this OS");
  const archOpts = opts.arches
    .map((a, i) => `<option value="${escAttr(a.arch)}"${i === 0 ? " selected" : ""}>${esc(opts.osLabel)} ${esc(a.label)}</option>`)
    .join("");
  const pw = veloCollectorPasswordHtml(opts.encryption);
  const notes = veloCollectorNotesText(opts)
    .map((t) => `<div data-safe-style="font-size:11px;color:var(--text-dim);margin-top:4px">${esc(t)}</div>`)
    .join("");
  return `
    <div data-safe-style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <select class="velo-col-arch" title="The CPU type of the endpoint the collector will run on">${archOpts}</select>
      <select class="velo-timescope" title="Collect only data from this window, through each artifact's own date parameters">
        <option value="">All time</option><option value="24h">last 24 hours</option><option value="7d">last 7 days</option>
        <option value="30d">last 30 days</option><option value="90d">last 90 days</option><option value="custom">custom range…</option>
      </select>
      <span class="velo-ts-custom" data-safe-style="display:none;gap:4px;align-items:center">
        <input type="datetime-local" class="velo-ts-start" title="Collect from (UTC)" data-safe-style="padding:4px" />
        <span data-safe-style="color:var(--text-dim)">–</span>
        <input type="datetime-local" class="velo-ts-end" title="Collect until (UTC)" data-safe-style="padding:4px" />
      </span>
      ${pw}
      <button class="velo-col-go">Build</button>
      <span class="velo-col-msg" data-safe-style="font-size:12px;color:var(--text-muted)"></span>
    </div>${notes}
    <div class="velo-col-build" data-safe-style="margin-top:6px"></div>`;
}

// The form's Password choice (#3378): preselected from the bundle's mode, sent per build. The
// typed-twice fields are always rendered and only shown for "My own password".
const VELO_COLLECTOR_PW_MODES = [
  ["auto", "Random password (shown once)"],
  ["analyst", "My own password (typed twice)"],
  ["none", "No password"],
];

function veloCollectorPasswordHtml(mode) {
  const cur = VELO_COLLECTOR_PW_MODES.some(([m]) => m === mode) ? mode : "auto";
  const options = VELO_COLLECTOR_PW_MODES.map(
    ([m, label]) => `<option value="${m}"${m === cur ? " selected" : ""}>${esc(label)}</option>`,
  ).join("");
  return `<select class="velo-col-pwmode" title="Password for the collection the collector writes (this build only; the bundle's setting is the default)">${options}</select>
      <span class="velo-col-pwbox" data-safe-style="display:${cur === "analyst" ? "inline-flex" : "none"};gap:4px">
        <input type="password" class="velo-col-pw" autocomplete="new-password" placeholder="password" data-safe-style="padding:4px;width:120px" />
        <input type="password" class="velo-col-pw2" autocomplete="new-password" placeholder="again" data-safe-style="padding:4px;width:120px" />
      </span>`;
}

// The Build request body, or the reason it cannot be sent yet (pure over the form's fields).
function veloCollectorBuildBody(form) {
  if (veloTimeScopeIncomplete(form)) return { error: "⚠ enter a start date for the custom range" };
  const mode = form.querySelector(".velo-col-pwmode");
  const body = {
    arch: form.querySelector(".velo-col-arch").value,
    timeScope: veloTimeScopeBody(form),
    encryption: mode ? mode.value : undefined,
  };
  if (body.encryption === "analyst") {
    const a = form.querySelector(".velo-col-pw").value;
    if (!a) return { error: "enter the collector's password" };
    if (a !== form.querySelector(".velo-col-pw2").value) return { error: "the passwords do not match" };
    body.password = a;
  }
  return { body };
}

function veloCollectorBuild(id, form) {
  const caseId = veloCaseId();
  const msg = form.querySelector(".velo-col-msg");
  const { body, error } = veloCollectorBuildBody(form);
  if (error) return void (msg.textContent = error);
  const go = form.querySelector(".velo-col-go");
  go.disabled = true;
  msg.textContent = "asking the server to build…";
  fetch(veloCollectorUrl(caseId, `bundles/${encodeURIComponent(id)}/collector`), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  })
    .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
    .then(({ ok, j }) => {
      if (!ok || j.error) return void (msg.textContent = "error: " + (j.error || "failed"));
      msg.textContent = "";
      const box = form.querySelector(".velo-col-build");
      box.innerHTML = veloCollectorBuildHtml(j.buildId, Boolean(j.password), body.encryption);
      if (j.password) box.querySelector(".velo-col-secret").value = j.password; // shown once, never stored
      veloWireCollectorBuild(caseId, j.buildId, box);
    })
    .catch((e) => (msg.textContent = "error: " + e.message))
    .finally(() => {
      go.disabled = false;
      if (body.password) body.password = "";
    });
}

// What the Copy button says after it runs (pure, #3359). A page cannot take the password back out
// of the OS clipboard history, and a timed overwrite only adds another history entry — so say so.
function veloCollectorCopiedText(ok) {
  if (!ok) return "Could not copy — select the password and copy it by hand.";
  return "Copied. Your clipboard history (Win+V) and its cloud sync can keep it — clear it there (Win+V → Clear all) when done.";
}

// What the card says about the collection password, by mode (#3384 follow-up). Only a random password is
// saved in the case, and both imports (Import button, drop folder) try it on their own.
const VELO_PW_SAVED_NOTE =
  "Saved in this case: DFIR Companion uses it automatically when you import the collection zip. Copy it only if you will open the zip outside DFIR Companion.";
const VELO_PW_SAVED_LATER = "Password saved in this case: DFIR Companion uses it automatically when you import the collection zip.";
const VELO_PW_OWN_NOTE = "Your own password is not saved: keep it yourself, you'll be asked for it when you import the collection zip.";

function veloCollectorBuildHtml(buildId, hasPassword, encryption) {
  const dim = (text) => `<div data-safe-style="font-size:12px;color:var(--text-dim)">${text}</div>`;
  const pwRow = hasPassword
    ? `<div data-safe-style="font-size:12px;margin-top:4px">Password (shown once): <input type="text" readonly class="velo-col-secret" data-safe-style="padding:3px;width:220px;font-family:var(--font-code)" /> <button class="velo-col-copy">Copy</button> <span class="velo-col-copied" data-safe-style="color:var(--warning,#d97706)"></span></div>${dim(VELO_PW_SAVED_NOTE)}`
    : encryption === "auto"
      ? dim(VELO_PW_SAVED_LATER)
      : encryption === "analyst"
        ? dim(VELO_PW_OWN_NOTE)
        : "";
  return `<div class="velo-col-status" data-build="${escAttr(buildId)}" data-safe-style="font-size:12px">Building on the Velociraptor server…</div>
    ${pwRow}
    <div data-safe-style="display:flex;gap:6px;margin-top:4px">
      <button class="velo-col-cancel">Cancel</button>
      <a class="velo-col-dl" data-safe-style="display:none" download>Download</a>
      <a class="velo-col-dl2" data-safe-style="display:none" download>Download</a>
    </div>
    <div class="velo-col-run" data-safe-style="display:none;margin-top:4px;font-size:12px"></div>`;
}

// This bundle's earlier builds in the case (newest first, at most VELO_COLLECTOR_HISTORY), so a reload
// or a re-rendered list never loses a running build's Cancel or a ready build's Download. The password
// is not among them: it was shown once, in the build's own reply.
const VELO_COLLECTOR_HISTORY = 3;

// A failed or cancelled build OLDER than a ready one is dropped (#3384): next to the newer build it read as
// that build's failure. A failure newer than every ready build stays — it is the latest attempt.
function veloCollectorHistoryFor(builds, bundleId) {
  const mine = (Array.isArray(builds) ? builds : []).filter((b) => b && b.bundleId === bundleId);
  let readySeen = false;
  const kept = mine.filter((b) => {
    const superseded = readySeen && (b.state === "failed" || b.state === "cancelled");
    if (b.state === "ready") readySeen = true;
    return !superseded;
  });
  return kept.slice(0, VELO_COLLECTOR_HISTORY);
}

// When a listed build was made, in local time (#3384): "Built today 11:36", "Built yesterday 09:05",
// or "Built 2026-11-30 23:01". Empty when the record has no usable time. Pure — tested on its own.
function veloCollectorWhenText(b, now = new Date()) {
  const t = new Date(b && b.createdAt);
  if (!b || !b.createdAt || Number.isNaN(t.getTime())) return "";
  const p2 = (n) => String(n).padStart(2, "0");
  const hm = `${p2(t.getHours())}:${p2(t.getMinutes())}`;
  const day = (d) => `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (day(t) === day(now)) return `Built today ${hm}`;
  if (day(t) === day(yesterday)) return `Built yesterday ${hm}`;
  return `Built ${day(t)} ${hm}`;
}

function veloLoadCollectorHistory(caseId, bundleId, el) {
  if (!el) return;
  fetch(veloCollectorUrl(caseId, "collector-builds"))
    .then((r) => (r.ok ? r.json() : []))
    .then((all) => {
      for (const b of veloCollectorHistoryFor(all, bundleId)) {
        const box = document.createElement("div");
        box.className = "velo-col-past";
        // A dead build's password is gone; a live one's mode is the build's own (#3378), not the bundle's.
        const live = b.state === "ready" || b.state === "building";
        box.innerHTML = veloCollectorBuildHtml(b.buildId, false, live ? b.encryption || "none" : "none");
        const when = veloCollectorWhenText(b);
        if (when) {
          const line = document.createElement("div");
          line.style.fontSize = "11px";
          line.style.color = "var(--text-dim)";
          line.style.marginTop = "6px";
          line.textContent = when;
          box.prepend(line);
        }
        el.appendChild(box);
        const url = veloCollectorUrl(caseId, `collector-builds/${encodeURIComponent(b.buildId)}`);
        veloShowCollectorBuild(box, b, url);
        veloWireCollectorBuild(caseId, b.buildId, box, b.state === "building");
      }
    })
    .catch(() => {}); // the list is a convenience; the build form works without it
}

function veloWireCollectorBuild(caseId, buildId, box, startPolling = true) {
  const copy = box.querySelector(".velo-col-copy");
  if (copy) copy.onclick = () => veloCollectorCopy(box);
  const url = veloCollectorUrl(caseId, `collector-builds/${encodeURIComponent(buildId)}`);
  box.querySelector(".velo-col-cancel").onclick = () =>
    fetch(url, { method: "DELETE" })
      .then((r) => r.json())
      .then((b) => veloShowCollectorBuild(box, b, url));
  const pollOnce = () =>
    fetch(url)
      .then((r) => r.json())
      .then((b) => {
        veloShowCollectorBuild(box, b, url);
        if (b.state === "building" && box.isConnected)
          veloCollectorPolls.set(buildId, setTimeout(pollOnce, VELO_COLLECTOR_POLL_MS));
        else veloCollectorPolls.delete(buildId);
      })
      .catch(() => veloCollectorPolls.set(buildId, setTimeout(pollOnce, VELO_COLLECTOR_POLL_MS)));
  if (startPolling) veloCollectorPolls.set(buildId, setTimeout(pollOnce, VELO_COLLECTOR_POLL_MS));
}

function veloCollectorCopy(box) {
  const note = box.querySelector(".velo-col-copied");
  const say = (ok) => note && (note.textContent = veloCollectorCopiedText(ok));
  if (!navigator.clipboard) return say(false);
  navigator.clipboard.writeText(box.querySelector(".velo-col-secret").value).then(
    () => say(true),
    () => say(false),
  );
}

// A ready Generic package's run block (#3377): why it is a package, the exact command with the
// downloaded file names, and the admin/sudo note. Pure; every server-supplied string is escaped.
function veloCollectorRunHtml(b) {
  const run = b && b.run;
  if (!run || !run.command) return "";
  const why = b.fallbackReason
    ? `<div data-safe-style="color:var(--text-dim)">This bundle was too large for a one-file collector, so Velociraptor's Generic collector was built: a package plus the Velociraptor program that runs it.</div>`
    : "";
  return `${why}<div>Run on the endpoint:</div>
    <code data-safe-style="display:block;padding:4px 6px;margin:2px 0;font-family:var(--font-code);background:var(--bg-secondary);user-select:all;white-space:pre-wrap;word-break:break-all">${esc(run.command)}</code>
    <div data-safe-style="color:var(--text-dim)">${esc(run.note || "")}</div>`;
}

function veloShowCollectorBuild(box, b, url) {
  box.querySelector(".velo-col-status").textContent = b.error && !b.state ? "error: " + b.error : veloCollectorStatusText(b);
  // A build being checked can no longer be cancelled (the server answers 409), so no Cancel (#3357).
  box.querySelector(".velo-col-cancel").style.display = b.state === "building" && !b.finalizing ? "" : "none";
  const dl = box.querySelector(".velo-col-dl");
  if (b.state === "ready" && !b.manual) { // a Copy as VQL build was never on this machine
    dl.href = url + "/download";
    dl.textContent = `Download ${b.fileName || "collector"}`;
    dl.style.display = "";
  }
  // A Generic package also offers the Velociraptor program, and says how to run the two (#3377).
  const dl2 = box.querySelector(".velo-col-dl2");
  const program = b.state === "ready" && !b.manual && b.program && b.program.fileName;
  if (dl2) {
    if (program) {
      dl2.href = url + "/program";
      dl2.textContent = `Download ${program}`;
    }
    dl2.style.display = program ? "" : "none";
  }
  const run = box.querySelector(".velo-col-run");
  if (run) {
    const html = b.state === "ready" ? veloCollectorRunHtml(b) : "";
    run.innerHTML = html;
    run.style.display = html ? "" : "none";
  }
}

window.veloCollectorStatusText = veloCollectorStatusText;
window.veloCollectorWhenText = veloCollectorWhenText;
window.veloCollectorNotesText = veloCollectorNotesText;
window.toggleVeloCollectorForm = toggleVeloCollectorForm;
