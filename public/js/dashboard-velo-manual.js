// Fleet Collection → a bundle card's "Copy as VQL": the bundle's hunt or offline collector as a
// program to paste into a Velociraptor notebook, for when DFIR Companion cannot reach the server.
//
// NEEDS A CASE, NOT A SERVER. Run and Create collector need the Velociraptor API; this does not —
// that is the point of it. A case is still needed: the returned zip is imported into one, and an
// offline collector's random password is saved in it. The random password is shown once.

// Each open of a form gets a token, so a late answer never overwrites a newer form.
const veloManualOpenSeq = new Map(); // bundle id → latest open token

// Why Copy as VQL cannot open, or "" (pure). Only a case is needed.
function veloManualBlockedReason(caseId) {
  return caseId ? "" : "Connect to a case first — the results are imported into one";
}

function veloManualForm(id) {
  return document.querySelector(`.velo-manual-form[data-id="${CSS.escape(id)}"]`);
}

function veloManualUrl(caseId, id, rest) {
  return `/cases/${encodeURIComponent(caseId)}/velociraptor/bundles/${encodeURIComponent(id)}/${rest}`;
}

const VELO_MANUAL_TIMESCOPE = `
      <select class="velo-timescope" title="Collect only data from this window. Without the server it reaches only artifacts whose date parameters are saved on the bundle.">
        <option value="">All time</option><option value="24h">last 24 hours</option><option value="7d">last 7 days</option>
        <option value="30d">last 30 days</option><option value="90d">last 90 days</option><option value="custom">custom range…</option>
      </select>
      <span class="velo-ts-custom" data-safe-style="display:none;gap:4px;align-items:center">
        <input type="datetime-local" class="velo-ts-start" title="Collect from (UTC)" data-safe-style="padding:4px" />
        <span data-safe-style="color:var(--text-dim)">–</span>
        <input type="datetime-local" class="velo-ts-end" title="Collect until (UTC)" data-safe-style="padding:4px" />
      </span>`;

// The hunt half of the form (pure over the bundle).
function veloManualHuntHtml(bundle) {
  const defExpiry = (bundle && bundle.expirySeconds) || 3600;
  const expiry = [
    [3600, "1 hour"],
    [86400, "1 day"],
    [604800, "1 week"],
  ]
    .map(([v, l]) => `<option value="${v}"${v === defExpiry ? " selected" : ""}>expires: ${l}</option>`)
    .join("");
  return `<div class="velo-man-hunt" data-safe-style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <select class="velo-expiry" title="How long the hunt keeps scheduling on clients that check in later">${expiry}</select>
      <select class="velo-cpu" title="CPU Limit Percent for this hunt on each endpoint">${veloCpuOptionsHtml(bundle && bundle.cpuLimitPercent)}</select>
      ${veloRunOsControl(bundle || {})}
      <input type="text" class="velo-man-inc" placeholder="include labels (comma-separated)" title="Only clients with these Velociraptor labels" data-safe-style="padding:4px;width:200px" />
      <input type="text" class="velo-man-exc" placeholder="exclude labels" title="Skip clients with these Velociraptor labels" data-safe-style="padding:4px;width:140px" />
    </div>`;
}

// The collector half of the form (pure over the options answer).
function veloManualCollectorHtml(opts) {
  if (!opts || !opts.os)
    return `<div class="velo-man-col" data-safe-style="font-size:12px;color:var(--warning,#d97706)">Set this bundle's OS in Settings → Velociraptor to make an offline collector.</div>`;
  const arches = (opts.arches || [])
    .map((a, i) => `<option value="${escAttr(a.arch)}"${i === 0 ? " selected" : ""}>${esc(opts.osLabel)} ${esc(a.label)}</option>`)
    .join("");
  const mac = opts.os === "macos";
  return `<div class="velo-man-col" data-safe-style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <select class="velo-col-arch" title="The CPU type of the endpoint the collector will run on">${arches}</select>
      <label data-safe-style="font-size:12px" title="A package plus the stock Velociraptor program. Needed for large bundles (the server refuses a one-file collector over about 80 KB of artifacts) and always used on macOS."><input type="checkbox" class="velo-man-generic"${mac ? " checked disabled" : ""} /> Generic collector</label>
      ${veloCollectorPasswordHtml(opts.encryption)}
    </div>
    <div class="velo-man-colnote" data-safe-style="font-size:11px;color:var(--text-dim);margin-top:4px">Each Make VQL adds a collector record to this case (with its random password, so the returned zip opens on import). A case keeps its newest 50 collector records: make the VQL once per collector you will really build.</div>`;
}

function veloManualFormHtml(bundle, opts) {
  return `
    <div data-safe-style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
      <select class="velo-man-kind" title="What the pasted program starts on the Velociraptor server">
        <option value="hunt">Hunt (paste into a notebook, download the results)</option>
        <option value="collector">Offline collector (paste into a notebook, download the collector)</option>
      </select>
      ${VELO_MANUAL_TIMESCOPE}
    </div>
    ${veloManualHuntHtml(bundle)}
    <div class="velo-man-colwrap" data-safe-style="display:none">${veloManualCollectorHtml(opts)}</div>
    <div data-safe-style="display:flex;gap:8px;align-items:center;margin-top:6px">
      <button class="velo-man-go">Make VQL</button>
      <span class="velo-man-msg" data-safe-style="font-size:12px;color:var(--text-muted)"></span>
    </div>
    <div class="velo-man-out" data-safe-style="margin-top:6px"></div>`;
}

const veloManualLabels = (form, cls) => {
  const el = form.querySelector(cls);
  return el ? el.value : "";
};

// The request body, or the reason it cannot be sent yet (pure over the form's fields).
function veloManualBody(form) {
  if (veloTimeScopeIncomplete(form)) return { error: "⚠ enter a start date for the custom range" };
  const kind = form.querySelector(".velo-man-kind").value;
  const body = { kind, timeScope: veloTimeScopeBody(form) };
  if (kind === "hunt") {
    const os = form.querySelector(".velo-os");
    return {
      body: {
        ...body,
        expirySeconds: Number(form.querySelector(".velo-expiry").value),
        cpuLimitPercent: veloRunCpuLimit(form),
        ...(os ? { os: os.value } : {}),
        includeLabels: veloManualLabels(form, ".velo-man-inc"),
        excludeLabels: veloManualLabels(form, ".velo-man-exc"),
      },
    };
  }
  const arch = form.querySelector(".velo-col-arch");
  if (!arch) return { error: "Set this bundle's OS in Settings → Velociraptor first" };
  const mode = form.querySelector(".velo-col-pwmode");
  const col = {
    ...body,
    arch: arch.value,
    generic: form.querySelector(".velo-man-generic").checked,
    encryption: mode ? mode.value : undefined,
  };
  if (col.encryption === "analyst") {
    const a = form.querySelector(".velo-col-pw").value;
    if (!a) return { error: "enter the collector's password" };
    if (a !== form.querySelector(".velo-col-pw2").value) return { error: "the passwords do not match" };
    col.password = a;
  }
  return { body: col };
}

// The answer: steps, notes, the program with Copy, and the random password once (pure, escaped).
function veloManualAnswerHtml(j) {
  const steps = (j.steps || []).map((s) => `<li>${esc(s)}</li>`).join("");
  const notes = (j.notes || [])
    .map((n) => `<div data-safe-style="font-size:11px;color:var(--warning,#d97706);margin-top:2px">⚠ ${esc(n)}</div>`)
    .join("");
  const pw = j.password
    ? `<div data-safe-style="font-size:12px;margin-top:4px">Collection password (shown once): <input type="text" readonly class="velo-man-secret" data-safe-style="padding:3px;width:220px;font-family:var(--font-code)" /></div>
       <div data-safe-style="font-size:12px;color:var(--text-dim)">${esc(VELO_PW_SAVED_NOTE)}</div>`
    : "";
  return `<ol data-safe-style="font-size:12px;margin:4px 0 4px 18px;padding:0">${steps}</ol>${notes}${pw}
    <textarea readonly class="velo-man-vql" spellcheck="false" data-safe-style="width:100%;min-height:160px;margin-top:6px;font-family:var(--font-code);font-size:11px"></textarea>
    <div data-safe-style="display:flex;gap:6px;align-items:center"><button class="velo-man-copy">Copy VQL</button><span class="velo-man-copied" data-safe-style="font-size:12px;color:var(--text-muted)"></span></div>`;
}

async function toggleVeloManualForm(id) {
  const form = veloManualForm(id);
  const bundle = veloBundlesList().find((b) => b.id === id);
  const caseId = veloCaseId();
  if (!form || !bundle) return;
  const token = (veloManualOpenSeq.get(id) || 0) + 1;
  veloManualOpenSeq.set(id, token);
  if (form.style.display === "block") return void (form.style.display = "none");
  form.style.display = "block";
  form.textContent = "Loading…";
  const r = await fetch(veloManualUrl(caseId, id, "manual-vql-options")).catch(() => null);
  const opts = r && r.ok ? await r.json().catch(() => ({})) : {};
  if (veloManualOpenSeq.get(id) !== token || form.style.display !== "block") return;
  form.innerHTML = veloManualFormHtml(bundle, opts);
  const kind = form.querySelector(".velo-man-kind");
  kind.onchange = () => {
    form.querySelector(".velo-man-hunt").style.display = kind.value === "hunt" ? "flex" : "none";
    form.querySelector(".velo-man-colwrap").style.display = kind.value === "collector" ? "block" : "none";
    form.querySelector(".velo-man-out").innerHTML = "";
  };
  const ts = form.querySelector(".velo-timescope");
  ts.onchange = () => (form.querySelector(".velo-ts-custom").style.display = ts.value === "custom" ? "inline-flex" : "none");
  const mode = form.querySelector(".velo-col-pwmode");
  const pwbox = form.querySelector(".velo-col-pwbox");
  if (mode && pwbox) mode.onchange = () => (pwbox.style.display = mode.value === "analyst" ? "inline-flex" : "none");
  form.querySelector(".velo-man-go").onclick = () => veloManualMake(id, form);
}

function veloManualMake(id, form) {
  const msg = form.querySelector(".velo-man-msg");
  const { body, error } = veloManualBody(form);
  if (error) return void (msg.textContent = error);
  const go = form.querySelector(".velo-man-go");
  go.disabled = true;
  msg.textContent = "";
  fetch(veloManualUrl(veloCaseId(), id, "manual-vql"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  })
    .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
    .then(({ ok, j }) => {
      if (!ok || j.error) return void (msg.textContent = "error: " + (j.error || "failed"));
      const out = form.querySelector(".velo-man-out");
      out.innerHTML = veloManualAnswerHtml(j);
      out.querySelector(".velo-man-vql").value = j.vql; // a value, never markup
      if (j.password) out.querySelector(".velo-man-secret").value = j.password; // shown once, never stored
      out.querySelector(".velo-man-copy").onclick = () => veloManualCopy(out);
    })
    .catch((e) => (msg.textContent = "error: " + e.message))
    .finally(() => {
      go.disabled = false;
      if (body.password) body.password = "";
    });
}

function veloManualCopy(out) {
  const note = out.querySelector(".velo-man-copied");
  const say = (t) => note && (note.textContent = t);
  if (!navigator.clipboard) return say("Could not copy — select the text and copy it by hand.");
  navigator.clipboard.writeText(out.querySelector(".velo-man-vql").value).then(
    () => say("Copied."),
    () => say("Could not copy — select the text and copy it by hand."),
  );
}

window.toggleVeloManualForm = toggleVeloManualForm;
window.veloManualBlockedReason = veloManualBlockedReason;
