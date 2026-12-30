// Unusual Sign-ins (#4386): people whose successful sign-ins came from a new country or network, or
// too far apart for the time between them. GET /cases/:id/sign-in-leads. Leads, not findings: nothing
// is written unless the analyst presses "Add to timeline", which adds one Low manual event.
// Every value here comes from the evidence: esc / escAttr only.
//
// NOT AN ES MODULE: a classic script, like its neighbours.
(function () {
  "use strict";

  let slReport = null; // the last answer
  let slCase = null;
  let slSeq = 0; // only the newest load may paint
  let slTimer = null;
  const slAdded = new Set(); // leads already added to the timeline on this page

  const slOnScreen = (caseId) => {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  };
  const PROVIDER = {
    entra: "Entra sign-in log", "m365-ual": "Microsoft 365 audit log", mde: "Defender hunting",
    okta: "Okta", gws: "Google Workspace", aws: "AWS CloudTrail",
  };
  const slWhen = (iso) => String(iso).replace("T", " ").replace(/(\.000)?Z$/, " UTC");
  const slPlural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const historyText = (h) =>
    `Earlier history: ${slPlural(h.signIns, "successful sign-in")} over ` +
    `${h.days ? slPlural(h.days, "day") : "less than 1 day"}.`;
  const gapText = (m) => (m < 120 ? slPlural(m, "minute") : `${Math.round(m / 60)} hours`);
  const leadKey = (l) => `${slCase}|${l.kind}|${l.account}|${l.current.time}|${l.current.ip}`;

  function placeText(s) {
    const place = [s.city, s.country].filter(Boolean).join(", ");
    if (!place) return "no place recorded";
    return `${place} (${s.placeFrom === "geoip" ? "from a GeoIP lookup" : "from the log"})`;
  }

  function sideHtml(title, s) {
    if (!s) return "";
    const line = (label, value) => (value ? `<div><span class="ev-sub">${label}</span> ${esc(value)}</div>` : "");
    return `<div data-safe-style="min-width:220px;flex:1"><strong>${esc(title)}</strong>` +
      line("Time", slWhen(s.time)) +
      line("Address", s.ip || "not recorded") +
      line("Place", placeText(s)) +
      line("Network", [s.asn, s.asOrg].filter(Boolean).join(" ")) +
      line("Named location", s.namedLocation ? `${s.namedLocation}${s.trusted ? " (trusted)" : ""}` : "") +
      line("Application", s.app) +
      line("Source", PROVIDER[s.provider] || s.provider) +
      line("Kind", s.interactive === false ? "background (non-interactive)" : "") +
      `</div>`;
  }

  function leadHtml(l, index) {
    const done = slAdded.has(leadKey(l));
    return `<li data-safe-style="margin:0 0 10px">` +
      l.reasons.map((r) => `<div><strong>${esc(r)}</strong></div>`).join("") +
      `<div class="ev-sub">${esc(historyText(l.history))}` +
      `${l.gapMinutes !== undefined ? ` Time between: ${esc(gapText(l.gapMinutes))}.` : ""}` +
      `${l.repeats > 1 ? ` Seen ${esc(l.repeats)} times.` : ""}</div>` +
      `<div data-safe-style="display:flex;gap:16px;flex-wrap:wrap;margin:4px 0">` +
      sideHtml("Earlier sign-in", l.previous) + sideHtml("This sign-in", l.current) + `</div>` +
      `<button type="button" data-signin-lead="${escAttr(index)}"${done ? " disabled" : ""}>` +
      `${done ? "Added to timeline" : "Add to timeline"}</button></li>`;
  }

  function emptyText(r) {
    if (!r.signIns)
      return "No successful sign-ins recorded. For a case imported before this version, import the sign-in logs again.";
    if (r.peopleWithShortHistory >= r.people)
      return "Not enough history to call a country or network new, and no sign-ins too far apart.";
    return "No unusual sign-ins.";
  }

  function slNotes(r) {
    const list = [`${slPlural(r.signIns, "successful sign-in")} of ${slPlural(r.people, "person")} checked.`];
    if (r.peopleWithShortHistory)
      list.push(`${r.peopleWithShortHistory} with too little history to call anything new.`);
    if (r.hiddenTrusted) list.push(`${r.hiddenTrusted} hidden because of a trusted named location.`);
    if (r.withoutCountry) list.push(`${r.withoutCountry} with no country.`);
    if (r.omitted) list.push(`${r.omitted} older leads not shown.`);
    if (r.cappedPeople) list.push(`${r.cappedPeople} with too many networks to track: no further new-network leads.`);
    if (r.notChecked) list.push(`The newest ${r.notChecked} sign-ins were not checked.`);
    return list.join(" ");
  }

  function renderSigninLeads() {
    const el = document.getElementById("signinLeads");
    if (!el || !slReport) return;
    const people = new Map();
    slReport.leads.forEach((l, i) => {
      const list = people.get(l.account) || [];
      list.push(leadHtml(l, i));
      people.set(l.account, list);
    });
    const groups = [...people]
      .map(([account, list]) => `<h3 class="asset-subhead">${esc(account)}</h3><ul data-safe-style="padding-left:18px">${list.join("")}</ul>`)
      .join("");
    el.innerHTML =
      (groups || `<div class="ev-sub">${esc(emptyText(slReport))}</div>`) +
      `<div class="ev-sub" data-safe-style="margin-top:6px">${esc(slNotes(slReport))}</div>` +
      `<div class="ev-sub">These are leads, not findings. VPNs, mobile networks, cloud proxies and wrong address locations cause false alarms. ` +
      `Not read: generic SIEM or Elastic exports, Velociraptor and endpoint logons, ECAR records.</div>`;
    el.onclick = onSigninLeadClick;
  }

  function onSigninLeadClick(event) {
    const button = event.target && event.target.closest && event.target.closest("[data-signin-lead]");
    if (!button || !slReport || !slOnScreen(slCase)) return;
    const lead = slReport.leads[Number(button.getAttribute("data-signin-lead"))];
    if (!lead || slAdded.has(leadKey(lead))) return;
    addLead(lead, button);
  }

  function addLead(lead, button) {
    const key = leadKey(lead);
    const from = lead.previous ? ` Earlier sign-in ${slWhen(lead.previous.time)} from ${lead.previous.ip || "no address"}.` : "";
    const body = {
      timestamp: lead.current.time,
      description:
        `Unusual sign-in (lead, not a finding): ${lead.account}. ${lead.reasons.join(" ")} ` +
        `This sign-in from ${lead.current.ip || "no address"}.${from} ${historyText(lead.history)}`,
      severity: "Low",
      asset: lead.account,
    };
    slAdded.add(key);
    button.disabled = true;
    button.textContent = "Adding…";
    const failed = (why) => {
      slAdded.delete(key);
      button.disabled = false;
      button.textContent = `Not added: ${why}. Try again`;
    };
    fetch(`/cases/${encodeURIComponent(slCase)}/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then(
      (r) => (r.ok ? (button.textContent = "Added to timeline") : failed(`HTTP ${r.status}`)),
      () => failed("the server did not answer"),
    );
  }

  function slLoadFailed(caseId, res) {
    const el = document.getElementById("signinLeads");
    if (slCase !== caseId) {
      slReport = null;
      if (el) el.innerHTML = "";
    }
    if (window.DfirLoadError)
      window.DfirLoadError.show("signinLeadsLoadErr", "the unusual sign-ins", res, {
        hasList: slCase === caseId,
        panel: "signinLeads",
        onRetry: () => { if (slOnScreen(caseId)) loadSigninLeads(caseId); },
      });
  }

  function loadSigninLeads(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("signinLeads", caseId)) return; // #2854 hidden: load on reveal
    if (!slOnScreen(caseId)) return;
    const mine = ++slSeq;
    return fetch(`/cases/${encodeURIComponent(caseId)}/sign-in-leads`)
      .then((r) => r.json().then((d) => ({ r, d })), () => ({ r: null, d: null }))
      .then((res) => {
        if (mine !== slSeq || !slOnScreen(caseId)) return;
        if (!res.r || !res.r.ok || !res.d || !Array.isArray(res.d.leads)) return slLoadFailed(caseId, res);
        slReport = res.d;
        slCase = caseId;
        if (window.DfirLoadError) window.DfirLoadError.clear("signinLeadsLoadErr");
        renderSigninLeads();
      })
      .catch(() => {});
  }

  function scheduleSigninLeadsReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(slTimer);
    slTimer = setTimeout(() => {
      if (!slOnScreen(caseId)) return;
      const clp = window.DfirCaseLoadProgress;
      if (clp && typeof clp.runPanelReload === "function")
        clp.runPanelReload("signinLeads", caseId, () => loadSigninLeads(caseId));
      else loadSigninLeads(caseId);
    }, 800);
  }

  window.loadSigninLeads = loadSigninLeads;
  window.scheduleSigninLeadsReload = scheduleSigninLeadsReload;
})();
