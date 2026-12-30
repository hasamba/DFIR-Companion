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
  const slAdded = new Set(); // leads added since the last load
  const slBusy = new Set(); // leads being added now
  let slRetry = null;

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
  const slPeople = (n) => `${n} ${n === 1 ? "person" : "people"}`;
  const historyText = (h) =>
    `Earlier history: ${slPlural(h.signIns, "successful sign-in")} over ` +
    `${h.days ? slPlural(h.days, "day") : "less than 1 day"}.`;
  const gapText = (m) => (!m ? "under 1 minute" : m < 120 ? slPlural(m, "minute") : `${Math.round(m / 60)} hours`);
  const leadKey = (l) => `${slCase}|${l.kind}|${l.account}|${l.current.time}|${l.current.ip}`;

  // The table's short form of a reason; one this does not know is shown whole.
  const SHORT_REASONS = [
    [/^First sign-in from a new network \((.+)\) for this person\.$/, (m) => ["New network", m[1]]],
    [/^First sign-in from (.+) for this person\.$/, (m) => ["New country", m[1]]],
    [/^Two sign-ins about (.+) apart in .+ \((about .+)\)\.$/, (m) => ["Impossible travel", `${m[1]}, ${m[2]}`]],
  ];
  function reasonHtml(reason) {
    for (const [pattern, short] of SHORT_REASONS) {
      const match = pattern.exec(reason);
      if (!match) continue;
      const [title, detail] = short(match);
      return `<b>${esc(title)}</b>${esc(detail)}`;
    }
    return `<b>${esc(reason)}</b>`;
  }

  function sideHtml(title, s) {
    const cell = (html) => `<td data-label="${escAttr(title)}">${html}</td>`;
    if (!s) return cell("none recorded");
    const sub = (parts) => {
      const text = parts.filter(Boolean).join(" · ");
      return text ? `<span class="sl-sub">${esc(text)}</span>` : "";
    };
    const place = [s.city, s.country].filter(Boolean).join(", ");
    const network = [s.asn, s.asOrg].filter(Boolean).join(" ");
    return cell(
      esc(slWhen(s.time)) +
        `<b>${esc(place || "No place recorded")}</b>` +
        sub([place && s.placeFrom === "geoip" && "from a GeoIP lookup"]) +
        `<span class="sl-ip">${esc([s.ip || "no address", network].filter(Boolean).join(" · "))}</span>` +
        sub([s.namedLocation && `named location ${s.namedLocation}${s.trusted ? " (trusted)" : ""}`]) +
        sub([s.app, PROVIDER[s.provider] || s.provider, s.interactive === false && "background (non-interactive)"]),
    );
  }

  function leadHtml(l, index, ownHistory) {
    const done = slAdded.has(leadKey(l)) || inTimeline(leadEvent(l), loadedTimeline());
    const notes = [ownHistory && historyText(l.history), l.repeats > 1 && `Seen ${l.repeats} times.`]
      .filter(Boolean)
      .map((text) => `<span class="sl-sub">${esc(text)}</span>`);
    const gap = l.gapMinutes === undefined ? "" : gapText(l.gapMinutes);
    return `<tr><td>${l.reasons.map(reasonHtml).join("")}${notes.join("")}</td>` +
      sideHtml("Earlier sign-in", l.previous) + sideHtml("This sign-in", l.current) +
      `<td${gap ? ' data-label="Time between"' : ""}>${esc(gap)}</td>` +
      `<td class="sl-act"><button type="button" data-signin-lead="${escAttr(index)}">` +
      `${done ? "Added to timeline" : "Add to timeline"}</button></td></tr>`;
  }

  /** One person's table. The history stands beside the name when every lead has the same one. */
  function personHtml(account, rows) {
    const texts = new Set(rows.map(({ lead }) => historyText(lead.history)));
    const shared = texts.size === 1;
    return `<h3 class="sl-person">${esc(account)}${shared ? ` <span>${esc([...texts][0])}</span>` : ""}</h3>` +
      `<table class="sl-table"><thead><tr><th class="sl-why">Why</th><th class="sl-side">Earlier sign-in</th>` +
      `<th class="sl-side">This sign-in</th><th class="sl-gap">Time between</th><th class="sl-act"></th></tr></thead>` +
      `<tbody>${rows.map(({ lead, index }) => leadHtml(lead, index, !shared)).join("")}</tbody></table>`;
  }

  /** What a check could not cover; empty when every check ran over everything. */
  function gaps(r) {
    const c = r.coverage;
    const list = [];
    if (c.country < r.people || c.network < r.people || c.travel < r.people)
      list.push(
        `Checked: new country ${c.country} of ${slPeople(r.people)}, new network ${c.network} of ${r.people}, ` +
          `travel ${c.travel} of ${r.people}.`,
      );
    if (r.withoutCountry) list.push(`${slPlural(r.withoutCountry, "sign-in")} have no country.`);
    if (r.withoutCoordinates)
      list.push(`${slPlural(r.withoutCoordinates, "interactive sign-in")} have no coordinates.`);
    if (r.cappedPeople)
      list.push(`${slPeople(r.cappedPeople)} with too many networks: new-network check partial.`);
    if (r.notChecked) list.push(`The newest ${slPlural(r.notChecked, "sign-in")} were not checked.`);
    return list;
  }

  function emptyText(r) {
    if (!r.signIns)
      return "No successful sign-ins recorded. For a case imported before this version, import the sign-in logs again.";
    const c = r.coverage;
    if (!c.country && !c.network && !c.travel) return "Not enough history or data to run any check.";
    return gaps(r).length ? "No leads in what could be checked." : "No unusual sign-ins.";
  }

  function slNotes(r) {
    const list = [`${slPlural(r.signIns, "successful sign-in")} of ${slPeople(r.people)} read.`, ...gaps(r)];
    if (r.hiddenTrusted) list.push(`${r.hiddenTrusted} hidden because of a trusted named location.`);
    if (r.omitted) list.push(`${r.omitted} older leads not shown.`);
    return list.join(" ");
  }

  function renderSigninLeads() {
    const el = document.getElementById("signinLeads");
    if (!el || !slReport) return;
    const people = new Map();
    slReport.leads.forEach((lead, index) => {
      people.set(lead.account, [...(people.get(lead.account) || []), { lead, index }]);
    });
    const groups = [...people].map(([account, rows]) => personHtml(account, rows)).join("");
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
    if (lead && !slBusy.has(leadKey(lead))) addLead(lead, button);
  }

  /** The manual event one lead adds: its time and description are how it is recognised again. */
  function leadEvent(lead) {
    const from = lead.previous
      ? ` Earlier sign-in ${slWhen(lead.previous.time)} from ${lead.previous.ip || "no address"}.`
      : "";
    return {
      timestamp: lead.current.time,
      description:
        `Unusual sign-in (lead, not a finding): ${lead.account}. ${lead.reasons.join(" ")} ` +
        `This sign-in from ${lead.current.ip || "no address"}.${from} ${historyText(lead.history)}`,
      severity: "Low",
      asset: lead.account,
    };
  }

  const loadedTimeline = () => {
    const state = window.DfirState && window.DfirState.lastState();
    return (state && state.forensicTimeline) || [];
  };

  function inTimeline(wanted, events) {
    const at = Date.parse(wanted.timestamp);
    const text = wanted.description.trim();
    return events.some((e) => e.description === text && Date.parse(e.originalTimestamp || e.timestamp) === at);
  }

  // The loaded timeline is one page of the case, so the server is asked before anything is added: the
  // event may be on another page, and one the analyst deleted must be addable again.
  async function addLead(lead, button) {
    const key = leadKey(lead);
    const caseId = slCase;
    const body = leadEvent(lead);
    const base = `/cases/${encodeURIComponent(caseId)}`;
    slBusy.add(key);
    button.textContent = "Adding…";
    try {
      const search = await fetch(`${base}/state?timelineLimit=100&q=${encodeURIComponent(body.description.trim())}`);
      if (!search.ok) throw new Error(`HTTP ${search.status}`);
      if (!inTimeline(body, (await search.json()).forensicTimeline || [])) {
        const posted = await fetch(`${base}/events`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        if (!posted.ok) throw new Error(`HTTP ${posted.status}`);
      }
      slAdded.add(key);
      button.textContent = "Added to timeline";
    } catch (error) {
      slAdded.delete(key);
      const why = error && /^HTTP /.test(error.message) ? error.message : "the server did not answer";
      button.textContent = `Not added: ${why}. Try again`;
    } finally {
      slBusy.delete(key);
    }
  }

  function slLoadFailed(caseId, res) {
    const el = document.getElementById("signinLeads");
    if (slCase !== caseId) {
      slReport = null;
      if (el) el.innerHTML = "";
    }
    if (window.DfirLoadError)
      window.DfirLoadError.show("signinLeadsLoadErr", changing(res) ? CHANGING : "the unusual sign-ins", res, {
        hasList: slCase === caseId,
        panel: "signinLeads",
        onRetry: () => { if (slOnScreen(caseId)) loadSigninLeads(caseId); },
      });
  }

  const CHANGING = "the unusual sign-ins: the case is changing, try again";
  const changing = (res) => !!(res && res.d && res.d.changing);

  function loadSigninLeads(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("signinLeads", caseId)) return; // #2854 hidden: load on reveal
    if (!slOnScreen(caseId)) return;
    const mine = ++slSeq;
    return fetch(`/cases/${encodeURIComponent(caseId)}/sign-in-leads`)
      .then((r) => r.json().then((d) => ({ r, d })), () => ({ r: null, d: null }))
      .then((res) => {
        if (mine !== slSeq || !slOnScreen(caseId)) return;
        clearTimeout(slRetry);
        if (!res.r || !res.r.ok || !res.d || !Array.isArray(res.d.leads)) {
          // An import is writing: try again by itself, as well as on the state push that ends it.
          if (changing(res)) slRetry = setTimeout(() => loadSigninLeads(caseId), 5000);
          return slLoadFailed(caseId, res);
        }
        slAdded.clear(); // the loaded timeline says what is there now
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
