// The Attack Path panel: the model's kill-chain path as a step list (with a host-hop line above it)
// or as host swimlanes, switched by two tabs. Data in, escaped markup string out.
//
// NOT AN ES MODULE, like js/dashboard-fragments.js: esc/escAttr, proseHtml, proseSentences and
// narrativeEventAt resolve as globals at CALL time. No module-level constants either — a top-level
// `const` in a classic script joins the page's global lexical scope (see js/dashboard-text.js).
//
// The model writes the path in one of two shapes: a numbered Markdown list
// ("1. **Initial Access (T1566.001)** — May 15 09:14: …") or one paragraph of clauses joined by
// semicolons ("Initial access at 09:14 via …; then execution of …"). Both become steps. Text in
// neither shape keeps the plain prose layout, so nothing is lost when the model writes something else.
//
// Times are read as UTC, the zone the forensic timeline uses, and each one links to the most severe
// event of that minute. The Hosts view places a step on a host from evidence first (the linked
// event's host), then from a case host its text names, and only then from the step before it — and
// that last placement is drawn dashed with a tooltip, so a guess never reads as a finding. A step
// that names two or more case hosts is also drawn under each of them, and each of those cards links
// that host's own event in the step's time when it has one (#3082).

function attackSteps(text) {
  const src = String(text == null ? "" : text).trim();
  const listed = apListItems(src);
  const chunks = listed.length >= 2 ? listed : apClauses(src);
  const steps = chunks.map((c) => apStep(c, listed.length >= 2)).filter(Boolean);
  return steps.length >= 2 ? steps : [];
}

// "1. …" / "2) …" items; a line that starts no item continues the one before it.
function apListItems(src) {
  const items = [];
  for (const line of src.split(/\r?\n/)) {
    const m = /^\s*\d{1,3}[.)]\s+(.*)$/.exec(line);
    if (m) items.push(m[1]);
    else if (items.length && line.trim()) items[items.length - 1] += " " + line.trim();
  }
  return items;
}

function apClauses(src) {
  const parts = src.split(/;\s*/).map((p) => p.trim().replace(/^(?:and\s+)?then\s+/i, "")).filter(Boolean);
  return parts.length >= 2 ? parts : [];
}

function apStep(chunk, listed) {
  const s = chunk.replace(/\*\*|__/g, "").trim();
  const techniques = s.match(/\bT\d{4}(?:\.\d{3})?\b/g) || [];
  let title = "";
  let desc = s;
  if (listed) {
    const head = /^(.+?)\s*\(\s*T\d{4}[^)]*\)\s*(?:[—–:-]\s*)?/.exec(s) || /^(.+?)\s+[—–]\s+/.exec(s);
    if (head) {
      title = head[1].trim();
      desc = s.slice(head[0].length);
    }
  }
  const when = apWhen(desc);
  if (listed && when && when.index === 0) desc = desc.slice(when.length).replace(/^\s*[:—–-]\s*/, "");
  const tactic = apTactic(title || s);
  if (!title && tactic) title = tactic.label;
  if (!title && !when) return null;
  desc = desc.trim();
  // Nothing left but punctuation ("— May 16 10:00." leaves "."): say nothing rather than print it (#3023).
  if (!/[\p{L}\p{N}]/u.test(desc)) desc = "";
  return {
    title,
    summary: apLabel(desc, listed ? null : when),
    techniques,
    group: tactic ? tactic.group : "",
    year: when ? when.year : null,
    month: when ? when.month : null,
    day: when ? when.day : null,
    time: when ? when.time : null,
    timeEnd: when ? when.timeEnd : null,
    desc: desc.charAt(0).toUpperCase() + desc.slice(1),
  };
}

// What happened, in the step's own words with the time taken out, cut at a word near 90
// characters. A card shows it beside the tactic, so the two never read as the same kind of text.
function apLabel(desc, when) {
  let text = desc;
  if (when) {
    const before = text.slice(0, when.index).replace(/\b(?:at|on|by|around)\s*$/i, "");
    text = `${before} ${text.slice(when.index + when.length)}`;
  }
  text = text.replace(/\s+/g, " ").replace(/^[\s,;:—–-]+/, "").replace(/[\s.,;:]+$/, "");
  if (text.length > 90) {
    let cut = text.slice(0, 90);
    if (text[90] !== " ") cut = cut.slice(0, cut.lastIndexOf(" "));
    text = cut.trimEnd() + "…";
  }
  return text.charAt(0).toUpperCase() + text.slice(1);
}

// The first date/time in the text. A time never matches inside an address ("203.0.113.47:443").
function apWhen(s) {
  const T = "(\\d{1,2}:\\d{2}(?::\\d{2})?)(?!\\d|:\\d)";
  const R = `(?:\\s*[–-]\\s*${T})?`;
  const MON = "(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\\.?";
  const forms = [
    [new RegExp(`(\\d{4})-(\\d{2})-(\\d{2})[ T]${T}${R}`, "i"), (m) => [+m[1], +m[2], +m[3], m[4], m[5]]],
    [new RegExp(`\\b${MON}\\s+(\\d{1,2})(?:,?\\s+(\\d{4}))?,?\\s+(?:at\\s+)?${T}${R}`, "i"), (m) => [m[3] ? +m[3] : null, apMonth(m[1]), +m[2], m[4], m[5]]],
    [new RegExp(`\\b(\\d{1,2})\\s+${MON}(?:\\s+(\\d{4}))?,?\\s+(?:at\\s+)?${T}${R}`, "i"), (m) => [m[3] ? +m[3] : null, apMonth(m[2]), +m[1], m[4], m[5]]],
    [new RegExp(`(?<![\\d.:])${T}${R}`), (m) => [null, null, null, m[1], m[2]]],
  ];
  let best = null;
  for (const [re, pick] of forms) {
    const m = re.exec(s);
    if (!m || (best && m.index >= best.index)) continue;
    const [year, month, day, time, timeEnd] = pick(m);
    if (Number(time.split(":")[0]) > 23) continue;
    best = { index: m.index, length: m[0].length, year, month, day, time, timeEnd: timeEnd || null };
  }
  return best;
}

function apMonth(name) {
  return ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"].indexOf(name.slice(0, 3).toLowerCase()) + 1;
}

// The tactic a step names, most specific first. `group` sets the step's color: entry, movement
// between hosts, and harm (credentials, data, impact); c2 only marks where the C2 address comes from.
function apTactic(text) {
  const table = [
    [/initial access|phish/i, "Initial Access", "entry"],
    [/lateral/i, "Lateral Movement", "move"],
    [/credential|mimikatz|lsass|lazagne|password|hashdump/i, "Credential Access", "harm"],
    [/exfiltrat/i, "Exfiltration", "harm"],
    [/impact|ransom|encrypt|wiper/i, "Impact", "harm"],
    [/privilege|priv-?esc/i, "Privilege Escalation", ""],
    [/persist/i, "Persistence", ""],
    [/evasion|wevtutil|\bclear(?:ed|s|ing)?\b[^;.]*\blogs?\b|disabl\w* (?:microsoft )?defender/i, "Defense Evasion", ""],
    [/discover|enumerat|recon/i, "Discovery", ""],
    [/collect|staging|archiv/i, "Collection", ""],
    [/command and control|\bc2\b|beacon/i, "Command and Control", "c2"],
    [/execut/i, "Execution", ""],
  ];
  const hit = table.find(([re]) => re.test(text));
  return hit ? { label: hit[1], group: hit[2] } : null;
}

function attackPathHtml(text, events, view) {
  const steps = attackSteps(text);
  if (steps.length < 2) return proseHtml(text);
  const shown = view === "hosts" ? "hosts" : "steps";
  const placed = apPlace(steps, apContext(events));
  return (
    `<div class="ap" data-ap-view="${shown}">` +
    apTabsHtml(shown) +
    apOosButtonHtml() +
    `<div class="ap-steps">${apHopsHtml(placed)}${apStepsHtml(placed)}</div>` +
    `<div class="ap-hosts">${apLanesHtml(placed)}</div></div>`
  );
}

function apContext(events) {
  const timed = [];
  for (const e of Array.isArray(events) ? events : []) {
    const ms = Date.parse((e && e.timestamp) || "");
    if (Number.isFinite(ms)) timed.push({ ms, e });
  }
  timed.sort((a, b) => a.ms - b.ms);
  const caseDates = [...new Set(timed.map((t) => new Date(t.ms).toISOString().slice(0, 10)))];
  const hosts = [...new Set(timed.map((t) => String(t.e.asset || "").trim()).filter(Boolean))];
  return { timed, caseDates, hosts, years: [...new Set(caseDates.map((d) => Number(d.slice(0, 4))))] };
}

// Each step with its day, its linked event and its host. See the file header for the host order;
// a lateral move names where it went, so its named host comes before its event's host.
function apPlace(steps, ctx) {
  let day = null;
  let host = "";
  return steps.map((step) => {
    const own = apStepDate(step, ctx);
    if (own) day = own;
    const dates = day ? [day, ...ctx.caseDates.filter((d) => d > day)] : ctx.caseDates;
    const hit = step.time ? narrativeEventAt(ctx.timed, dates, step.time) : null;
    if (hit) day = hit.at.slice(0, 10);
    const named = apNamedHost(step, ctx.hosts);
    const found = step.group === "move" ? named || (hit && hit.asset) : (hit && hit.asset) || named;
    const assumed = !found && !!host;
    if (found) host = found;
    const lanes = apLanes(step, ctx, day, hit, found || host);
    return { step, day, hit, host: found || host, assumed, lanes };
  });
}

// The Hosts-view rows a step is drawn in, each with the event its time links to there. A step naming
// two or more case hosts goes under each one (and under its own host too, when that is not named);
// otherwise it stays on its one host. A lane links that host's most severe event in the step's time
// (its whole range, "10:00–10:05") on the step's day, or the step's own event when that host has none.
function apLanes(step, ctx, day, hit, host) {
  const named = apNamedHosts(step, ctx.hosts);
  const hosts = named.length < 2 ? [host] : named.includes(host) ? named : [host, ...named];
  return hosts.map((h) => {
    if (!hit || !h || h === String(hit.asset).trim()) return { host: h, hit };
    const own = ctx.timed.filter((t) => String(t.e.asset || "").trim() === h);
    return { host: h, hit: apRangeEventAt(own, day, step.time, step.timeEnd) || hit };
  });
}

// The most severe event from `time` through the `timeEnd` minute (just `time` with no range, or a
// range that runs past midnight); a tie goes to the earliest.
function apRangeEventAt(timed, day, time, timeEnd) {
  const mins = (t) => Number(t.split(":")[0]) * 60 + Number(t.split(":")[1]);
  const last = timeEnd && mins(timeEnd) > mins(time) ? mins(timeEnd) : mins(time);
  const rank = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };
  let best = null;
  for (let m = mins(time); m <= last; m++) {
    const hhmm = m === mins(time) ? time : `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
    const hit = narrativeEventAt(timed, [day], hhmm);
    if (hit && (!best || (rank[hit.severity] ?? -1) > (rank[best.severity] ?? -1))) best = hit;
  }
  return best;
}

function apStepDate(step, ctx) {
  if (!step.month || !step.day) return null;
  const md = `${String(step.month).padStart(2, "0")}-${String(step.day).padStart(2, "0")}`;
  if (step.year) return `${step.year}-${md}`;
  const year = ctx.years.find((y) => ctx.caseDates.includes(`${y}-${md}`)) || ctx.years[0];
  return year ? `${year}-${md}` : null;
}

// A case host the step's text names. A move keeps the LAST one it names ("from WKSTN to DC01" went to
// DC01); any other step keeps the first. A host matches by its full name, or by its short name only
// when no other case host shares it (#3436) — with srv.a.example and srv.b.example in the case,
// "srv.b.example" must place the step on srv.b, and a bare "srv" names neither. At one position the
// longer (full-name) match wins. A name never starts after a dot, so a.example is not found inside
// srv.a.example.
function apNamedHost(step, hosts) {
  const text = `${step.title} ${step.desc}`;
  const shortOf = (h) => h.split(".")[0].toLowerCase();
  let best = null;
  for (const h of hosts) {
    const names = hosts.filter((o) => shortOf(o) === shortOf(h)).length === 1 ? [h, h.split(".")[0]] : [h];
    for (const name of names) {
      const re = new RegExp(`(?<![\\w.-])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w.-]*\\w)`, "gi");
      let m;
      while ((m = re.exec(text))) {
        const at = m.index;
        const len = m[0].length;
        const better = !best
          || (step.group === "move" ? at > best.at : at < best.at)
          || (at === best.at && len > best.len);
        if (better) best = { host: h, at, len };
      }
    }
  }
  return best ? best.host : "";
}

// Every case host the step's text names, in the order it first names them. A host matches by its full
// name, or by its short name when no other case host shares that short name — "srv" names neither
// srv.a.example nor srv.b.example.
function apNamedHosts(step, hosts) {
  const text = `${step.title} ${step.desc}`;
  const shortOf = (h) => h.split(".")[0].toLowerCase();
  const found = [];
  for (const h of hosts) {
    const names = hosts.filter((o) => shortOf(o) === shortOf(h)).length === 1 ? [h, h.split(".")[0]] : [h];
    let at = Infinity;
    for (const name of names) {
      const m = new RegExp(`(?<![\\w.-])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w.-]*\\w)`, "i").exec(text);
      if (m && m.index < at) at = m.index;
    }
    if (at < Infinity) found.push({ h, at });
  }
  return found.sort((a, b) => a.at - b.at).map((f) => f.h);
}

function apTabsHtml(shown) {
  const tab = (view, label) =>
    `<button type="button" class="ap-tab" role="tab" data-act="attackPathView" data-view="${view}" aria-selected="${shown === view}">${label}</button>`;
  return `<div class="ap-tabs" role="tablist" aria-label="Attack Path layout">${tab("steps", "Steps")}${tab("hosts", "Hosts")}</div>`;
}

// The "Hide out-of-scope hosts" toggle (#3436), beside the tab list rather than in it. Drawn hidden:
// js/dashboard-oos-filter.js shows it once a Hosts row is marked out of scope, and owns its state.
function apOosButtonHtml() {
  return (
    `<button type="button" class="ap-oos-btn" data-act="attackPathOosHide" aria-pressed="false" hidden ` +
    `title="Hide the Hosts-view rows of hosts marked out of scope. The steps and the hop line keep them.">` +
    `Hide out-of-scope hosts</button>`
  );
}

// "203.0.113.47 ⇄ WKSTN-JSMITH → DC01 → FS01": the C2 addresses, then each host in the order the
// attacker first reached it. Only placed hosts count; an assumed placement never adds a hop.
function apHopsHtml(placed) {
  const hosts = [];
  for (const p of placed) if (p.host && !p.assumed && !hosts.includes(p.host)) hosts.push(p.host);
  if (!hosts.length) return "";
  const ips = [];
  for (const p of placed) {
    if (p.step.group !== "c2" && p.step.title !== "Exfiltration") continue;
    for (const ip of `${p.step.title} ${p.step.desc}`.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []) if (!ips.includes(ip)) ips.push(ip);
  }
  const ext = ips.map((ip) => `<span class="ap-ext" title="External address from a C2 or exfiltration step">${esc(ip)}</span>`).join("");
  return (
    `<div class="ap-hops">${ext}${ext ? '<span class="ap-arrow" title="Command and control">⇄</span>' : ""}` +
    hosts.map((h) => `<span class="ap-host">${esc(h)}</span>`).join('<span class="ap-arrow">→</span>') +
    `</div>`
  );
}

function apStepsHtml(placed) {
  let lastDay = null;
  const rows = placed.map((p, i) => {
    const header = p.day && p.day !== lastDay ? `<li class="ap-day">${esc(apDayLabel(p.day))}</li>` : "";
    if (p.day) lastDay = p.day;
    const s = p.step;
    const target = s.group === "move" && p.host ? `<span class="ap-host">→ ${esc(p.host)}</span>` : "";
    const tags = s.techniques.map((t) => `<span class="ap-tt">${esc(t)}</span>`).join("");
    return (
      header +
      `<li class="ap-step">${apNumHtml(s, i + 1)}<span class="ap-when">${apTimeHtml(p)}</span>` +
      `<div class="ap-what">` +
      (s.title || target || tags ? `<div class="ap-head">${s.title ? `<b>${esc(s.title)}</b>` : ""}${target}${tags}</div>` : "") +
      (s.desc ? `<div class="ap-desc">${esc(s.desc)}</div>` : "") +
      `</div></li>`
    );
  });
  return `<ol class="ap-list">${rows.join("")}</ol>`;
}

function apNumHtml(step, n) {
  const tips = {
    entry: "Entry into the environment",
    move: "Movement between hosts",
    harm: "Credential theft, data theft or impact",
  };
  const tip = tips[step.group] || "Other ATT&CK tactic";
  const cls = tips[step.group] ? ` ap-g-${step.group}` : "";
  return `<span class="ap-n${cls}" title="${escAttr(tip)}">${n}</span>`;
}

function apTimeHtml(p) {
  const s = p.step;
  if (!s.time) return "";
  const end = s.timeEnd ? `–${esc(s.timeEnd)}` : "";
  if (!p.hit) return `${esc(s.time)}${end}`;
  return (
    `<button type="button" class="ap-jump" data-act="attackPathJumpToEvent" data-id="${escAttr(p.hit.id)}" title="Open the Forensic Timeline at ${escAttr(p.hit.at)} UTC">${esc(s.time)}</button>${end}`
  );
}

function apDayLabel(iso) {
  const mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][Number(iso.slice(5, 7)) - 1];
  return `${Number(iso.slice(8, 10))} ${mon} ${iso.slice(0, 4)}`;
}

// One row per host in the order the attacker reached it, one column per day. A step with no host
// at all (none named, no event, nothing before it) goes in a "Host not named" row.
function apLanesHtml(placed) {
  const hosts = [];
  for (const p of placed) for (const l of p.lanes) if (!hosts.includes(l.host)) hosts.push(l.host);
  hosts.sort((a, b) => (a === "") - (b === ""));
  const days = [];
  for (const p of placed) if (!days.includes(p.day)) days.push(p.day);
  days.sort((a, b) => (a === null) - (b === null) || String(a).localeCompare(String(b)));
  const head = days.map((d) => `<th scope="col">${esc(d ? apDayLabel(d) : "No date")}</th>`).join("");
  const rows = hosts.map((h) => {
    const name = h ? `<span class="ap-host">${esc(h)}</span>` : `<span class="ap-nohost">Host not named</span>`;
    const cards = (d) =>
      placed
        .filter((p) => p.day === d)
        .flatMap((p) => p.lanes.filter((l) => l.host === h).map((l) => apCardHtml({ ...p, hit: l.hit })));
    const cells = days.map((d) => `<td>${cards(d).join("")}</td>`);
    return `<tr><th scope="row">${name}</th>${cells.join("")}</tr>`;
  });
  return `<div class="ap-lanes-wrap"><table class="ap-lanes"><thead><tr><th></th>${head}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}

function apCardHtml(p) {
  const s = p.step;
  const cls = ["entry", "move", "harm"].includes(s.group) ? ` ap-g-${s.group}` : "";
  const tip = p.assumed
    ? ` title="${escAttr(`Host assumed: this step names no host and has no matching event, so it stays on ${p.host} with the step before it`)}"`
    : "";
  return `<div class="ap-card${cls}${p.assumed ? " ap-assumed" : ""}"${tip}><span class="ap-ct">${apTimeHtml(p)}</span>${apCardText(s)}</div>`;
}

// The tactic as a small label, then what happened. A step that names no tactic shows only its
// words; one with a tactic and no words of its own shows the tactic as its text.
function apCardText(step) {
  if (!step.summary) return `<span class="ap-txt">${esc(step.title)}</span>`;
  const tac = step.title ? `<span class="ap-tac">${esc(step.title)}</span>` : "";
  return `${tac}<span class="ap-txt">${esc(step.summary)}</span>`;
}

// The tab the analyst last picked, per browser. Storage can throw or be empty (private window,
// blocked site data); either way the panel opens on Steps.
function attackPathStoredView() {
  try {
    return localStorage.getItem("dfir.attackPathView") === "hosts" ? "hosts" : "steps";
  } catch {
    return "steps";
  }
}

// Published for the render path and the tests. EVERY function this file defines is listed, as in
// js/dashboard-fragments.js.
window.DfirAttackPath = {
  attackSteps,
  apListItems,
  apClauses,
  apStep,
  apLabel,
  apWhen,
  apMonth,
  apTactic,
  attackPathHtml,
  apContext,
  apPlace,
  apStepDate,
  apNamedHost,
  apLanes,
  apRangeEventAt,
  apNamedHosts,
  apTabsHtml,
  apOosButtonHtml,
  apHopsHtml,
  apStepsHtml,
  apNumHtml,
  apTimeHtml,
  apDayLabel,
  apLanesHtml,
  apCardHtml,
  apCardText,
  attackPathStoredView,
};
