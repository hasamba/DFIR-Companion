// Containment state per host and per account (#3230), shown inside Scope & Clearance.
//
// Every state is the ANALYST's record of an action taken elsewhere — a host isolated in the EDR, an
// account reset in the directory. The Companion never isolates or resets anything, and a recurrence
// flag (High/Critical activity dated after a "verified clean" mark) sits beside the state without
// changing it. Counts read "of N tracked": a host nobody tracked is listed as not tracked, never
// folded into the denominator.
//
// The summary arrives with the Scope & Clearance ledger (GET /host-scope carries it as
// `containment`); loadHostScope() hands it to paintContainment(). Recording a change POSTs to
// /cases/:id/containment, which answers with the fresh summary.
//
// AN IIFE: this feature owns state (the summary, the load-generation token) and a top-level `let` in
// a classic script joins the global lexical environment (see js/dashboard-state.js).
(function () {
  let summary = null;
  let summaryCase = null;
  let paintSeq = 0;

  const HOST_STATES = ["not-contained", "network-isolated", "persistence-removed", "reimaged", "verified-clean"];
  const ACCOUNT_STATES = ["at-risk", "disabled", "password-reset", "sessions-revoked", "mfa-reset", "verified-clean"];
  const STATE_LABEL = {
    "not-contained": "Not contained",
    "network-isolated": "Network isolated",
    "persistence-removed": "Persistence removed",
    reimaged: "Reimaged",
    "verified-clean": "Verified clean",
    "at-risk": "At risk",
    disabled: "Disabled",
    "password-reset": "Password reset",
    "sessions-revoked": "Sessions / tokens revoked",
    "mfa-reset": "MFA reset",
  };
  const PROOF_LABEL = {
    event: "Event",
    "velociraptor-flow": "Velociraptor flow",
    "audit-log": "Audit-log row",
    note: "Note",
  };

  function num(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function countsLine(kind, c) {
    const tracked = kind === "host" ? c.tracked.hosts : c.tracked.accounts;
    const per = (kind === "host" ? c.hosts : c.accounts) || {};
    const order = kind === "host" ? HOST_STATES : ACCOUNT_STATES;
    const parts = order
      .filter((s) => Number(per[s] || 0) > 0)
      .map((s) => `${num(per[s])} of ${num(tracked)} ${esc(STATE_LABEL[s].toLowerCase())}`);
    const noun = (n) => `${kind === "host" ? "host" : "account"}${Number(n) === 1 ? "" : "s"}`;
    const untracked = c.untracked ? Number(kind === "host" ? c.untracked.hosts : c.untracked.accounts) : 0;
    const gap = untracked
      ? ` <span class="ct-untracked">${num(untracked)} ${noun(untracked)} with High/Critical activity not tracked</span>`
      : "";
    return (
      `<li><strong>${num(tracked)} tracked ${noun(tracked)}</strong>` +
      (parts.length ? ` — ${parts.join(", ")}` : "") +
      gap +
      `</li>`
    );
  }

  function recurrenceHtml(r) {
    if (!r) return "";
    const bits = [];
    if (r.events > 0) {
      const uncertain = r.timeUncertain ? `, ${num(r.timeUncertain)} with an uncertain time` : "";
      bits.push(
        `<span class="ct-recur" title="High/Critical forensic-timeline rows dated after this was marked verified clean. The recorded state is unchanged.">` +
          `Recurrence: ${num(r.events)} High/Critical event${Number(r.events) === 1 ? "" : "s"} after ${esc(String(r.since).slice(0, 16).replace("T", " "))}${uncertain}</span>`,
      );
    }
    if (r.possible > 0) {
      bits.push(
        `<span class="ct-possible">${num(r.possible)} possible name-only match${r.possible === 1 ? "" : "es"} — the domain is recorded on one side only; not counted</span>`,
      );
    }
    return bits.join(" ");
  }

  function proofText(p) {
    if (!p) return `<span class="hs-none">—</span>`;
    // Rendered as text, never a link: the reference is whatever the analyst typed.
    return `${esc(PROOF_LABEL[p.kind] || p.kind)}: <code>${esc(p.ref)}</code>`;
  }

  function historyHtml(row) {
    if (!row.history || row.history.length < 2) return "";
    const items = row.history
      .slice()
      .reverse()
      .map(
        (h) =>
          `<li>${esc(String(h.at).slice(0, 16).replace("T", " "))} — ${esc(h.analyst)}: ` +
          `${esc(STATE_LABEL[h.from] || h.from)} → ${esc(STATE_LABEL[h.to] || h.to)}` +
          `${h.note ? ` — ${esc(h.note)}` : ""}${h.proof ? ` (${proofText(h.proof)})` : ""}</li>`,
      )
      .join("");
    return `<details class="ct-history"><summary>${num(row.changeCount)} change${Number(row.changeCount) === 1 ? "" : "s"}</summary><ul>${items}</ul></details>`;
  }

  function rowHtml(row) {
    return (
      `<tr><td><code>${esc(row.name)}</code></td>` +
      `<td><span class="hs-badge ct-s-${escAttr(row.state)}">${esc(STATE_LABEL[row.state] || row.state)}</span> ${recurrenceHtml(row.recurrence)}</td>` +
      `<td>${esc(row.by)}<br><span class="ct-when">${esc(String(row.since).slice(0, 16).replace("T", " "))}</span></td>` +
      `<td>${proofText(row.proof)}${row.note ? `<div class="ct-note">${esc(row.note)}</div>` : ""}${historyHtml(row)}</td></tr>`
    );
  }

  function table(title, rows) {
    if (!rows || !rows.length) return "";
    return (
      `<h4>${esc(title)}</h4><div class="hs-scroll"><table class="hs-table ct-table"><thead><tr>` +
      `<th>Subject</th><th>State</th><th>Recorded by</th><th>Proof</th>` +
      `</tr></thead><tbody>${rows.map(rowHtml).join("")}</tbody></table></div>`
    );
  }

  function options(list) {
    return list.map((s) => `<option value="${escAttr(s)}">${esc(STATE_LABEL[s])}</option>`).join("");
  }

  function datalist(id, names) {
    return `<datalist id="${id}">${(names || []).map((n) => `<option value="${escAttr(n)}"></option>`).join("")}</datalist>`;
  }

  // The record form. The kind select swaps the state list (data-ct-kind change handler below).
  function formHtml(s) {
    const untracked = s.untracked || { hosts: [], accounts: [] };
    return (
      `<form class="ct-form" data-ct-form="1" autocomplete="off">` +
      `<label>Subject <select name="kind" data-ct-kind="1"><option value="host">Host</option><option value="account">Account</option></select></label> ` +
      `<label>Name <input name="name" list="ctHostNames" maxlength="200" required placeholder="host or DOMAIN\\user"></label> ` +
      `<label>State <select name="to" data-ct-states="1">${options(HOST_STATES)}</select></label> ` +
      `<label>Proof <select name="proofKind"><option value="">none</option>` +
      Object.keys(PROOF_LABEL)
        .map((k) => `<option value="${escAttr(k)}">${esc(PROOF_LABEL[k])}</option>`)
        .join("") +
      `</select></label> <input name="proofRef" maxlength="500" placeholder="event id, flow id, audit row…"> ` +
      `<input name="note" maxlength="2000" placeholder="note (required for verified clean without proof)"> ` +
      `<button type="submit" class="hs-act">Record</button>` +
      datalist("ctHostNames", untracked.hosts) +
      datalist("ctAccountNames", untracked.accounts) +
      `</form>`
    );
  }

  // Pure: the whole block as a string, testable without a DOM.
  function renderContainment(s) {
    if (!s || !s.counts) return "";
    return `<div data-ct-recorded="1">${recordedHtml(s)}</div>` + formHtml(s);
  }

  // What is recorded: everything above the form.
  function recordedHtml(s) {
    const c = s.counts;
    const recur = c.recurrences
      ? `<p class="ct-recur-banner">${num(c.recurrences)} subject${Number(c.recurrences) === 1 ? "" : "s"} marked verified clean ${Number(c.recurrences) === 1 ? "has" : "have"} High/Critical activity dated after that mark.</p>`
      : "";
    return (
      `<h3>Containment</h3>` +
      `<p class="ev-sub">Recorded by analysts for actions taken outside the Companion — it never isolates a host or resets an account. A recurrence flag never changes a recorded state.</p>` +
      `<ul class="ct-counts">${countsLine("host", c)}${countsLine("account", c)}</ul>` +
      recur +
      table("Hosts", s.hosts) +
      table("Accounts", s.accounts)
    );
  }

  function paintContainment(caseId, next) {
    paintSeq++;
    const sameCase = summaryCase === (caseId || null);
    summary = next || null;
    summaryCase = caseId || null;
    const el = document.getElementById("containmentBody");
    if (!el) return;
    // A live update of the same case leaves the form alone: the analyst may be typing in it.
    const recorded = sameCase && summary && summary.counts && el.querySelector("[data-ct-recorded]");
    if (recorded) {
      recorded.innerHTML = recordedHtml(summary);
      const untracked = summary.untracked || { hosts: [], accounts: [] };
      el.querySelector("#ctHostNames").outerHTML = datalist("ctHostNames", untracked.hosts);
      el.querySelector("#ctAccountNames").outerHTML = datalist("ctAccountNames", untracked.accounts);
    } else el.innerHTML = renderContainment(summary);
    if (!el.dataset.ctBound) {
      el.addEventListener("submit", onSubmit);
      el.addEventListener("change", onChange);
      el.dataset.ctBound = "1";
    }
  }

  async function recordContainment(caseId, change) {
    const seq = paintSeq;
    const r = await fetch(`/cases/${encodeURIComponent(caseId)}/containment`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(change),
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || "HTTP " + r.status);
    // A newer paint (a case switch, a reload) owns the block now; repaint only if it is still ours.
    if (seq === paintSeq && summaryCase === caseId) paintContainment(caseId, body);
    else if (summaryCase === caseId && typeof loadHostScope === "function") void loadHostScope(caseId);
    if (body.warning) alert("Recorded, but the Activity Log entry failed: " + body.warning);
    return body;
  }

  function onChange(evt) {
    const t = evt.target;
    if (!t || !t.getAttribute || !t.getAttribute("data-ct-kind")) return;
    syncKind(t.closest("form"), t.value);
  }

  function syncKind(form, kind) {
    const states = form && form.querySelector("[data-ct-states]");
    const name = form && form.querySelector("input[name=name]");
    if (states) states.innerHTML = options(kind === "account" ? ACCOUNT_STATES : HOST_STATES);
    if (name) name.setAttribute("list", kind === "account" ? "ctAccountNames" : "ctHostNames");
  }

  function onSubmit(evt) {
    const form = evt.target;
    if (!form || !form.getAttribute || !form.getAttribute("data-ct-form")) return;
    evt.preventDefault();
    const caseId = ((document.getElementById("caseId") || {}).value || "").trim();
    if (!caseId) return;
    const v = (n) => ((form.elements[n] || {}).value || "").trim();
    const change = { kind: v("kind"), name: v("name"), to: v("to"), note: v("note") };
    if (v("proofKind") && v("proofRef")) change.proof = { kind: v("proofKind"), ref: v("proofRef") };
    if (!change.name) return;
    recordContainment(caseId, change).then(
      () => {
        if (v("name") !== change.name) return; // the next record is already being typed
        form.reset();
        syncKind(form, "host");
      },
      (err) => alert("Could not record containment for " + change.name + ": " + err.message),
    );
  }

  globalThis.renderContainment = renderContainment;
  globalThis.paintContainment = paintContainment;
  globalThis.recordContainment = recordContainment;
})();
