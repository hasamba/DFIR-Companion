// The "Ran it" control on every hunt card (#3222).
//
// A hunt the analyst runs outside the Companion — a KQL / SPL / ES|QL / CQL query pasted into the SIEM,
// a VQL run from the Velociraptor GUI — is recorded in the same hunt-outcome ledger an in-app deploy
// writes: Found something / Found nothing / Could not run. The server keys it by the query's fingerprint
// (POST /cases/:id/hunt-outcomes/report), so the next round of suggestions skips it, the AI sees what it
// found, and an empty result counts against a hypothesis exactly like an empty deployed hunt.
//
// Renderers call huntReportHtml(query) inside a card and wireHuntReport(root, cardSelector, metaOf)
// after rendering; metaOf(card) returns { query, title, source, language, mitreTechniques, coverage }.
// The recorded state survives a re-render: dashboard-hunt-profile.js hands the ledger to
// setHuntReportLedger on every load, and a card marks the outcome recorded for its current query text.
//
// A classic script, IIFE-wrapped like dashboard-hunt-snapshot.js. Everything shown is esc()-escaped.
(function () {
  "use strict";

  var OUTCOMES = [
    { key: "found", label: "Found something", title: "You ran this query and it returned something relevant" },
    { key: "nothing", label: "Found nothing", title: "You ran this query and it returned nothing — counted as a miss, like an empty deployed hunt" },
    { key: "not-run", label: "Could not run", title: "You could not run this query (no such data source, or it failed). Not counted as a miss" },
  ];
  var WORDS = { found: "found something", nothing: "found nothing", "not-run": "could not run" };

  var ledgerCase = ""; // the case the cached ledger belongs to
  var ledger = {}; // `${language}:${fingerprint}` -> "found" | "nothing" | "not-run"

  function caseIdOf() {
    var el = document.getElementById("caseId");
    return el ? el.value.trim() : "";
  }

  // The same FNV-1a over whitespace-normalised text as the server's vqlFingerprint (huntOutcomes.ts).
  function huntQueryFingerprint(text) {
    var norm = String(text == null ? "" : text).replace(/\s+/g, " ").trim();
    if (!norm) return "";
    var h = 0x811c9dc5;
    for (var i = 0; i < norm.length; i++) {
      h ^= norm.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return (h >>> 0).toString(16);
  }

  function keyOf(language, query) {
    return (language || "vql") + ":" + huntQueryFingerprint(query);
  }

  function outcomeOfRow(h) {
    if (h.status === "not-run") return "not-run";
    if (h.status === "collected") return h.foundEvidence ? "found" : "nothing";
    return "";
  }

  // Called by the Hunting Profile on every load: the reported (or Falcon-run) rows, for the case on screen.
  function setHuntReportLedger(caseId, hunts) {
    ledgerCase = caseId || "";
    ledger = {};
    (hunts || []).forEach(function (h) {
      if (!h || !h.via || !h.vqlFingerprint) return;
      var o = outcomeOfRow(h);
      if (o) ledger[(h.language || "vql") + ":" + h.vqlFingerprint] = o;
    });
    document.querySelectorAll(".hunt-report[data-wired]").forEach(refreshControl);
  }

  function recordedFor(language, query) {
    if (ledgerCase !== caseIdOf()) return "";
    return ledger[keyOf(language, query)] || "";
  }

  function huntReportHtml() {
    var buttons = OUTCOMES.map(function (o) {
      return (
        '<button type="button" class="hunt-report-btn" data-outcome="' + escAttr(o.key) + '" aria-pressed="false" title="' +
        escAttr(o.title) + '">' + esc(o.label) + "</button>"
      );
    }).join("");
    return (
      '<div class="hunt-report" role="group" aria-label="Record the outcome of running this hunt yourself">' +
      '<span class="hunt-report-label" title="Ran this query yourself — in the SIEM or the Velociraptor GUI? Record what happened so the next suggestions build on it.">Ran it:</span>' +
      buttons +
      '<span class="hunt-report-msg" aria-live="polite"></span></div>'
    );
  }

  function paint(ctl, outcome, text, isError) {
    ctl.querySelectorAll(".hunt-report-btn").forEach(function (b) {
      b.setAttribute("aria-pressed", b.dataset.outcome === outcome ? "true" : "false");
    });
    var msg = ctl.querySelector(".hunt-report-msg");
    if (msg) {
      msg.textContent = text || "";
      msg.classList.toggle("hunt-report-err", !!isError);
    }
  }

  function refreshControl(ctl) {
    var meta = ctl._huntMeta && ctl._huntMeta();
    if (!meta) return;
    var o = recordedFor(meta.language, meta.query);
    paint(ctl, o, o ? "Recorded: " + WORDS[o] : "");
  }

  function report(ctl, outcome) {
    var meta = ctl._huntMeta && ctl._huntMeta();
    var caseId = caseIdOf();
    if (!meta || !caseId) return;
    if (!String(meta.query || "").trim()) {
      paint(ctl, "", "the query is empty", true);
      return;
    }
    var body = {
      query: meta.query,
      outcome: outcome,
      title: meta.title || "",
      source: meta.source || "fleet",
      language: meta.language || "vql",
      mitreTechniques: meta.mitreTechniques || [],
    };
    if (meta.coverage) body.coverage = meta.coverage;
    ctl.querySelectorAll(".hunt-report-btn").forEach(function (b) { b.disabled = true; });
    paint(ctl, outcome, "saving…");
    fetch("/cases/" + encodeURIComponent(caseId) + "/hunt-outcomes/report", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .catch(function (e) { return { ok: false, j: { error: e.message } }; })
      .then(function (res) {
        ctl.querySelectorAll(".hunt-report-btn").forEach(function (b) { b.disabled = false; });
        if (caseIdOf() !== caseId || !ctl.isConnected) return; // the analyst moved on
        if (!res.ok) {
          refreshControl(ctl);
          paint(ctl, recordedFor(body.language, body.query), (res.j && res.j.error) || "could not record the outcome", true);
          return;
        }
        if (ledgerCase === caseId) ledger[keyOf(body.language, body.query)] = outcome;
        var now = ctl._huntMeta && ctl._huntMeta();
        // The query was edited while it saved: show what is recorded for the text on screen instead.
        if (now && keyOf(now.language, now.query) !== keyOf(body.language, body.query)) refreshControl(ctl);
        else paint(ctl, outcome, "Recorded: " + WORDS[outcome] + " ✓");
      });
  }

  // Wire every control under `root` whose card matches `cardSelector`. `metaOf(card)` is read at click
  // time, so an edited query is what gets recorded.
  function wireHuntReport(root, cardSelector, metaOf) {
    if (!root) return;
    root.querySelectorAll(cardSelector).forEach(function (card) {
      var ctl = card.querySelector(".hunt-report");
      if (!ctl || ctl.dataset.wired) return;
      ctl.dataset.wired = "1";
      ctl._huntMeta = function () { return metaOf(card); };
      ctl.addEventListener("click", function (e) {
        e.stopPropagation(); // a playbook card is draggable and its head toggles
        var b = e.target.closest && e.target.closest(".hunt-report-btn");
        if (b && !b.disabled) report(ctl, b.dataset.outcome);
      });
      // Editing the query makes it a different hunt: show what is recorded for the new text, if anything.
      card.querySelectorAll("textarea").forEach(function (t) {
        t.addEventListener("input", function () { refreshControl(ctl); });
      });
      refreshControl(ctl);
    });
  }

  // The meta of a VQL suggestion card: its (edited) VQL from `#<qPrefix><idx>`, the suggestion `s`, and
  // the live-snapshot box `snapCls`, so an empty snapshot is never recorded as a miss (#803).
  function huntVqlCardMeta(container, card, qPrefix, snapCls, s, source) {
    var idx = card.dataset.idx;
    var sug = s || {};
    var q = document.getElementById(qPrefix + idx);
    var snap = typeof huntSnapshotCtx === "function" ? huntSnapshotCtx(container, snapCls, idx) : {};
    return {
      query: q ? q.value : sug.vql,
      title: sug.title,
      source: source,
      language: "vql",
      mitreTechniques: sug.mitreTechniques || [],
      coverage: snap.coverage,
    };
  }

  // The 🔍 hunt modal's query cards (dashboard-sigma-hunt.js): platform key -> query language. The rule
  // cards (Sigma, YARA, Suricata) are not queries an analyst "runs", so they get no control.
  var PIVOT_LANGUAGES = { velociraptor: "vql", defender: "kql-device", elastic: "esql", splunk: "spl", crowdstrike: "cql" };
  // One card per indicator and language: the one-client notebook VQL card gets none, or marking both
  // VQL cards empty would count one pivot as two misses.
  function huntPivotLanguage(key, tool) {
    if (key === "velociraptor" && !String(tool || "").startsWith("Velociraptor — hunt")) return "";
    return PIVOT_LANGUAGES[key] || "";
  }

  // `label` is "" (and `techniques` empty) for a row taken from the super-timeline: nothing read from
  // it may reach the PRIOR HUNTS prompt (CLAUDE.md §7), so the run is recorded under a fixed title.
  function wirePivotHuntReport(body, textOf, label, techniques) {
    var title = label ? "Indicator pivot: " + label : "Indicator pivot hunt";
    wireHuntReport(body, ".hunt-card[data-lang]", function (card) {
      var query = textOf(card.dataset.idx);
      var lang = card.dataset.lang;
      // A pivot VQL that only reads live state (pslist, netstat, glob…) is a snapshot: empty ≠ miss (#803).
      var live = lang === "vql" && typeof vqlReadsLiveState === "function" && vqlReadsLiveState(query);
      return {
        query: query,
        title: title,
        source: "fleet",
        language: lang,
        mitreTechniques: techniques || [],
        coverage: live ? "snapshot" : undefined,
      };
    });
  }

  window.huntPivotLanguage = huntPivotLanguage;
  window.wirePivotHuntReport = wirePivotHuntReport;
  window.huntVqlCardMeta = huntVqlCardMeta;
  window.huntQueryFingerprint = huntQueryFingerprint;
  window.huntReportHtml = huntReportHtml;
  window.wireHuntReport = wireHuntReport;
  window.setHuntReportLedger = setHuntReportLedger;
})();
