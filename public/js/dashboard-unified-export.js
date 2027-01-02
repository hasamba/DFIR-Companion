// Unified export menu — one button offering every export the case supports (#415 tier 3).
//
// WIRING ONLY, plus two download helpers: the Timesketch JSONL exports must tell the analyst how many
// undated rows they left out (#957), which a bare navigation cannot do; and the buffered exports
// (Word report, deck, CSV, ATT&CK layer, STIX) must show a refusal on the status line instead of
// replacing the dashboard with the raw JSON error (#3646). The module publishes only its initializer.
(function () {
  // The file name the server chose: RFC 5987 `filename*=UTF-8''…` first, then `filename="…"`.
  function dispositionFilename(header, fallback) {
    const value = header || "";
    const star = /filename\*=UTF-8''([^;]+)/i.exec(value);
    if (star) {
      try {
        return decodeURIComponent(star[1].trim());
      } catch {
        // malformed escape: fall through to the plain name
      }
    }
    const plain = /filename="([^"]+)"/i.exec(value);
    return plain ? plain[1] : fallback;
  }

  function saveBlob(blob, name) {
    const href = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = href;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(href);
  }

  // Why the server refused a request, as status-line text (#3646, #3649): a marked busy answer says
  // so; anything else shows the server's own `error` text, or the HTTP status when the body has none.
  async function refusalOf(r) {
    if (window.dfirServerBusy && window.dfirServerBusy(r)) {
      return { busy: true, text: "server busy — try again in a moment" };
    }
    const body = await r.json().catch(() => ({}));
    return { busy: false, text: (body && body.error) || "HTTP " + r.status };
  }

  // POST /report's answer: the written paths, or an Error carrying the server's refusal (#3649).
  async function reportPathsOf(r) {
    if (r.ok) return r.json();
    throw new Error((await refusalOf(r)).text);
  }

  // Fetch a buffered export and save it, keeping the analyst on the dashboard (#3646). A refusal
  // (413 too large, 503 server busy, any error) goes on the status line as text, never as a page.
  // `busyRetry: false` opts out of the panel retry wrapper: an export says "busy" here, once.
  function downloadViaFetch(url, fallbackName, label) {
    const status = document.getElementById("status");
    status.textContent = `generating ${label}…`;
    fetch(url, { busyRetry: false })
      .then(async (r) => {
        if (r.ok) {
          const name = dispositionFilename(r.headers.get("Content-Disposition"), fallbackName);
          saveBlob(await r.blob(), name);
          status.textContent = `${label} downloaded`;
        } else {
          const refusal = await refusalOf(r);
          status.textContent = `${label} ${refusal.busy ? "not started" : "failed"}: ${refusal.text}`;
        }
      })
      .catch((err) => (status.textContent = `${label} failed: ` + err.message));
  }

  // Start a Timesketch JSONL download and report the rows it leaves out. Timesketch requires a
  // time per event, so the server omits undated rows; the download itself stays a plain navigation
  // (the browser streams it to disk — a super-timeline can be large), and the count comes from one
  // request made just before, put on the status line where the analyst is looking (#957).
  function downloadTimesketchJsonl(caseId, scope) {
    const status = document.getElementById("status");
    const url =
      scope === "super" ? `/cases/${caseId}/super-timeline.jsonl` : `/cases/${caseId}/timeline.jsonl`;
    status.textContent = "checking Timesketch export…";
    fetch(`/cases/${caseId}/timesketch-omitted?scope=${scope}`)
      .then((r) => (r.ok ? r.json() : {}))
      .catch(() => ({}))
      .then((preview) => {
        const omitted = Number(preview.omitted || 0);
        status.textContent =
          "Timesketch JSONL downloading" +
          (omitted > 0
            ? ` — ${omitted} undated row${omitted === 1 ? "" : "s"} left out (Timesketch requires a time; they stay in the Companion)`
            : "");
        window.location.href = url;
      });
  }

  // The evidence-safety warning the server returns with a generated report (#1006): the export
  // shipped, the same warning is stamped into the document and on the activity log, and this puts
  // it on the status line where the analyst is looking.
  function evidenceSafetyNote(paths) {
    const lines = paths && Array.isArray(paths.evidenceSafety) ? paths.evidenceSafety : [];
    return lines.length ? " — \u26A0 evidence-safety warning: " + lines.join("; ") : "";
  }

  // The statements the inline block ran at module scope, in their original order.
  function initUnifiedExport() {
    // ── Unified export menu ───────────────────────────────────────────────────
    document.getElementById("exportSelect").onchange = (e) => {
      const sel = e.target;
      const action = sel.value;
      sel.value = ""; // reset to the "Export…" placeholder
      const caseId = document.getElementById("caseId").value.trim();
      if (!action || !caseId) return;
      const c = encodeURIComponent(caseId);
      if (action === "report") {
        document.getElementById("status").textContent = "generating report…";
        document.getElementById("reportLinks").innerHTML = "";
        fetch(`/cases/${c}/report`, { method: "POST" })
          .then(reportPathsOf)
          .then((paths) => {
            document.getElementById("status").textContent = "report written" + evidenceSafetyNote(paths);
            if (!globalThis.DfirCaseGone?.(caseId))
              document.getElementById("reportLinks").innerHTML =
              `<a href="/cases/${c}/report/report.html" target="_blank" rel="noopener">Open HTML</a>` +
              ` · <a href="/cases/${c}/report/report.html?download=1">Download HTML</a>` +
              ` · <a href="/cases/${c}/report/report.html?print=1" target="_blank" rel="noopener">Print / Save as PDF</a>` +
              ` · <a href="/cases/${c}/report/report.md?download=1">Download Markdown</a>`;
          })
          .catch(
            (err) =>
              (document.getElementById("status").textContent =
                "report failed: " + err.message),
          );
      } else if (action === "report-pdf") {
        // PDF = generate the report, then open the print-styled HTML which auto-triggers the
        // browser print dialog ("Save as PDF"). Open the tab synchronously (within this click
        // gesture) so it isn't pop-up-blocked, then point it at the print view once generated.
        const printUrl = `/cases/${c}/report/report.html?print=1`;
        const win = window.open("about:blank", "_blank");
        document.getElementById("status").textContent = "generating report…";
        document.getElementById("reportLinks").innerHTML = "";
        fetch(`/cases/${c}/report`, { method: "POST" })
          .then(reportPathsOf)
          .then((paths) => {
            document.getElementById("status").textContent =
              "report written — opening print dialog" + evidenceSafetyNote(paths);
            if (win && !win.closed) win.location.href = printUrl;
            else window.open(printUrl, "_blank", "noopener");
            if (!globalThis.DfirCaseGone?.(caseId))
              document.getElementById("reportLinks").innerHTML =
              `<a href="${printUrl}" target="_blank" rel="noopener">Print / Save as PDF</a>` +
              ` · <a href="/cases/${c}/report/report.html" target="_blank" rel="noopener">Open HTML</a>` +
              ` · <a href="/cases/${c}/report/report.md?download=1">Download Markdown</a>`;
          })
          .catch((err) => {
            if (win && !win.closed) win.close();
            document.getElementById("status").textContent =
              "report failed: " + err.message;
          });
      } else if (action === "report-docx") {
        // On-demand .docx — the server generates the binary fresh per request; no on-disk file.
        downloadViaFetch(`/cases/${c}/report.docx`, `report-${caseId}.docx`, "Word report");
      } else if (action === "present-html") {
        // Standalone, self-contained presentation deck (#177) — an offline HTML slide deck.
        downloadViaFetch(`/cases/${c}/present/export`, `presentation-${caseId}.html`, "presentation");
      } else if (action === "timeline-csv") {
        downloadViaFetch(`/cases/${c}/incident-timeline.csv`, `incident-timeline-${caseId}.csv`, "timeline CSV");
      } else if (action === "attack-layer") {
        // On-demand ATT&CK Navigator layer (JSON) — import at mitre-attack.github.io/attack-navigator.
        downloadViaFetch(`/cases/${c}/attack-layer.json`, `attack-layer-${caseId}.json`, "ATT&CK layer");
      } else if (action === "timesketch-jsonl") {
        downloadTimesketchJsonl(c, "forensic");
      } else if (action === "timesketch-jsonl-super") {
        downloadTimesketchJsonl(c, "super");
      } else if (action === "stix") {
        // On-demand STIX 2.1 bundle (JSON) — import into any TIP (OpenCTI, MISP, Anomali…).
        downloadViaFetch(`/cases/${c}/export/stix`, `stix-${caseId}.json`, "STIX bundle");
      } else if (action === "ioc-blocklist") {
        openIocBlocklist();
      } else if (action === "redacted") {
        openRedactedExport();
      } else if (action === "save-template") {
        openSaveTemplate();
      } else if (action === "report-versions") {
        openReportVersions();
      } else if (action === "analysis-runs") {
        openAnalysisRuns();
      }
    };
  }

  window.downloadViaFetch = downloadViaFetch;
  window.initUnifiedExport = initUnifiedExport;
})();
