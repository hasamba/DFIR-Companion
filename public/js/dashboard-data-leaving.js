// Data leaving the network (#3235).
//
// How much data left, from which host, to where — added up in code from the byte counters the
// importers recorded (Zeek conn, AWS/Azure/GCP flow logs, VMConnection, nfdump, SRUM, rclone run
// summaries). No AI. Every number opens the events behind it; a forensic-timeline row can be jumped
// to, a raw (super-timeline) row is shown here. A host with no byte telemetry reads "volume unknown",
// never 0 B. Internal destinations are not counted, and two sources measuring one path are not added.
//
// An IIFE for the same reason as js/dashboard-sensitive-access.js: this feature owns state.
// NOT AN ES MODULE: the inline script calls the published name below by bare name.
(function () {
  let summary = null;
  let currentCaseId = "";
  let loadGen = 0;
  let status = "loading"; // "loading" | "loaded" | "error"
  let errorText = "";
  const openLists = new Set(); // evidence lists the analyst opened, by key
  let evidence = new Map(); // key -> { label, refs, count }

  const muted = (t) => `<span data-safe-style="color:var(--text-muted)">${t}</span>`;

  function fmtBytes(n) {
    if (typeof n !== "number" || !isFinite(n)) return "—";
    if (n < 1024) return `${n} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v.toFixed(1)} ${units[i]}`;
  }

  function exact(n) {
    return typeof n === "number" ? `${String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",")} bytes` : "";
  }

  function dlWhen(t) {
    return t ? esc(String(t).slice(0, 19).replace("T", " ")) : "—";
  }

  // A number that opens its events. `key` names the list in the evidence registry.
  function numberButton(key, bytes, opts) {
    const o = opts || {};
    const tags = `${o.estimate ? " ~" : ""}${o.partial ? " (partial)" : ""}`;
    const label = o.text != null ? o.text : fmtBytes(bytes);
    return `<button type="button" class="dl-num" data-dl-ev="${esc(key)}" title="${esc(exact(bytes))} — show the events behind this number" data-safe-style="font:inherit;font-weight:600;background:none;border:none;color:var(--accent);cursor:pointer;padding:0;text-decoration:underline dotted">${esc(label)}${esc(tags)}</button>`;
  }

  function register(key, label, refs, count) {
    evidence.set(key, { label, refs: refs || [], count: count || (refs || []).length });
    return key;
  }

  function evidenceRows(key, colspan) {
    if (!openLists.has(key)) return "";
    const e = evidence.get(key);
    if (!e) return "";
    const rows = e.refs
      .map(
        (r) =>
          `<tr><td>${dlWhen(r.timestamp)}</td><td>${esc(r.source)}</td><td title="${esc(exact(r.bytes))}">${r.bytes != null ? esc(fmtBytes(r.bytes)) : "—"}</td><td>${esc(r.description)}</td><td>${
            r.inForensic
              ? `<button type="button" data-dl-jump="${esc(r.id)}" data-safe-style="font-size:11px">jump</button>`
              : muted("raw record — search the Super-Timeline for <code>" + esc(r.id) + "</code>")
          }</td></tr>`,
      )
      .join("");
    const more = e.count > e.refs.length ? `<div data-safe-style="color:var(--text-muted)">Showing ${e.refs.length} of ${e.count} event${e.count === 1 ? "" : "s"}.</div>` : "";
    return `<tr class="dl-evidence"><td colspan="${colspan}" data-safe-style="background:var(--bg-secondary, rgba(127,127,127,.06));padding:6px 10px">
      <div data-safe-style="font-size:12px;margin-bottom:4px"><b>Events behind ${esc(e.label)}</b></div>
      <table data-safe-style="font-size:11px;width:100%"><thead><tr><th>Time</th><th>Source</th><th>Bytes</th><th>Event</th><th></th></tr></thead><tbody>${rows}</tbody></table>${more}</td></tr>`;
  }

  function sourcesCell(bySource) {
    if (!bySource || !bySource.length) return "—";
    if (bySource.length === 1) return esc(bySource[0].source);
    return (
      bySource.map((s) => `${esc(s.source)} ${esc(fmtBytes(s.bytes))}`).join("<br>") +
      `<br>${muted("measured separately; the larger is shown, not the sum")}`
    );
  }

  function hostCell(host, basis) {
    if (basis === "address") return `<code>${esc(host)}</code> ${muted("(address, not matched to a host name)")}`;
    if (basis === "not-recorded") return muted(esc(host));
    return esc(host);
  }

  function destinationsTable(s) {
    if (!s.destinations.length) return "";
    const body = s.destinations
      .map((d, i) => {
        const refs = s.rows.filter((r) => r.destination === d.destination).flatMap((r) => r.evidence);
        const key = register(`d${i}`, `${d.destination}`, refs, d.evidenceCount);
        return `<tr><td><code>${esc(d.destination)}</code></td><td>${numberButton(key, d.bytes, { estimate: d.estimate })}</td><td>${d.hosts.map(esc).join(", ")}</td><td>${d.sources.map(esc).join(", ")}</td><td>${dlWhen(d.first)}</td><td>${dlWhen(d.last)}</td></tr>${evidenceRows(key, 6)}`;
      })
      .join("");
    return `<h3 data-safe-style="font-size:13px;margin:12px 0 4px">External destinations</h3>
      <table data-safe-style="font-size:12px;width:100%"><thead><tr><th>Destination</th><th>Bytes out</th><th>From</th><th>Sources</th><th>First</th><th>Last</th></tr></thead><tbody>${body}</tbody></table>`;
  }

  function rowsTable(s) {
    if (!s.rows.length) return "";
    const body = s.rows
      .map((r, i) => {
        const key = register(`r${i}`, `${r.host} → ${r.destination}`, r.evidence, r.evidenceCount);
        const ports = r.ports.length ? `:${r.ports.slice(0, 5).join(",")}${r.ports.length > 5 ? "…" : ""}` : "";
        return `<tr><td>${hostCell(r.host, r.hostBasis)}</td><td>${r.process ? esc(r.process) : "—"}</td><td><code>${esc(r.destination)}${esc(ports)}</code></td><td>${numberButton(key, r.bytes, r)}</td><td>${sourcesCell(r.bySource)}</td><td>${dlWhen(r.first)}</td><td>${dlWhen(r.last)}</td></tr>${evidenceRows(key, 7)}`;
      })
      .join("");
    return `<h3 data-safe-style="font-size:13px;margin:12px 0 4px">By host, process and destination</h3>
      <table data-safe-style="font-size:12px;width:100%"><thead><tr><th>Host</th><th>Process / application</th><th>Destination</th><th>Bytes out</th><th>Sources</th><th>First</th><th>Last</th></tr></thead><tbody>${body}</tbody></table>`;
  }

  function undirectedTable(s) {
    if (!s.undirected.length) return "";
    const body = s.undirected
      .map((u, i) => {
        const key = register(`u${i}`, `${u.host} ${u.process || u.source}`, u.evidence, u.evidenceCount);
        return `<tr><td>${hostCell(u.host, u.hostBasis)}</td><td>${u.process ? esc(u.process) : "—"}</td><td>${esc(u.source)}</td><td>${numberButton(key, u.bytes, u)}</td><td>${u.intervals ? esc(String(u.intervals)) : "—"}</td><td>${dlWhen(u.first)}</td><td>${dlWhen(u.last)}</td></tr>${evidenceRows(key, 7)}`;
      })
      .join("");
    return `<h3 data-safe-style="font-size:13px;margin:12px 0 4px">Volume with no recorded destination</h3>
      <div data-safe-style="font-size:12px;color:var(--text-muted);margin-bottom:4px">SRUM counts bytes per application and an rclone run summary counts what the run moved; neither records where the data went, and SRUM includes local-network traffic. Never added to a destination above.</div>
      <table data-safe-style="font-size:12px;width:100%"><thead><tr><th>Host</th><th>Process / application</th><th>Source</th><th>Bytes sent</th><th>Intervals</th><th>First</th><th>Last</th></tr></thead><tbody>${body}</tbody></table>`;
  }

  function stagingTable(s) {
    if (!s.staging.length) return "";
    const ref = (r) =>
      `${dlWhen(r.timestamp)} <button type="button" data-dl-jump="${esc(r.id)}" data-safe-style="font-size:11px">jump</button><br>${muted(esc(r.description))}`;
    const body = s.staging
      .map((l) => `<tr><td>${esc(l.host)}</td><td>${ref(l.archive)}</td><td>${ref(l.upload)}</td><td>${esc(String(l.minutesBetween))} min</td></tr>`)
      .join("");
    return `<h3 data-safe-style="font-size:13px;margin:12px 0 4px">Staged archives and the upload that followed</h3>
      <div data-safe-style="font-size:12px;color:var(--text-muted);margin-bottom:4px">The pairing the exfiltration-correlation pass made: an upload and the host's earliest archive staging in the window before it. A time association — it does not show that this archive's contents were the upload.</div>
      <table data-safe-style="font-size:12px;width:100%"><thead><tr><th>Host</th><th>Archive staged</th><th>Upload</th><th>Gap</th></tr></thead><tbody>${body}</tbody></table>`;
  }

  function hostsTable(s) {
    if (!s.hosts.length) return "";
    const body = s.hosts
      .map((h) => `<tr><td>${esc(h.host)}</td><td>${h.state === "outbound" ? `<b>${esc(fmtBytes(h.bytesOut))}</b> ${muted(esc(h.note))}` : esc(h.note)}</td></tr>`)
      .join("");
    return `<h3 data-safe-style="font-size:13px;margin:12px 0 4px">Per host</h3>
      <table data-safe-style="font-size:12px;width:100%"><thead><tr><th>Host</th><th>Data leaving</th></tr></thead><tbody>${body}</tbody></table>`;
  }

  function paintDataLeaving() {
    const el = document.getElementById("dataLeavingPanel");
    if (!el) return;
    if (status === "loading") {
      el.innerHTML = muted("Adding up the byte counters…");
      return;
    }
    if (status === "error") {
      el.innerHTML = `<span data-safe-style="color:var(--danger, #b00)">Could not load the data-leaving summary: ${esc(errorText)}</span>`;
      return;
    }
    const s = summary;
    evidence = new Map();
    const head = s.destinations.length
      ? `<div data-safe-style="font-size:14px"><b>${esc(fmtBytes(s.totalOut))}${s.estimate ? " ~" : ""}</b> left for ${esc(String(s.destinationCount))} external destination${s.destinationCount === 1 ? "" : "s"} ${muted(esc(exact(s.totalOut)))}</div>`
      : `<div data-safe-style="font-size:14px">${s.counts.byteRows ? "No bytes to an external destination are recorded." : "No byte telemetry in this case yet: import Zeek conn logs, flow logs (AWS, Azure, GCP), VMConnection, nfdump, SRUM or an rclone log."}</div>`;
    const notes = s.notes.length ? `<ul data-safe-style="font-size:12px;color:var(--text-muted);margin:6px 0 0 18px">${s.notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>` : "";
    el.innerHTML = head + notes + destinationsTable(s) + rowsTable(s) + undirectedTable(s) + stagingTable(s) + hostsTable(s);
    el.querySelectorAll("button[data-dl-ev]").forEach((b) =>
      b.addEventListener("click", () => {
        const k = b.getAttribute("data-dl-ev");
        if (openLists.has(k)) openLists.delete(k);
        else openLists.add(k);
        paintDataLeaving();
      }),
    );
    el.querySelectorAll("button[data-dl-jump]").forEach((b) =>
      b.addEventListener("click", () => {
        if (typeof jumpToEvent === "function") jumpToEvent(b.getAttribute("data-dl-jump"), "That event is not in the loaded forensic timeline.");
      }),
    );
  }

  function loadDataLeaving(caseId) {
    currentCaseId = caseId;
    summary = null;
    openLists.clear();
    status = "loading";
    paintDataLeaving();
    const gen = ++loadGen;
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("dataLeaving", caseId)) return; // #2854 hidden: load on reveal
    fetch(`/cases/${encodeURIComponent(caseId)}/data-leaving`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((d) => {
        if (currentCaseId !== caseId || loadGen !== gen) return;
        if (!d || !Array.isArray(d.destinations)) throw new Error("unexpected response");
        summary = d;
        status = "loaded";
        paintDataLeaving();
      })
      .catch((err) => {
        if (currentCaseId !== caseId || loadGen !== gen) return;
        errorText = String((err && err.message) || err);
        status = "error";
        paintDataLeaving();
      });
  }

  window.loadDataLeaving = loadDataLeaving;
})();
