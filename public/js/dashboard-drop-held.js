// Hunt result files held over the size limits (#2746, #2755) — the #dropHeld banner and its
// single-flight re-poll (#3486). Moved out of dashboard-import-changes.js, which owns the drop-folder
// banners and calls in here: loadDropStatus() asks for the list, and its case reset retires it.
// NOT AN ES MODULE: published as window.loadDropHeld / window.resetDropHeld.
(function () {
  "use strict";

  const heldOnScreen = (caseId) => {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  };
  function hideHeldBanner() {
    const el = document.getElementById("dropHeld");
    if (!el) return;
    el.innerHTML = "";
    el.style.display = "none";
  }
  // #2933: a decision's answer paints only in the generation it was sent in; a reset moves it.
  let heldGen = 0;
  const heldLive = (caseId, gen = heldGen) => () => gen === heldGen && heldOnScreen(caseId);

  // Hunt-zip result files held over the size limits (#2746): their own banner (#dropHeld), so the raw
  // tool prompt above and this one never hide each other. A held file appears without any import
  // finishing, so the list re-polls every 30 s while a case is open (a small GET).
  //
  // SINGLE-FLIGHT (#3486): at most one held read is out at a time. A call while one is out (the
  // 30 s timer, a drop-status refresh, the refresh after a decision) sends nothing; it marks the
  // list stale, and one fresh read goes out as soon as the current one lands, so a decision is
  // never answered by a read that started before it. The 30 s timer is armed only after a read
  // lands, so a stalled read never queues another behind it. A case switch or reset moves heldSeq
  // on, which retires the old read: it paints nothing, re-polls nothing and blocks nothing.
  let heldTimer = null;
  let heldCase = null;
  let heldSeq = 0;
  let heldBusySeq = 0; // the heldSeq of the read on the wire, 0 when none
  let heldBusyCase = null; // the case that read is for: another case's read never blocks this one
  let heldStale = false; // a call arrived while that read was out
  function loadDropHeld(caseId) {
    if (!heldOnScreen(caseId)) return; // #2904: a late caller for a case the analyst has left
    clearTimeout(heldTimer);
    if (heldCase !== caseId) {
      heldCase = caseId;
      hideHeldBanner();
    }
    if (heldBusySeq !== 0 && heldBusySeq === heldSeq && heldBusyCase === caseId) {
      heldStale = true;
      return;
    }
    const seq = ++heldSeq;
    heldBusySeq = seq;
    heldBusyCase = caseId;
    heldStale = false;
    fetch(`/cases/${encodeURIComponent(caseId)}/drop/held`)
      // An error answer's body is read too, so the single-flight guard holds until it has landed.
      .then((r) => (r.ok ? r.json() : r.text().then(() => null)))
      .then((d) => seq === heldSeq && heldOnScreen(caseId) && renderDropHeld(caseId, d))
      .catch(() => {})
      .then(() => afterHeldRead(caseId, seq));
  }
  function afterHeldRead(caseId, seq) {
    if (heldBusySeq === seq) heldBusySeq = 0;
    if (seq !== heldSeq || !heldOnScreen(caseId)) return; // retired by a switch or a reset
    if (heldStale) return heldBackground(caseId);
    heldTimer = setTimeout(() => {
      const open = (document.getElementById("caseId").value || "").trim();
      if (open === caseId) heldBackground(caseId);
    }, 30000);
  }
  // #3620: the re-poll and the trailing re-read run by themselves, so they take a page-wide background
  // lane (never abandoned: the single-flight guard above waits for the read to land). An analyst's
  // Import or Dismiss still re-reads at once.
  function heldBackground(caseId) {
    if (typeof dfirBackgroundRead === "function") dfirBackgroundRead("dropHeld", () => loadDropHeld(caseId));
    else loadDropHeld(caseId);
  }
  const heldMb = (n) => (Number(n) / 1048576).toFixed(Number(n) < 10485760 ? 1 : 0);
  function heldWhy(f) {
    if (!f.limitMb) return "over the size limit";
    return f.reason === "host"
      ? `one PC's file over the ${f.limitMb} MB limit`
      : `a file with several PCs over the ${f.limitMb} MB limit`;
  }
  // #2755: every held result is a file in drop/_held/ (from a zip, a bundle hunt, or a dropped file).
  function renderDropHeld(caseId, d) {
    const el = document.getElementById("dropHeld");
    if (!el) return;
    const rows = (d && d.files) || [];
    if (!rows.length) {
      el.style.display = "none";
      el.innerHTML = "";
      return;
    }
    const n = rows.length;
    const list = rows
      .map(
        (f, i) =>
          `<div class="rb-files"><b>${esc(f.artifact || f.rel.split("/").pop())}</b> — ${esc(f.host || "several PCs")}, ` +
          `${heldMb(f.size)} MB · ${esc(heldWhy(f))} <code>${esc(f.rel)}</code> ` +
          `<button class="rb-yes" data-held="${i}" data-held-act="import">Import anyway</button>` +
          `<button class="rb-no" data-held="${i}" data-held-act="skip">Skip</button></div>`,
      )
      .join("");
    // #2805: the title states both limits (each file is judged on its own, never summed across PCs) and
    // carries the bulk buttons, so they are visible without scrolling past every held row.
    const lim = (d && d.limits) || {};
    const limText = (mb) => (Number(mb) > 0 ? `${mb} MB` : "no limit");
    el.style.display = "block";
    el.innerHTML =
      `<div class="rb-head">📥 ${n} hunt result file${n !== 1 ? "s" : ""} held — each is larger than ` +
      `${esc(limText(lim.hostMb))} (a file from one PC) or ${esc(limText(lim.totalMb))} (a file with several PCs)` +
      `<button class="rb-yes" id="heldImportAll">Import all anyway</button>` +
      `<button class="rb-no" id="heldSkipAll">Skip all</button></div>` +
      `<div class="rb-files">They wait in drop/_held/. Very large artifacts are usually noise: post-process ` +
      `them in a Velociraptor notebook (keep only the rows and columns you need) and drop the smaller result ` +
      `into drop/. Import anyway imports the held file; Skip moves it to drop/_skipped/ (move it back into ` +
      `drop/ to import it later).</div>` +
      list;
    const send = (picked, decision) => {
      const all = picked.map((f) => ({ rel: f.rel, decision }));
      const chunks = [];
      for (let i = 0; i < all.length; i += 500) chunks.push(all.slice(i, i + 500));
      el.querySelectorAll("button").forEach((b) => (b.disabled = true));
      const live = heldLive(caseId);
      chunks
        .reduce(
          (p, c) =>
            p.then(() =>
              fetch(`/cases/${encodeURIComponent(caseId)}/drop/held/decide`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ decisions: c }),
              }).then((r) => {
                if (!r.ok) return r.json().then((j) => Promise.reject(new Error((j && j.error) || r.status)));
              }),
            ),
          Promise.resolve(),
        )
        .then(() => {
          if (!live()) return; // #2933: the analyst switched case, or cancelled and reopened it
          document.getElementById("status").textContent =
            decision === "import"
              ? "Held files moved back into drop/ — they import on the next drop sweep"
              : "Held files moved to drop/_skipped/";
        })
        .catch((e) => {
          if (live()) document.getElementById("status").textContent = "could not record the decision: " + e.message;
        })
        .then(() => live() && loadDropHeld(caseId)); // #3486 review: a retired decision re-polls nothing
    };
    el.querySelectorAll("button[data-held]").forEach((b) => {
      b.onclick = () => send([rows[Number(b.dataset.held)]], b.dataset.heldAct);
    });
    document.getElementById("heldImportAll").onclick = () => send(rows, "import");
    document.getElementById("heldSkipAll").onclick = () => send(rows, "skip");
  }

  // Called by dashboard-import-changes.js's case reset (a switch to another case, or a cancel).
  function resetDropHeld(caseId) {
    heldSeq++;
    heldGen++;
    heldCase = caseId;
    clearTimeout(heldTimer);
    hideHeldBanner();
  }

  window.loadDropHeld = loadDropHeld;
  window.resetDropHeld = resetDropHeld;
})();
