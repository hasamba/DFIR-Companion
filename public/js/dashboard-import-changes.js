// Last-import change tracking — what the most recent import actually added — extracted from
// dashboard.html (issue #415, tier 3).
//
// Three escapes, all of them READS from the page's two render paths: newEventKeys.has(evKey(e))
// in the event list and newIocKeys.has(i.value) in the IOC table. Both renderers are page core
// machinery and stay there, so what crosses the boundary is a question, not a variable:
// isNewEvent() and isNewIoc(). That also makes the missing-module answer the safe one — a stub
// returns falsy, so the NEW badge simply does not appear. It drops a decoration, never an event.
//
// Nothing here runs at load, so there is no initializer: the panel is drawn by loadImportMeta(),
// which the refresh fan-out already calls.
(function () {
  "use strict";

  // The import analog of the synthesis what-changed view above: banners (above the Forensic
  // Timeline and above the IOCs) showing when the last import ran and how many events / IOCs it
  // added, plus per-row "new" highlights keyed the SAME way the server computed each diff (events
  // by normalized time+description+short host — see timelineDiff.ts; IOCs by exact value — see iocsDiff.ts).
  // The key sets are rebuilt whenever import-meta loads, then both lists are re-rendered.
  const CAP_IMPORT_LIST = 50; // how many added items to list in a banner detail
  let newEventKeys = new Set();
  let newIocKeys = new Set();
  const evNorm = (s) =>
    String(s == null ? "" : s)
      .trim()
      .toLowerCase()
      .replace(/\s+/g, " ");
  // #3951: the short host joins the key as the server's keyOf adds it (analysis/hostShortKey.ts): an
  // address whole, a name by its first DNS label; a row with no host keeps the two-part key.
  const evHost = (asset) => {
    const s = typeof asset === "string" ? asset.trim().toLowerCase() : "";
    if (!s || s.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s)) return s;
    return s.split(".")[0].trim();
  };
  const evKey = (e) => {
    const base = `${evNorm(e.timestamp)}|${evNorm(e.description)}`;
    const host = evHost(e.asset);
    return host && base !== "|" ? `${base}|${host}` : base;
  };
  // #2904: is `caseId` still the case on screen? Fails open when there is no #caseId to read.
  function icOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  // #2904: hide a banner the previous case left, without repainting anything else.
  function hideBanner(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.innerHTML = "";
    el.style.display = "none";
  }
  // #2904: a load for another case drops the previous case's "new" rows and both banners at once
  // (no re-render — this case's render follows); only the newest answer for the case on screen paints.
  let importMetaCase = null;
  let importMetaSeq = 0;
  // #2933: an action's answer (held files, Run all, an upload's status lines) paints only in the
  // generation it was sent in; it moves when the owner changes (a cancel too), never on a same-case reload.
  let icGen = 0;
  const icLive = (caseId, gen = icGen) => () => gen === icGen && icOnScreen(caseId);
  // #2937: the raw-tool banner has its own owner and request number — not icGen, which the case's first
  // import-meta load moves; a switch or a cancel hides it and retires its pending tools read.
  let rawBannerCase = null, rawBannerSeq = 0;
  function clearImportMeta(caseId) {
    icGen++;
    importMetaCase = caseId;
    newEventKeys = new Set();
    newIocKeys = new Set();
    hideBanner("importMeta");
    hideBanner("iocImportMeta");
    retireRawBanner(caseId);
  }
  function retireRawBanner(caseId) {
    if (rawBannerCase !== caseId) (rawBannerCase = null), rawBannerSeq++, hideBanner("rawToolBanner");
  }
  // #2915: a cancelled or failed case load drops all three banners (and the "new" rows, and the held
  // list's re-poll); the next open — the same case included — reads them again.
  function onImportChangesReset(caseId) {
    if (rawBannerCase !== null) retireRawBanner(caseId); // #2937: at the switch itself, not at B's queued load
    // #2940: another case opening retires the rest at the switch too — this loader may never run for it.
    if (caseId !== null && caseId === importMetaCase) return;
    importMetaSeq++, dropSeq++;
    clearImportMeta(caseId);
    dropCase = caseId;
    dropDismissed = caseId === null ? new Set() : readDropDismissed(caseId);
    hideBanner("dropStatus");
    if (window.resetDropHeld) window.resetDropHeld(caseId); // retires the held read and its re-poll
    if (window.resetDropReview) window.resetDropReview(caseId); // #4334
  }
  const icListenReset = () =>
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onImportChangesReset);
  function loadImportMeta(caseId) {
    if (!icOnScreen(caseId)) return; // a late caller for a case the analyst has left
    icListenReset();
    if (importMetaCase !== caseId) clearImportMeta(caseId);
    const seq = ++importMetaSeq;
    fetch(`/cases/${caseId}/import-meta`)
      .then((r) => r.json())
      .then((m) => seq === importMetaSeq && icOnScreen(caseId) && renderImportMeta(m))
      .catch(() => {});
  }
  // Evidence drop folder (#auto-import inbox): show where to drop + the last sweep's result, and
  // list any files that failed (they sit in drop/_failed/). Backed by GET /cases/:id/drop-status.
  // #2904: same rule for the two drop-folder banners — their buttons act on the case they name.
  let dropCase = null;
  let dropSeq = 0;
  // Waiting files the analyst dismissed the raw-file banner for. They stay in drop/, so every later
  // sweep lists them again; Dismiss holds until a NEW file starts waiting. It is kept per case in
  // localStorage, so reopening the case or reloading the page does not raise the banner again.
  let dropDismissed = new Set();
  const dropDismissKey = (caseId) => `dfir.dropDismissed.${caseId}`;
  function readDropDismissed(caseId) {
    try {
      const v = JSON.parse(localStorage.getItem(dropDismissKey(caseId)) || "[]");
      return new Set(Array.isArray(v) ? v.filter((n) => typeof n === "string") : []);
    } catch {
      return new Set(); // storage blocked or the value is corrupt: the banner simply shows
    }
  }
  function writeDropDismissed(caseId, set) {
    try {
      if (set.size) localStorage.setItem(dropDismissKey(caseId), JSON.stringify([...set]));
      else localStorage.removeItem(dropDismissKey(caseId));
    } catch {
      // storage blocked: Dismiss still holds for this page session
    }
  }
  function loadDropStatus(caseId) {
    if (!icOnScreen(caseId)) return; // a late caller for a case the analyst has left
    icListenReset();
    if (dropCase !== caseId) {
      dropCase = caseId;
      dropDismissed = readDropDismissed(caseId);
      hideBanner("dropStatus");
    }
    const seq = ++dropSeq;
    fetch(`/cases/${caseId}/drop-status`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => seq === dropSeq && icOnScreen(caseId) && renderDropStatus(d))
      .catch(() => {});
    if (window.loadDropHeld) window.loadDropHeld(caseId); // drop/_held/ (dashboard-drop-held.js)
    if (window.loadDropEncrypted) window.loadDropEncrypted(caseId); // drop/_encrypted/ (#3336)
    if (window.loadDropReview) window.loadDropReview(caseId); // a large drop, by log type (#4334)
  }
  // The drop-folder auto-import feature stays fully enabled (the server poller keeps ingesting
  // cases/<id>/drop/); we deliberately do NOT surface its inbox/sweep banner in the dashboard —
  // EXCEPT the actionable "raw EVTX/PCAP awaiting an external tool" case (#211), which needs an
  // analyst decision (run a tool / configure one), so it's surfaced as a banner.
  // Drop-folder raw files awaiting a tool (#211): ONE batch prompt for the whole set — "N raw files
  // dropped, run tools on them? [Run all] [Dismiss]". A single POST runs every pending file through
  // its matching tool server-side. Files with no configured tool are noted (link to Settings).
  function renderDropStatus(d) {
    const el = document.getElementById("dropStatus");
    if (!el) return;
    // GET /cases/:id/drop-status wraps the record as { enabled, pollSeconds, dropPath, status }.
    const st = (d && d.status) || d || {};
    // A closed case never imports its drop files: say they wait, and offer nothing to run (#3957).
    const closed = d && d.closedCase;
    if (closed && closed.waitingCount > 0 && closed.warning) {
      el.style.display = "block";
      el.innerHTML = `<div class="rb-head">📥 ${esc(String(closed.warning))}</div>`;
      return;
    }
    const pending = st.pendingRawInputs || [];
    const names = pending.map((p) => p.relpath);
    // Forget files that left drop/, so one dropped again later raises the banner again.
    const kept = new Set(names.filter((n) => dropDismissed.has(n)));
    if (kept.size !== dropDismissed.size && dropCase) writeDropDismissed(dropCase, kept);
    dropDismissed = kept;
    if (!pending.length || names.every((n) => dropDismissed.has(n))) {
      el.style.display = "none";
      el.innerHTML = "";
      return;
    }
    const caseId = (document.getElementById("caseId").value || "").trim();
    const n = pending.length;
    // The server lists at most 200 waiting files but keeps the true total (#3647). Never trust it
    // below the rows on screen: an older server sends none, a restored archive may send anything.
    const total = Math.max(Number(st.pendingCount) || 0, n);
    const more = total - n;
    const anyConfigured = pending.some((p) => p.configured && p.suggestedTool);
    const files = pending
      .map((p) => `<code>${esc(p.relpath)}</code>`)
      .join(", ");
    el.style.display = "block";
    const head = more
      ? `<div class="rb-head">📥 ${total} raw files dropped — showing the first ${n} — run a tool on them?</div>`
      : `<div class="rb-head">📥 ${n} raw file${n !== 1 ? "s" : ""} dropped — run a tool on ${n !== 1 ? "them" : "it"}?</div>`;
    const rest = more
      ? `<div class="rb-files">The other ${more} ${more !== 1 ? "are" : "is"} listed after this run.</div>`
      : "";
    const body = `<div class="rb-files">${files}</div>${rest}`;
    const actions = anyConfigured
      ? `<button class="rb-yes" id="dropRunAll">Run tools on ${n !== 1 ? "these " + n + " files" : "this file"}</button><button class="rb-no" id="dropDismiss">Dismiss</button>`
      : `<div class="rb-files">No external tool is configured for ${n !== 1 ? "these file types" : "this file type"}.</div><button class="rb-yes" id="dropConfigure">Configure tools</button><button class="rb-no" id="dropDismiss">Dismiss</button>`;
    el.innerHTML = head + body + actions;
    const dis = document.getElementById("dropDismiss");
    if (dis)
      dis.onclick = () => {
        dropDismissed = new Set(names);
        writeDropDismissed(caseId, dropDismissed);
        el.style.display = "none";
      };
    const cfg = document.getElementById("dropConfigure");
    if (cfg) cfg.onclick = openToolsSettings;
    const runAll = document.getElementById("dropRunAll");
    if (runAll)
      runAll.onclick = () => {
        runAll.disabled = true;
        runAll.textContent = "Running…";
        const live = icLive(caseId);
        fetch(`/cases/${caseId}/drop/run-pending`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        })
          .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
          .then(({ ok, j }) => {
            if (!live()) return; // #2933
            if (!ok) {
              runAll.disabled = false;
              runAll.textContent = "Retry";
              document.getElementById("status").textContent =
                (j && j.error ? j.error : "run failed") +
                " — restart the companion server if this 404s";
              return;
            }
            const held = j.withheld || 0; // held by the drop review, part of skipped (#4350)
            const noTool = (j.skipped || 0) - held;
            document.getElementById("status").textContent =
              `Ran ${j.ran || 0} tool run${(j.ran || 0) === 1 ? "" : "s"}` +
              (j.failed ? `, ${j.failed} failed` : "") +
              (noTool > 0 ? `, ${noTool} skipped (no tool)` : "") +
              (held
                ? `, ${held} not run (waiting for your choice in the drop review, set to Later, or changed on disk)`
                : "");
            loadDropStatus(caseId);
            loadImportMeta(caseId);
          })
          .catch((e) => {
            if (!live()) return;
            runAll.disabled = false;
            runAll.textContent = "Retry";
            document.getElementById("status").textContent =
              "run failed: " + e.message;
          });
      };
  }
  // Display names for the external tools (kept in sync with TOOL_DEFS labels server-side).
  const TOOL_LABELS = {
    hayabusa: "Hayabusa",
    velociraptor_cli: "Velociraptor CLI",
    suricata: "Suricata",
    snort: "Snort",
    yara: "YARA",
  };
  // Deep-link the Settings modal straight to the Tools tab (mirrors the velo badge link).
  function openToolsSettings() {
    openSettingsTab("tools");
  }
  // Display label for a tool id (built-in label or custom name), from /tools/status; falls back to the id.
  function toolLabel(id, status) {
    const t = ((status && status.tools) || []).find((x) => x.id === id);
    return (t && t.label) || TOOL_LABELS[id] || id || "a tool";
  }
  // Every file extension any tool (built-in or custom) handles → used to detect raw-tool inputs in the
  // Import dialog. From /tools/status so custom-tool extensions are included. Returns a Set or empty.
  function fetchRawToolExts() {
    return fetch("/tools/status")
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        const set = new Set();
        for (const t of (j && j.tools) || [])
          for (const e of t.extensions || []) set.add(String(e).toLowerCase());
        return set;
      })
      .catch(() => new Set());
  }
  // Raw evidence picked in the Import dialog → one banner listing each file with the tools that
  // can analyze it. Zips also get a password box, defaulting to "infected". #211
  function askRunToolsOnImport(caseId, rawFiles) {
    const el = document.getElementById("rawToolBanner");
    if (!el) return;
    icListenReset();
    const seq = ++rawBannerSeq;
    rawBannerCase = caseId;
    fetch("/tools/status")
      .then((r) => (r.ok ? r.json() : null))
      .then((status) => {
        if (seq !== rawBannerSeq || !icOnScreen(caseId)) return; // #2937: a newer banner, a switch or a cancel
        const items = rawFiles.map((f, i) => {
          const ext = uploadExtOf(f.name);
          return {
            idx: i,
            file: f,
            ext,
            tools: toolsForExt(ext, status),
            isZip: /\.(zip|7z|rar)$/i.test(f.name),
          };
        });
        const runnable = items.filter((it) => it.tools.length);
        const notCfg = items.filter((it) => !it.tools.length);
        el.style.display = "block";

        if (!runnable.length) {
          const sug = [
            ...new Set(
              items.map((it) =>
                toolLabel(suggestToolForExt(it.ext, status), status),
              ),
            ),
          ].join(", ");
          const many = rawFiles.length !== 1;
          el.innerHTML =
            '<div class="rb-head">⚠️ Raw evidence not directly supported</div>' +
            '<div class="rb-files">The Companion analyzes tool <em>output</em>, not raw binaries. Configure <strong>' +
            esc(sug) +
            "</strong> (Settings → Tools) to analyze " +
            (many ? "these" : "this") +
            ", then re-import — or copy into the case <strong>drop folder</strong> " +
            "(EVTX can also be exported to XML via <code>wevtutil qe /f:xml</code>).</div>" +
            '<button class="rb-yes" id="rawCfgBtn">Settings → Tools</button><button class="rb-no" id="rawRunNo">Dismiss</button>';
        } else {
          let rows = "";
          for (const it of runnable) {
            const boxes = it.tools
              .map(
                (t) =>
                  '<label class="rb-tool"><input type="checkbox" data-file="' +
                  it.idx +
                  '" value="' +
                  esc(t.id) +
                  '" checked> ' +
                  esc(t.label) +
                  "</label>",
              )
              .join(" ");
            const pw = it.isZip
              ? '<input class="rb-pw" type="password" data-pw="' +
                it.idx +
                '" placeholder="infected" autocomplete="off">'
              : "";
            rows +=
              '<div class="rb-row"><code>' +
              esc(it.file.name) +
              "</code> " +
              boxes +
              " " +
              pw +
              "</div>";
          }
          const many = rawFiles.length !== 1;
          let head =
            '<div class="rb-head">⚠️ ' +
            rawFiles.length +
            " raw " +
            (many ? "files" : "file") +
            " — the Companion can't read " +
            (many ? "them" : "it") +
            " directly. Choose what to run:</div>";
          if (notCfg.length) {
            rows +=
              '<div class="rb-files">' +
              notCfg.length +
              " file" + (notCfg.length === 1 ? " has" : "s have") + " no configured tool and will be skipped — " +
              '<a href="#" id="rawCfgLink">configure in Settings → Tools</a>.</div>';
          }
          el.innerHTML =
            head +
            rows +
            '<button class="rb-yes" id="rawRunYes">Run selected</button><button class="rb-no" id="rawRunNo">No</button>';
        }

        const no = document.getElementById("rawRunNo");
        if (no)
          no.onclick = () => {
            el.style.display = "none";
          };
        const cfgBtn = document.getElementById("rawCfgBtn");
        if (cfgBtn) cfgBtn.onclick = openToolsSettings;
        const cfgLink = document.getElementById("rawCfgLink");
        if (cfgLink)
          cfgLink.onclick = (ev) => {
            ev.preventDefault();
            openToolsSettings();
          };
        const yes = document.getElementById("rawRunYes");
        if (yes)
          yes.onclick = () => {
            if (seq !== rawBannerSeq || !icOnScreen(caseId)) return; // #2937: a banner left by a switch
            // Expand the checkbox grid into one (file, tool, password) run per ticked box.
            const runs = [];
            el.querySelectorAll(
              'input[type="checkbox"][data-file]:checked',
            ).forEach((cb) => {
              const it = runnable.find(
                (x) => String(x.idx) === cb.getAttribute("data-file"),
              );
              if (!it) return;
              const pwEl = el.querySelector('input[data-pw="' + it.idx + '"]');
              runs.push({
                file: it.file,
                toolId: cb.value,
                zipPassword: pwEl ? pwEl.value : "",
              });
            });
            if (!runs.length) {
              el.style.display = "none";
              return;
            }
            runUploadRawFiles(caseId, runs, el, yes);
          };
      })
      .catch(() => seq === rawBannerSeq && (el.style.display = "none"));
  }
  // Upload each selected file's bytes and run its tool. Spawn tools return counts synchronously;
  // SO-CRATES returns job ids because its analysis is asynchronous, so those are polled after.
  // Files too big for the JSON body cap are skipped with a hint to use the drop folder. #211
  function runUploadRawFiles(caseId, runs, el, btn) {
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Running…";
    }
    const statusEl = document.getElementById("status"), live = icLive(caseId);
    const say = (text) => live() && (statusEl.textContent = text); // #2933: never over another case's line
    const LARGE_MB = 180; // base64 body must fit DFIR_MAX_BODY_MB (default 256 MB → ~190 MB raw)
    (async () => {
      let ran = 0,
        failed = 0,
        ev = 0,
        ioc = 0;
      const jobIds = [];
      const warnings = []; // kept for the closing line, which replaces every earlier status
      for (const it of runs) {
        say("running " + it.toolId + " on " + it.file.name + "…");
        try {
          if (it.file.size > LARGE_MB * 1024 * 1024) {
            failed++;
            say(it.file.name +
              " is too large to upload — copy it into the case drop folder instead");
            continue;
          }
          const b64 = await fileToBase64(it.file);
          if (!b64) {
            failed++;
            continue;
          }
          const body = { filename: it.file.name, dataBase64: b64 };
          if (it.zipPassword) body.zipPassword = it.zipPassword;
          const r = await fetch(
            "/cases/" + caseId + "/tools/" + it.toolId + "/run-upload",
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(body),
            },
          );
          const j = await r.json().catch(() => ({}));
          if (!r.ok) {
            failed++;
            // Surface the reason (wrong zip password, unreachable service) instead of a silent skip.
            say(it.file.name + ": " + (j.error || "failed"));
            console.warn("tool run failed", it.file.name, j.error);
            continue;
          }
          if (j.warning) warnings.push(it.file.name + ": " + j.warning);
          ran++;
          ev += j.addedEvents || 0;
          ioc += j.addedIocs || 0;
          if (Array.isArray(j.jobIds)) jobIds.push.apply(jobIds, j.jobIds);
          if (j.truncated)
            say(it.file.name +
              ": only the first 25 archive entries were submitted");
        } catch (e) {
          failed++;
          console.warn("tool run error", it.file.name, e && e.message);
        }
      }
      if (el && live()) el.style.display = "none";
      say("Ran " +
        ran +
        " run" + (ran === 1 ? "" : "s") + ": +" +
        ev +
        " event" + (ev === 1 ? "" : "s") + ", +" +
        ioc +
        " IOC" + (ioc === 1 ? "" : "s") +
        (failed ? ", " + failed + " failed/skipped" : "") +
        (jobIds.length
          ? " — " + jobIds.length + " SO-CRATES " + (jobIds.length === 1 ? "analysis" : "analyses") + " running…"
          : "") +
        (warnings.length ? " — " + warnings.join("; ") : ""));
      if (jobIds.length && live()) pollSocratesJobs(caseId, jobIds, live);
      loadImportMeta(caseId);
    })();
  }
  // SO-CRATES analysis is asynchronous, so follow the jobs until every one is terminal. Polls at
  // 5s and gives up after 20 minutes, matching the server-side attempt ceiling. #2937: a switch or a
  // cancel ends it (checked again after every await); the case's own load reads what the jobs imported.
  function pollSocratesJobs(caseId, jobIds, live) {
    const statusEl = document.getElementById("status");
    const wanted = new Set(jobIds);
    const startedAt = Date.now();
    let busy = false; // #3620: one poll read at a time; a tick while it is out is skipped
    const stale = () => !live() && (clearInterval(timer), true);
    const timer = setInterval(async () => {
      if (stale()) return;
      if (Date.now() - startedAt > SOCRATES_POLL_MAX_MS) return clearInterval(timer); // skipped ticks never extend it
      if (busy) return;
      busy = true;
      try {
        // A poll the page runs by itself: a page-wide background lane (#3620).
        const url = "/cases/" + caseId + "/socrates/jobs";
        const r = await (typeof dfirBackgroundFetch === "function" ? dfirBackgroundFetch(url) : fetch(url));
        if (!r.ok || stale()) return;
        const body = await r.json();
        if (stale()) return;
        const jobs = (body.jobs || []).filter((j) =>
          wanted.has(j.jobId),
        );
        const done = jobs.filter(
          (j) => j.status === "imported" || j.status === "error",
        );
        const running = jobs.filter(
          (j) => j.status !== "imported" && j.status !== "error",
        );
        if (running.length) {
          const phase = running[0].phase ? " (" + running[0].phase + ")" : "";
          statusEl.textContent =
            "SO-CRATES: analyzing" +
            phase +
            " — " +
            running.length +
            " remaining…";
        }
        if (jobs.length && done.length === jobs.length) {
          clearInterval(timer);
          const ev = done.reduce((n, j) => n + (j.addedEvents || 0), 0);
          const errs = done.filter((j) => j.status === "error");
          statusEl.textContent =
            "SO-CRATES finished: +" +
            ev +
            " event" + (ev === 1 ? "" : "s") +
            (errs.length
              ? ", " + errs.length + " failed — " + (errs[0].error || "")
              : "");
          loadImportMeta(caseId);
        }
      } catch (e) {
        /* transient; keep polling */
      } finally {
        busy = false;
      }
    }, 5000);
  }
  const SOCRATES_POLL_MAX_MS = 20 * 60 * 1000; // the server-side attempt ceiling
  function renderImportMeta(m) {
    paintTimelineImportMeta(m);
    paintIocImportMeta(m);
  }
  function paintTimelineImportMeta(m) {
    const el = document.getElementById("importMeta");
    if (!el) return;
    const d = (m && m.lastDiff) || { added: [], removed: [] };
    // Rebuild the "new event" set used to highlight timeline rows, then re-render the timeline.
    newEventKeys = new Set((d.added || []).map(evKey));
    if (typeof renderTimelineSoon === "function") renderTimelineSoon();
    else if (DfirState.lastFt()) renderTimelineEvents(DfirState.lastFt());
    if (!m || !m.lastImportedAt) {
      el.innerHTML = "";
      el.style.display = "none";
      return;
    }
    el.style.display = "block";
    const added = m.addedCount || 0,
      removed = m.removedCount || 0;
    const counts = [];
    if (added)
      counts.push(
        `<span class="sm-added">+${added} new event${added !== 1 ? "s" : ""}</span>`,
      );
    if (removed)
      counts.push(`<span class="sm-removed">⊖ ${removed} merged</span>`);
    const summary = counts.length ? counts.join(" · ") : "no new events";
    // Prefer the SOURCE label (the hunt/bundle the analyst launched) over the evidence filename. A
    // Velociraptor hunt writes one file per artifact, so the filename names only the last artifact
    // the import finished on — a whole super-timeline triage read as a lone EVTX import.
    const srcLabel = m.lastImportSource || m.lastImportFile;
    const src = srcLabel ? ` from <strong>${esc(srcLabel)}</strong>` : "";
    const kind = m.lastImportKind
      ? ` <span data-safe-style="color:var(--accent)">(${esc(m.lastImportKind)})</span>`
      : "";
    let detail = "";
    const list = d.added || [];
    if (list.length) {
      const items = list
        .slice(0, CAP_IMPORT_LIST)
        .map(
          (x) =>
            `<span class="sm-item sm-added">+ <span class="sev-${esc(x.severity)}">${esc(x.timestamp || "(undated)")}</span> ${esc(x.description)}</span>`,
        )
        .join("");
      const remaining = added - Math.min(CAP_IMPORT_LIST, list.length);
      const more =
        remaining > 0
          ? `<span class="sm-item" data-safe-style="color:var(--text-muted)">…and ${remaining} more</span>`
          : "";
      detail = `<details><summary>what this import added to the timeline</summary>${items}${more}</details>`;
    }
    // Source-yield warning (investigation-guidance #10): a large file run through the AI-triage path
    // that produced ZERO events is a blind spot, not a clean source — say so with a directive action,
    // instead of a bland "no new events". Mirrors the server classifyImportYield (path ai / +0 / >=500).
    let yieldWarn = "";
    // #2460: the AI extraction's OWN count says it kept nothing from a file that had rows — at any
    // size. addedCount 0 alone cannot say this (a re-import of present events also adds 0). More
    // precise than the 500-line check below, so it wins and that one is skipped. Never suggests AI
    // off: with AI off a CSV/log is saved as evidence but not analyzed at all.
    const ax = m.aiExtraction;
    if (m.path === "ai" && ax && (ax.rowsIn || 0) > 0 && (ax.kept || 0) === 0) {
      const label = m.lastImportFile || m.lastImportKind || "this file";
      const rows = `${ax.rowsIn.toLocaleString()} row${ax.rowsIn === 1 ? "" : "s"}`;
      yieldWarn = `<div class="sm-line" data-safe-style="color:var(--badge-danger-text);font-weight:600">⚠️ ${esc(label)}: AI extraction produced no events from ${rows}. Check the AI provider (Settings → AI) and re-import. Until then, treat this file as not analyzed, not as clean.</div>`;
    } else if (
      m.path === "ai" &&
      (m.addedCount || 0) === 0 &&
      (m.linesIn || 0) >= 500
    ) {
      const label = m.lastImportFile || m.lastImportKind || "this file";
      yieldWarn = `<div class="sm-line" data-safe-style="color:var(--badge-danger-text);font-weight:600">⚠️ ${esc(label)}: ${m.linesIn.toLocaleString()} lines → 0 events via AI triage — re-run triage or grep the raw file for the case's IOCs/hosts before treating this source as clean.</div>`;
    }
    // Cap-hit truncation (#10 trigger b): the log-aggregation cap dropped distinct patterns the AI never
    // saw — a rare one-off attack line can hide there. Mirrors the server classifyImportYield cap_hit.
    const tr = m.truncation;
    if (tr && (tr.distinctTemplates || 0) > (tr.keptTemplates || 0)) {
      const label = m.lastImportFile || m.lastImportKind || "this file";
      const dropped = tr.distinctTemplates - tr.keptTemplates;
      yieldWarn += `<div class="sm-line" data-safe-style="color:var(--badge-warning-text);font-weight:600">⚠️ ${esc(label)}: ${dropped.toLocaleString()} of ${tr.distinctTemplates.toLocaleString()} distinct log patterns weren't triaged (cap ${tr.keptTemplates.toLocaleString()}) — a one-off attack line can hide in the dropped rare patterns; raise DFIR_LOG_MAX_TEMPLATES or split the file and re-import.</div>`;
    }
    // Rows the import row limit cut are in neither timeline, so an import that lost some must not read as
    // complete. Which ones were cut is a choice (grade, then nearness to High rows), never "the rest is noise".
    if ((m.cutAtLimit || 0) > 0) {
      const label = m.lastImportFile || m.lastImportKind || "this file";
      const n = m.cutAtLimit;
      yieldWarn += `<div class="sm-line" data-safe-style="color:var(--badge-warning-text);font-weight:600">⚠️ ${esc(label)}: ${n.toLocaleString()} row${n === 1 ? " was" : "s were"} cut by the import row limit and ${n === 1 ? "is" : "are"} in neither timeline. Raise DFIR_MAX_EVENTS and import the file again, split it by time, or search the raw file.</div>`;
    }
    // A streamed cloud import (#2303) says what it aggregated, capped or skipped — never only in the log.
    if (Array.isArray(m.streamDisclosure) && m.streamDisclosure.length) {
      yieldWarn += `<details class="sm-line"><summary>how this large cloud export was imported</summary>${m.streamDisclosure.map((d) => `<div class="sm-item">${esc(d)}</div>`).join("")}</details>`;
    }
    // Proactive FP-pattern propagation (#15b): new events reproduce a known false-positive pattern —
    // offer a one-click bulk-mark (SUGGESTED, never auto-applied). data-evids drives the batch call.
    let fpProp = "";
    const props = Array.isArray(m.fpPropagation)
      ? m.fpPropagation.filter((p) => p && (p.count || 0) > 0)
      : [];
    if (props.length) {
      fpProp = props
        .map((p) => {
          const what = esc(
            (p.note || p.ref || "a marked-FP pattern").slice(0, 80),
          );
          return (
            `<div class="sm-line" data-safe-style="color:var(--badge-warning-text);font-weight:600" title="These new events match the pattern of a finding/event you previously marked false positive. Review, then bulk-mark — never auto-applied.">` +
            `🔁 ${p.count} new event${p.count === 1 ? "" : "s"} match FP pattern “${what}” ` +
            `<a href="#" class="fp-propagate" data-evids="${escAttr((p.matchedEventIds || []).join(","))}" data-label="${escAttr(p.note || p.ref || "FP pattern")}" data-safe-style="color:var(--accent);margin-left:6px">review &amp; bulk-mark →</a>` +
            `</div>`
          );
        })
        .join("");
    }
    setHtmlKeepingOpen(el, `<div class="sm-line"><span>Last import <strong>${esc(relTime(m.lastImportedAt))}</strong>${src}${kind}</span><span>${summary}</span></div>${yieldWarn}${fpProp}${detail}`);
  }
  // #15b: bulk-mark every new event matching a propagated FP pattern (one confirm → batch endpoint).
  // #3233: the same cascade preview as the mark modal (in place of a bare confirm), then the batch call.
  async function propagateFalsePositive(ids, label) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId || !ids.length) return;
    const items = ids.map((id) => ({
      kind: "event",
      ref: id,
      reason: "duplicate",
    }));
    const body = {
      items,
      reason: "duplicate",
      note: `matches previously-marked FP pattern (${label})`,
    };
    const ok = await fpPreviewConfirm(
      caseId,
      body,
      `Mark all ${ids.length} new event${ids.length === 1 ? "" : "s"} matching the “${label}” pattern as false positive? This also changes:`,
    );
    if (!ok || document.getElementById("caseId").value.trim() !== caseId) return;
    fetch(`/cases/${caseId}/false-positive/batch`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
      // #2933: through the sequenced loader — a bare read painted whichever case it answered for.
      .then(() => {
        const c = document.getElementById("caseId").value.trim();
        if (c) loadImportMeta(c);
      })
      .catch(() => {});
  }
  function paintIocImportMeta(m) {
    const el = document.getElementById("iocImportMeta");
    if (!el) return;
    const d = (m && m.iocsDiff) || { added: [], removed: [] };
    // Rebuild the "new IOC" set (keyed by exact value), then re-render the IOC list.
    newIocKeys = new Set((d.added || []).map((x) => x.value));
    if (typeof renderIocsSoon === "function") renderIocsSoon();
    else if (DfirState.lastState()) renderIocs(DfirScope.project(DfirState.lastState()).iocs || []);
    if (!m || !m.lastImportedAt) {
      el.innerHTML = "";
      el.style.display = "none";
      return;
    }
    el.style.display = "block";
    const added = m.iocsAddedCount || 0,
      removed = m.iocsRemovedCount || 0;
    const counts = [];
    if (added)
      counts.push(
        `<span class="sm-added">+${added} new IOC${added !== 1 ? "s" : ""}</span>`,
      );
    if (removed)
      counts.push(`<span class="sm-removed">⊖ ${removed} removed</span>`);
    const summary = counts.length ? counts.join(" · ") : "no new IOCs";
    let detail = "";
    const list = d.added || [];
    if (list.length) {
      const items = list
        .slice(0, CAP_IMPORT_LIST)
        .map(
          (x) =>
            `<span class="sm-item sm-added">+ <span data-safe-style="color:var(--text-muted)">${esc(x.type)}:</span> ${esc(x.value)}</span>`,
        )
        .join("");
      const remaining = added - Math.min(CAP_IMPORT_LIST, list.length);
      const more =
        remaining > 0
          ? `<span class="sm-item" data-safe-style="color:var(--text-muted)">…and ${remaining} more</span>`
          : "";
      detail = `<details><summary>what this import added to the IOCs</summary>${items}${more}</details>`;
    }
    setHtmlKeepingOpen(el, `<div class="sm-line"><span>Last import <strong>${esc(relTime(m.lastImportedAt))}</strong></span><span>${summary}</span></div>${detail}`);
  }

  // Import undo / redo (#76) moved to js/dashboard-import-undo.js (#415 tier 3). The AI Ask box
  // that sat under the same banner was retired: Watson answers free-form case questions now.

  // Explain Event (#141) moved to js/dashboard-explain-event.js (#415 tier 3). No initializer.
  // Query Translator, the scope-apply function and the AI toggle shared one banner and are
  // three separate modules now: js/dashboard-query-translator.js, js/dashboard-scope-apply.js
  // and js/dashboard-ai-toggle.js (#415 tier 3). None has load-time work.

  // The two questions the page's renderers ask. Keeping evKey's shape private means the key
  // format can change without a second copy of it drifting in the page.
  function isNewEvent(e) {
    return newEventKeys.has(evKey(e));
  }
  function isNewIoc(value) {
    return newIocKeys.has(value);
  }

  window.loadImportMeta = loadImportMeta;
  window.loadDropStatus = loadDropStatus;
  window.fetchRawToolExts = fetchRawToolExts;
  window.askRunToolsOnImport = askRunToolsOnImport;
  window.propagateFalsePositive = propagateFalsePositive;
  window.paintIocImportMeta = paintIocImportMeta;
  window.isNewEvent = isNewEvent;
  window.isNewIoc = isNewIoc;
})();
