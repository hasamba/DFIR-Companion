// Unified import — one button that takes any evidence file and lets the server work out what it is
// (#415 tier 3).
//
// LIKE THE ASSET OVERRIDES MODULE, THIS IS (ALMOST) ONLY AN INITIALIZER: two statements of
// listener wiring that happen to be 149 lines long, plus one flag. Nothing outside calls into it.
//
// In a <head> script both would run before the import controls exist and bind nothing, which for
// this feature means the primary import button does nothing and says nothing.
(function () {
  // ONE RUN AT A TIME (#1511). askMinSeverity / askImportAssetHost are promise-per-prompt on a
  // single shared overlay each, so a second batch started while the first waits on a prompt would
  // overwrite the overlay's handlers and orphan the first promise — the first run never finishes
  // and its files never land. The overlay stops a click, but not Shift+Tab + Enter onto #importBtn
  // behind it, and two batches must not interleave even without a prompt open. The guard lives on
  // the loop, not on the prompts: the button refuses to open the picker, and a second onchange
  // returns at once. The handler's finally clears the flag on every exit — early return or throw.
  let importInFlight = false;
  const IMPORT_BUSY_MESSAGE = "an import is already running — wait for it to finish";

  // One failed file, as the status line shows it (#1786): its name and the server's own sentence
  // (413 size cap, 409, 429, 500, 501, a refusal reason). A bare "N failed" count sent the analyst
  // to the file format when the fix was a setting. Not prefixed twice when the sentence names it.
  // The server's word for an empty or blank body is internal (#2466); the analyst sees what it means.
  // The file is still sent, so its custody receipt is written as before (#2111).
  const EMPTY_BODY_ERROR = "text is required";
  function fileFailure(name, reason) {
    if (reason === EMPTY_BODY_ERROR) return `${name} is empty, nothing to import`;
    const why = String(reason || "failed");
    return why.includes(name) ? why : `${name}: ${why}`;
  }

  function initUnifiedImport() {
    // ── Unified import: one button, the server auto-detects the file type ─────
    // Images go through the same /captures path the extension uses; a recognized binary
    // container (macOS login items) goes as bytes to /import-binary; every other file is
    // POSTed to /import, where the server sniffs it (JSON/CSV/log + per-format signatures)
    // and routes it to the right importer. Multiple files can be selected at once.
    document.getElementById("importBtn").onclick = () => {
      if (importInFlight) {
        document.getElementById("status").textContent = IMPORT_BUSY_MESSAGE;
        return;
      }
      const caseId = document.getElementById("caseId").value.trim();
      if (!caseId) {
        document.getElementById("status").textContent =
          "enter/connect a Case ID first";
        return;
      }
      const permissionError = importPermissionMessage(caseId);
      if (permissionError) {
        document.getElementById("status").textContent = permissionError;
        return;
      }
      document.getElementById("importFile").click();
    };
    document.getElementById("importFile").onchange = async (e) => {
      if (importInFlight) {
        document.getElementById("status").textContent = IMPORT_BUSY_MESSAGE;
        e.target.value = "";
        return;
      }
      importInFlight = true;
      try {
        const caseId = document.getElementById("caseId").value.trim();
        const files = Array.from(e.target.files || []);
        if (!caseId || !files.length) return;
        const statusEl = document.getElementById("status");
        const permissionError = importPermissionMessage(caseId);
        if (permissionError) {
          cancelImportProgress();
          statusEl.textContent = permissionError;
          e.target.value = "";
          return;
        }
        const isImage = (f) =>
          /^image\//.test(f.type) || /\.(png|jpe?g|webp)$/i.test(f.name);
        // Raw evidence an external tool handles (built-in EVTX/PCAP + any extension a CUSTOM tool claims)
        // can't be read as text. The set of "raw" extensions comes from /tools/status so custom tools work
        // too. Ask the analyst (one banner for the batch) whether to run a tool; never send raw through the
        // text import path. #211
        const rawExtSet = await fetchRawToolExts();
        const isRawTool = (f) =>
          rawExtSet.has(uploadExtOf(f.name));
        // A Velociraptor offline collection zip imports its rows instead of waiting on a tool (#3336);
        // the server asks for a password or a host when it needs one.
        const collections = [];
        for (const f of files)
          if (!isImage(f) && window.isOfflineCollectionZip && (await window.isOfflineCollectionZip(f)))
            collections.push(f);
        const notCollections = [];
        for (const f of collections) {
          statusEl.textContent = `importing Velociraptor collection ${f.name}…`;
          const out = await window.importOfflineCollectionFile(caseId, f, "");
          if (out === "not-collection") notCollections.push(f);
          else if (out === "imported") statusEl.textContent = `${f.name}: importing in the background (see Jobs)`;
          else statusEl.textContent = out === "skipped" ? `${f.name}: skipped by you` : out;
        }
        const routed = files.filter((f) => !collections.includes(f) || notCollections.includes(f));
        const images = routed.filter(isImage);
        const rawTool = routed.filter((f) => !isImage(f) && isRawTool(f));
        const data = routed.filter((f) => !isImage(f) && !isRawTool(f));
        if (rawTool.length) askRunToolsOnImport(caseId, rawTool);
        if (!data.length && !images.length) {
          // Raw files only: write a line of THIS batch's, or the previous upload's message stays
          // under it (#3408). A collection imported in the same batch already wrote a current one.
          if (rawTool.length && !collections.length)
            statusEl.textContent = `${rawTool.length} raw file${rawTool.length === 1 ? "" : "s"}: see the raw-evidence banner`;
          e.target.value = "";
          return;
        }

        // Minimum severity to import — restored across all import types. Asked once for the
        // whole batch (data files only; screenshots have no severity). Imports that don't grade
        // severity (e.g. KAPE, Plaso, plain telemetry) are kept in full regardless of this floor;
        // "info" (or Cancel-then-keep) imports everything. The server normalizes the value.
        // A remembered choice (askMinSeverity → IMPORT_SEV_KEY) skips the dialog entirely.
        let minSeverity = "";
        if (data.length) {
          const ans = await askMinSeverity();
          if (ans === null) {
            e.target.value = "";
            return;
          } // cancelled the whole import
          minSeverity = ans;
        }
        // Declared web-log trailer profile (#993) — only "combinedlog" imports read it; every other
        // kind's field is ignored server-side, so it's safe to send on every file in the batch.
        const webLogFormat =
          typeof getWebTrailerProfile === "function" && getWebTrailerProfile()
            ? "squid_combined"
            : "";

        // Data files → /import-upload as the raw request body (server auto-detects + routes). Every
        // file goes as its bytes (#3223), so the custody receipt and the stored copy are the
        // analyst's original — a BOM or UTF-16 export included — not the text the tab decoded.
        // LARGE_FILE_MB only decides whether the tab reads the file at all, to probe it for a bare
        // Windows export: an 80 MB CSV read via FileReader ran the server out of memory at 1 GB
        // heap, so files over it (and every .gz) are never read here. Capped by DFIR_MAX_UPLOAD_MB (#2336).
        const LARGE_FILE_MB = 32;
        // The File itself as the body — the browser streams it from disk, the server spools it and
        // imports it the way Import-from-path does. No path on the server is needed.
        const uploadRaw = (f, assetHost) => {
          const params = [["filename", f.name], ["minSeverity", minSeverity], ["webLogFormat", webLogFormat]];
          if (assetHost) params.push(["assetHost", assetHost]);
          const q = params.map(([k, v]) => `${k}=${encodeURIComponent(v || "")}`).join("&");
          return fetch(`/cases/${encodeURIComponent(caseId)}/import-upload?${q}`, {
            method: "POST",
            headers: { "content-type": "application/octet-stream" },
            body: f,
          });
        };
        // KAPE / EZ Tools CSVs name no host (#3610): ONE question covers every such file in this
        // import — asked at the first one, its answer reused. Read from the file's first 64 KB only,
        // so a large $J export is asked about too. "" = leave hostless; null = skip those files.
        let kapeBatchAnswer; // undefined until asked
        // The bounded head, decoded as the server reads it: a UTF-16 BOM decides the encoding.
        const headText = async (f) => {
          const part = f.slice(0, 65536);
          if (typeof part.arrayBuffer !== "function" || typeof TextDecoder !== "function") return part.text();
          const b = new Uint8Array(await part.arrayBuffer());
          const le = b[0] === 0xff && b[1] === 0xfe;
          const be = b[0] === 0xfe && b[1] === 0xff;
          return new TextDecoder(le ? "utf-16le" : be ? "utf-16be" : "utf-8").decode(b);
        };
        const kapeBatchHostFor = async (f) => {
          if (typeof probeHostlessKapeCsv !== "function" || /\.gz$/i.test(f.name)) return "";
          if (typeof f.slice !== "function") return "";
          if (!probeHostlessKapeCsv(await headText(f))) return "";
          if (kapeBatchAnswer === undefined) {
            hideImportProgress();
            statusEl.textContent = "waiting for your answer — which host did the KAPE files in this import come from?";
            kapeBatchAnswer = await askImportAssetHost(`${f.name} and every other KAPE CSV in this import`, []);
            showImportProgressIndeterminate();
          }
          return kapeBatchAnswer;
        };
        const kinds = {};
        let dataFail = 0,
          aiOffSkipped = 0;
        const refused = []; // per-file refusal sentences the analyst must see, not just a count (#1360)
        if (data.length) showImportProgressIndeterminate();
        for (let i = 0; i < data.length; i++) {
          const f = data[i];
          statusEl.textContent = `importing ${i + 1}/${data.length}: ${f.name}…`;
          // A container this codebase names but does not decode (#1360): refuse it here, before it is
          // read as text or sent anywhere, with the same sentence the server's text path would return.
          const undecoded = undecodedBinaryImportHint(f.name);
          if (undecoded) {
            dataFail++;
            refused.push(undecoded);
            continue;
          }
          try {
            let r;
            const kapeHost = looksLikeBinaryImportName(f.name) ? "" : await kapeBatchHostFor(f);
            if (kapeHost === null) {
              dataFail++;
              refused.push(`${f.name}: skipped by you`);
              continue;
            }
            // A gzip export (a CloudTrail `.json.gz` as downloaded, #2303) is read by the server, which
            // decompresses it while it streams — the browser would read its bytes as text.
            const gz = /\.gz$/i.test(f.name);
            if (f.size > LARGE_FILE_MB * 1024 * 1024 || gz) {
              // Sent as the raw request body (#2336) without being read into a string here.
              r = await uploadRaw(f, kapeHost);
            } else if (looksLikeBinaryImportName(f.name)) {
              // A binary plist (macOS login items, #1301): sent as bytes — reading it as text would
              // corrupt it. Same base64-in-JSON envelope the tool run-upload path uses.
              const dataBase64 = await fileToBase64(f);
              showImportProgress(40);
              r = await fetch(`/cases/${caseId}/import-binary`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ filename: f.name, dataBase64 }),
              });
            } else {
              // Small file: read in browser with progress (0→40%) only to probe for a bare Windows
              // export, then uploaded as its bytes (#3223) — the text read here is never sent.
              const text = await readFileTextWithProgress(f);
              // A Windows log export that names no collector (#1496): ask which host THIS file came
              // from — per file, never carried to the next one. Blank keeps the record names; the
              // third button skips the file. Large and binary uploads above are never probed.
              let assetHost = kapeHost;
              const probe = typeof probeBareWindowsExport === "function" ? probeBareWindowsExport(text) : null;
              if (probe && probe.bare) {
                // The run is parked on the analyst, not importing (#1772): say so, and stop the
                // progress strip's "working" animation until the answer comes back.
                hideImportProgress();
                statusEl.textContent = `waiting for your answer — which host did ${f.name} come from?`;
                const ans = await askImportAssetHost(f.name, probe.computers);
                if (ans === null) {
                  // Skipped: nothing will run for this file, so the strip stays stopped.
                  dataFail++;
                  refused.push(`${f.name}: skipped by you`);
                  continue;
                }
                statusEl.textContent = `importing ${i + 1}/${data.length}: ${f.name}…`;
                showImportProgressIndeterminate();
                assetHost = ans;
              }
              showImportProgress(40);
              r = await uploadRaw(f, assetHost);
            }
            const jr = await r.json().catch(() => ({}));
            // The server refused THIS file with a sentence about it — a binary plist that needs the
            // byte-native route or a plutil conversion, a login-item container sent as text (#1392).
            // The analyst reads that sentence in the summary, not a bare "failed" count.
            if (r.status === 400 && jr.refused && jr.error) {
              dataFail++;
              refused.push(fileFailure(f.name, jr.error));
              continue;
            }
            if (r.status === 403) {
              cancelImportProgress();
              statusEl.textContent =
                importPermissionMessage(caseId) ||
                jr.error ||
                "Your current role does not permit importing evidence. Ask a case administrator for the investigator or administrator role.";
              e.target.value = "";
              return;
            }
            if (r.status === 423) {
              hideImportProgress();
              statusEl.textContent =
                jr.error || "Case is closed — reopen it to import evidence";
              e.target.value = "";
              return;
            }
            // The case doesn't exist (Connect attaches without creating). All files in the batch would
            // hit the same wall, so abort with the actionable reason instead of a generic "failed".
            if (r.status === 404) {
              hideImportProgress();
              statusEl.textContent =
                jr.error ||
                `Case "${caseId}" does not exist — create it first with “＋ New case”`;
              e.target.value = "";
              return;
            }
            if (!r.ok) throw new Error(jr.error || "HTTP " + r.status);
            // CSV/log need the LLM to interpret them; with AI off the server saves the evidence but
            // skips analysis (jr.analyzed === false). Surface that honestly instead of "analyzing".
            if (jr.analyzed === false && jr.reason === "ai-off") aiOffSkipped++;
            else kinds[jr.kind] = (kinds[jr.kind] || 0) + 1;
            // Detection only guessed the kind (unrecognised JSON → generic SIEM, #1795): say so per file.
            if (jr.warning) refused.push(`${f.name}: ${jr.warning}`);
          } catch (err) {
            dataFail++;
            refused.push(fileFailure(f.name, err && err.message));
            console.warn("import failed:", f.name, err && err.message);
          }
        }
        if (!data.length) hideImportProgress(); // images-only batch: nothing to track
        // Every data file was refused or failed: no background job started, so no "idle" AI-status
        // event will ever come to stop the strip — stop it here, or it slides until a reload.
        else if (!Object.keys(kinds).length && !aiOffSkipped) cancelImportProgress();

        // Image files → screenshot ingest (stored as evidence, analyzed when AI is on).
        let imgOk = 0,
          imgDup = 0,
          imgFail = 0,
          imgAiOff = 0;
        for (let i = 0; i < images.length; i++) {
          const f = images[i];
          statusEl.textContent = `importing screenshot ${i + 1}/${images.length}: ${f.name}…`;
          try {
            const imageBase64 = await fileToBase64(f);
            if (!imageBase64) {
              imgFail++;
              refused.push(fileFailure(f.name, "could not read the file"));
              continue;
            }
            const triggerType = i === images.length - 1 ? "tab_switch" : "timer"; // flush the last window
            const r = await fetch("/captures", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                caseId,
                timestamp: new Date().toISOString(),
                url: "imported://" + f.name,
                tabTitle: f.name.replace(/\.[^.]+$/, ""),
                triggerType,
                imageBase64,
              }),
            });
            if (r.status === 403) {
              const jr = await r.json().catch(() => ({}));
              cancelImportProgress();
              statusEl.textContent =
                importPermissionMessage(caseId) ||
                jr.error ||
                "Your current role does not permit importing evidence. Ask a case administrator for the investigator or administrator role.";
              e.target.value = "";
              return;
            }
            if (r.status === 423) {
              const jr = await r.json().catch(() => ({}));
              statusEl.textContent =
                jr.error || "Case is closed — reopen it to add screenshots";
              e.target.value = "";
              return;
            }
            if (!r.ok) {
              const jr = await r.json().catch(() => ({}));
              imgFail++;
              refused.push(fileFailure(f.name, jr.error || "HTTP " + r.status));
              continue;
            }
            const meta = await r.json();
            if (meta.isDuplicate) imgDup++;
            else if (meta.analyzed === false && meta.reason === "ai-off")
              imgAiOff++;
            else imgOk++;
          } catch (err) {
            imgFail++;
            refused.push(fileFailure(f.name, err && err.message));
          }
        }

        const parts = [];
        const kindList = Object.entries(kinds).map(([k, n]) =>
          n > 1 ? `${n}× ${k}` : k,
        );
        const floorNote =
          minSeverity && minSeverity !== "info"
            ? ` (min severity ${minSeverity})`
            : "";
        if (kindList.length)
          parts.push(
            `imported ${kindList.join(", ")}${floorNote} — analyzing (see AI status)`,
          );
        if (aiOffSkipped)
          parts.push(
            `${aiOffSkipped} CSV/log saved as evidence but NOT analyzed — AI is off (turn AI on, then re-import)`,
          );
        if (imgOk || imgDup || imgFail)
          parts.push(
            `${imgOk} screenshot${imgOk === 1 ? "" : "s"}` +
              (imgDup ? `, ${imgDup} dup` : "") +
              (imgFail ? `, ${imgFail} failed` : ""),
          );
        if (imgAiOff)
          parts.push(
            `${imgAiOff} screenshot${imgAiOff === 1 ? "" : "s"} saved but NOT analyzed — AI is off (turn AI on, then run: npm run reanalyze -- ${caseId})`,
          );
        if (dataFail) parts.push(`${dataFail} file${dataFail === 1 ? "" : "s"} failed / unrecognized`);
        parts.push(...refused);
        statusEl.textContent = parts.join(" · ") || "nothing imported";
        e.target.value = ""; // allow re-selecting the same files
        // Near-duplicate hosts (e.g. "HOST" vs "HOST.domain") are refreshed off the "idle" AI-status
        // event (js/dashboard-ai-status.js), not here: /import and /import-file both answer 202 before
        // the background import job actually lands the new events in the timeline, so a refresh at
        // this point would read pre-import state. "idle" is emitted once that background run finishes,
        // for every import kind — including with AI off, which is what this deterministic check needs.
      } finally {
        importInFlight = false;
      }
    };
  }

  window.initUnifiedImport = initUnifiedImport;
})();
