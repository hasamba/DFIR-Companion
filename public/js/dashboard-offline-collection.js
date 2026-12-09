// Velociraptor offline collection zips (#3336) — plain and password-encrypted.
//
// 1. Import dialog: a `.zip` that looks like an offline collection (its central directory names
//    collection_context.json / client_info.json, or an encrypted data.zip) is uploaded to
//    /import-upload instead of going to the "run a tool" banner. The server answers 422 when it needs
//    the analyst: `needsPassword` (asked here, sent once in the X-Collection-Password header, never
//    stored) or `needsHost` (the same host prompt as a bare Windows log export). A hunt export is
//    queued in the case drop folder (#3424). A zip the server says is neither goes back to the tool banner.
// 2. Drop folder: an encrypted collection no build password opened waits in drop/_encrypted/; the
//    #dropEncrypted banner lists it with a password box.
(function () {
  "use strict";
  const TAIL_BYTES = 4 * 1024 * 1024;
  const MARKERS = ["collection_context.json", "client_info.json", "data.zip", "hunt_info.json"]; // + hunt exports (#3424)

  // A cheap look at the end of the file (the zip's central directory) — the server decides for real.
  async function isOfflineCollectionZip(file) {
    if (!/\.zip$/i.test(file.name)) return false;
    try {
      const tail = await file.slice(Math.max(0, file.size - TAIL_BYTES)).arrayBuffer();
      const text = new TextDecoder("latin1").decode(tail);
      return MARKERS.some((m) => text.includes(m));
    } catch (_) {
      return false;
    }
  }

  function askCollectionPassword(fileName, reason) {
    return new Promise((resolve) => {
      const overlay = document.createElement("div");
      overlay.className = "modal-overlay open";
      overlay.setAttribute("role", "dialog");
      overlay.setAttribute("aria-modal", "true");
      overlay.setAttribute("aria-label", "Collection password");
      const box = document.createElement("div");
      box.className = "modal";
      const title = document.createElement("h3");
      title.textContent = "Encrypted Velociraptor collection";
      const why = document.createElement("p");
      why.textContent = `${fileName}: ${reason}`;
      const label = document.createElement("label");
      label.textContent = "Password (used once, not stored) ";
      const input = document.createElement("input");
      input.type = "password";
      input.autocomplete = "off";
      label.appendChild(input);
      const ok = document.createElement("button");
      ok.textContent = "Import";
      const cancel = document.createElement("button");
      cancel.textContent = "Cancel";
      box.append(title, why, label, ok, cancel);
      overlay.appendChild(box);
      document.body.appendChild(overlay);
      const done = (v) => {
        overlay.remove();
        resolve(v);
      };
      ok.onclick = () => done(input.value || null);
      cancel.onclick = () => done(null);
      input.onkeydown = (ev) => {
        if (ev.key === "Enter") done(input.value || null);
        if (ev.key === "Escape") done(null);
      };
      input.focus();
    });
  }

  // Upload one collection, answering the server's questions. Resolves "imported", "skipped" (the
  // analyst cancelled), "not-collection" (route it as before), or an error sentence.
  async function importOfflineCollectionFile(caseId, file, minSeverity) {
    let password = "";
    let assetHost = "";
    for (let attempt = 0; attempt < 6; attempt++) {
      const q = [["filename", file.name], ["minSeverity", minSeverity || ""]];
      if (assetHost) q.push(["assetHost", assetHost]);
      const headers = { "content-type": "application/octet-stream" };
      if (password) headers["x-collection-password"] = password;
      const r = await fetch(
        `/cases/${encodeURIComponent(caseId)}/import-upload?${q.map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&")}`,
        { method: "POST", headers, body: file },
      );
      const j = await r.json().catch(() => ({}));
      // A hunt export is queued in the drop folder, not run as a job: say so (#3424).
      if (r.status === 202 && j.kind === "velociraptor-hunt-export") return `${file.name}: ${j.note}`;
      if (r.status === 202) return "imported";
      if (r.status === 422 && j.needsPassword) {
        password = (await askCollectionPassword(file.name, j.error || "enter its password")) || "";
        if (!password) return "skipped";
        continue;
      }
      if (r.status === 422 && j.needsHost && typeof window.askImportAssetHost === "function") {
        const h = await window.askImportAssetHost(file.name, []);
        if (!h) return "skipped";
        assetHost = h;
        continue;
      }
      if (!j.offlineCollection && r.status === 400) return "not-collection";
      return `${file.name}: ${j.error || "HTTP " + r.status}`;
    }
    return `${file.name}: too many attempts`;
  }

  // drop/_encrypted/: one row per parked collection, a password box and Import.
  function loadDropEncrypted(caseId) {
    const el = document.getElementById("dropEncrypted");
    if (!el || !caseId) return;
    fetch(`/cases/${encodeURIComponent(caseId)}/drop/encrypted`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if ((document.getElementById("caseId").value || "").trim() !== caseId) return;
        renderDropEncrypted(el, caseId, (d && d.files) || []);
      })
      .catch(() => {});
  }

  function renderDropEncrypted(el, caseId, files) {
    el.innerHTML = "";
    if (!files.length) {
      el.style.display = "none";
      return;
    }
    el.style.display = "block";
    const head = document.createElement("div");
    head.className = "rb-head";
    head.textContent = `🔒 ${files.length} encrypted Velociraptor collection${files.length !== 1 ? "s" : ""} in the drop folder — no password from this case's collectors opened ${files.length !== 1 ? "them" : "it"}`;
    el.appendChild(head);
    for (const f of files) {
      const row = document.createElement("div");
      row.className = "rb-files";
      const name = document.createElement("code");
      name.textContent = f.rel;
      const input = document.createElement("input");
      input.type = "password";
      input.autocomplete = "off";
      input.placeholder = "password (not stored)";
      input.setAttribute("aria-label", `Password for ${f.rel}`);
      const btn = document.createElement("button");
      btn.className = "rb-yes";
      btn.textContent = "Import";
      const note = document.createElement("span");
      btn.onclick = () => {
        if (!input.value) return;
        btn.disabled = true;
        note.textContent = " importing…";
        fetch(`/cases/${encodeURIComponent(caseId)}/drop/encrypted/unlock`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ rel: f.rel, password: input.value }),
        })
          .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
          .then(({ ok, j }) => {
            input.value = "";
            btn.disabled = false;
            note.textContent = " " + (ok && j.ok ? j.note || "imported" : j.error || "import failed");
            if (ok) setTimeout(() => loadDropEncrypted(caseId), 4000);
          })
          .catch((e) => {
            btn.disabled = false;
            note.textContent = " " + e.message;
          });
      };
      row.append(name, " ", input, btn, note);
      el.appendChild(row);
    }
  }

  window.isOfflineCollectionZip = isOfflineCollectionZip;
  window.importOfflineCollectionFile = importOfflineCollectionFile;
  window.loadDropEncrypted = loadDropEncrypted;
})();
