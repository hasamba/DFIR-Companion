// Evidence trail (#3234) — inside an event's [details] panel.
//
// A second examiner checking a released finding needs the exact record behind it without asking
// the author: the source file's hash, where the record sits in that file, which source fields each
// normalised value came from and how. The server already keeps all of this on the event (the
// canonical envelope's evidence pointers, file hash, producer and field provenance; an aggregated
// cloud event's `sourceRecords`, paged by GET /cases/:id/source-records/:group). This shows it,
// read-only. Nothing here reaches the AI, and it adds no route and no store reader.
//
// FIRST SLICE: Windows logons and Microsoft 365 / Azure (cloud) events, aggregated or not. Other
// events render nothing here.
//
// NEVER GUESS. A synthetic pointer (an `event:<id>` minted by the legacy upgrade, a locator the
// importer marked "omitted") is not a locator, and an event with no envelope has none: the panel
// says where the trail ends instead of showing a blank or an invented value.
//
// EVERY VALUE IS ATTACKER-CONTROLLED (account names, hosts, record refs, file names all come from
// the evidence) — each goes through esc/escAttr, including what the two buttons fetch.
//
// An IIFE for the same reason as js/dashboard-custody.js: it owns state (loaded paging rows).
// NOT AN ES MODULE: dashboard.html calls evidenceTrailHtml by bare name; the data-act table calls
// the two button handlers.
(function () {
  const LEGACY_LOGON = /\((?:EID|Event ID) (?:4624|4625)\)/;
  const SLICE_CATEGORIES = ["authentication", "cloud"];
  const KEY_FIELD = /^(host|account|actor|subject|target|user|process|network\.(source|destination))\.|^time\.normalized$/;
  const MAX_FIELDS = 24;
  const PAGE = 500;
  const INTAKE = ["received", "collected"]; // custody events that record evidence arriving
  const NO_LOCATOR = "No source locator recorded for this import.";
  const NO_HASH = "No source file hash recorded for this import.";
  const MUTED = "color:var(--text-muted)";
  const CODE = "font-family:var(--font-code);word-break:break-all";
  const loaded = new Map(); // container id -> rows already rendered (paging appends, a failure keeps them)
  let trailSeq = 0;

  function inSlice(e) {
    const cat = e.canonical && e.canonical.event && e.canonical.event.category;
    if (SLICE_CATEGORIES.indexOf(cat) !== -1 || e.sourceRecords) return true;
    if (typeof e.sourceRecordId === "string" && e.sourceRecordId.indexOf("evtx:") === 0) return true;
    return LEGACY_LOGON.test(String(e.description || ""));
  }

  // A pointer that names a real place in a real file. Judged per pointer, so a synthetic sibling
  // never hides a usable one.
  function realPointer(p, c) {
    if (!p || !p.locator || p.locator === "omitted") return false;
    if (p.source === "legacy-forensic-event") return false;
    return !(c.producer && c.producer.importer === "legacy-upgrade");
  }

  // The same rule as expandFieldProvenance (canonicalProvenanceCompact.ts): origin, confidence and
  // recordLocators default from the envelope's defaults block; a derivation defaults only on a
  // derived entry — a raw entry never inherits one.
  function provenanceOf(c, path) {
    const entry = c.fieldProvenance && c.fieldProvenance[path];
    if (!entry) return null;
    const d = c.fieldProvenanceDefaults;
    if (!d) return entry;
    const origin = entry.origin || d.origin;
    return {
      origin,
      confidence: entry.confidence || d.confidence,
      rawFields: entry.rawFields,
      derivation: entry.derivation || (origin === "derived" ? d.derivation : undefined),
      recordLocators: entry.recordLocators || d.recordLocators || [],
    };
  }

  function valueAt(obj, path) {
    return path.split(".").reduce((o, k) => (o != null && typeof o === "object" ? o[k] : undefined), obj);
  }

  function line(label, valueHtml) {
    return `<div><span data-safe-style="${MUTED}">${esc(label)}:</span> ${valueHtml}</div>`;
  }
  function code(v) {
    return `<span data-safe-style="${CODE}">${esc(v)}</span>`;
  }

  function hashLines(c, caseId, uid) {
    const h = c.evidence && c.evidence.sourceArtifactHash;
    const hex = typeof h === "string" ? h.replace(/^sha256:/, "") : "";
    if (!hex) return [line("Source file", esc(NO_HASH))];
    const files = new Set(((c.evidence && c.evidence.rawRecords) || []).map((p) => p && p.source));
    const joined = files.size > 1
      ? `<div data-safe-style="${MUTED}">This event joins records from more than one source; the hash and producer describe one of them.</div>`
      : "";
    const check = caseId
      ? ` <button type="button" class="ev-jump" data-act="evTrailCustody" data-case="${escAttr(caseId)}" data-hash="${escAttr(hex)}" data-target="${escAttr(uid)}-custody">[check custody]</button><div id="${escAttr(uid)}-custody"></div>`
      : "";
    return [line("SHA-256 of the text the importer read", code(hex) + check) + joined];
  }

  function recordLines(e, c) {
    const out = [];
    const ptrs = ((c && c.evidence && c.evidence.rawRecords) || []).filter((p) => c && realPointer(p, c));
    ptrs.forEach((p) => {
      const id = p.recordId ? `, record id ${code(p.recordId)}` : "";
      out.push(line("Record", `${code(p.locator)} in ${code(p.source)}${id}`));
    });
    if (!ptrs.length) out.push(line("Record", esc(NO_LOCATOR)));
    if (e.sourceRecordId) out.push(line("Log record identity", code(e.sourceRecordId)));
    if (Array.isArray(e.recordReaders) && e.recordReaders.length) {
      const of = e.recordReadersRecordId ? ` (record ${code(e.recordReadersRecordId)})` : "";
      out.push(line("Read by", e.recordReaders.map(code).join(", ") + of));
    }
    if (c && c.producer) {
      const p = c.producer;
      out.push(line("Producer", `${code(p.importer)} parser ${code(p.parserVersion)}, mapping ${code(p.mappingVersion)}`));
    }
    return out;
  }

  function fieldLines(c) {
    const paths = Object.keys(c.fieldProvenance || {}).filter((p) => KEY_FIELD.test(p)).slice(0, MAX_FIELDS);
    const rows = paths.map((path) => {
      const v = valueAt(c, path);
      const pv = provenanceOf(c, path) || {};
      const how = pv.origin === "derived"
        ? `derived by ${esc(pv.derivation || "an unnamed rule")}`
        : "raw";
      const from = pv.rawFields && pv.rawFields.length
        ? ` from ${pv.rawFields.map(code).join(", ")}`
        : "";
      const rec = (pv.recordLocators || []).length ? `, record ${pv.recordLocators.map(code).join(", ")}` : "";
      return `<li>${code(path)} = ${code(v == null ? "" : String(v))} <span data-safe-style="${MUTED}">(${how}${from}, ${esc(pv.confidence || "unknown")} confidence${rec})</span></li>`;
    });
    const t = c.time || {};
    const time = t.observed != null
      ? [line("Time as recorded", `${code(t.observed)} → ${code(t.normalized)} (${esc(t.timezone || "?")}, ${esc(t.precision || "?")} precision, clock ${esc(t.clockConfidence || "?")})`)]
      : [];
    if (!rows.length) return time;
    return time.concat([
      `<div data-safe-style="${MUTED}">Fields (source field names; the raw value itself is not stored):</div><ul data-safe-style="margin:2px 0 2px 16px;padding:0">${rows.join("")}</ul>`,
    ]);
  }

  function aggregateLines(e, caseId, uid) {
    const s = e.sourceRecords;
    const out = [line("Stands for", `${esc(String(s.count))} source records`)];
    if (s.refs && s.refs.length) out.push(line("Sample", s.refs.map(code).join(", ")));
    if (s.conflict) out.push(`<div>A member record shares its record id with a record of different content already imported.</div>`);
    if (s.hashIdentified) out.push(`<div>Some members had no provider record id and are identified by a content hash.</div>`);
    if (caseId) {
      out.push(`<div><button type="button" class="ev-jump" data-act="evTrailRecords" data-case="${escAttr(caseId)}" data-group="${escAttr(s.group)}" data-target="${escAttr(uid)}-records">[show source records]</button><div id="${escAttr(uid)}-records"></div></div>`);
    }
    return out;
  }

  function evidenceTrailHtml(e, caseId) {
    if (!e || !inSlice(e)) return "";
    const uid = `evtrail-${++trailSeq}`;
    const c = e.canonical;
    let parts = [];
    if (e.sourceRecords) parts = parts.concat(aggregateLines(e, caseId, uid));
    if (c && c.evidence) {
      if (e.sourceRecords) parts.push(`<div data-safe-style="${MUTED}">The envelope below is one representative record of the group.</div>`);
      const legacy = c.producer && c.producer.importer === "legacy-upgrade";
      parts = parts.concat(legacy ? [line("Source file", esc(NO_HASH))] : hashLines(c, caseId, uid));
      parts = parts.concat(recordLines(e, c), legacy ? [] : fieldLines(c));
    } else if (!e.sourceRecords) {
      parts = parts.concat(recordLines(e, null), [line("Source file", esc(NO_HASH))]);
    }
    return `<div class="ev-trail"><strong>Evidence trail</strong>${parts.join("")}</div>`;
  }

  function stillShowing(caseId) {
    const cur = document.getElementById("caseId");
    return !cur || cur.value === caseId;
  }

  function evTrailCheckCustody(el) {
    const { case: caseId, hash, target } = el.dataset;
    const box = document.getElementById(target);
    if (!box || !caseId || !hash) return;
    el.disabled = true;
    fetch(`/cases/${encodeURIComponent(caseId)}/custody`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((j) => {
        if (!stillShowing(caseId)) return;
        const want = hash.toLowerCase();
        const seen = new Map();
        ((j && j.records) || []).forEach((r) => {
          // Intake entries only: an export or transfer of the case's own output can share no file
          // with the evidence, and a later access entry would show the wrong date.
          if (!r || INTAKE.indexOf(r.event) === -1 || typeof r.sha256 !== "string") return;
          if (r.sha256.toLowerCase() === want && !seen.has(r.artifactPath)) seen.set(r.artifactPath, r);
        });
        if (!seen.size) {
          box.innerHTML = `<div>No custody receipt has this hash. The importer hashes the decoded text, so a file with a byte-order mark or in UTF-16 does not match its receipt, which hashes the original bytes.</div>`;
          return;
        }
        const items = [...seen.values()].map((r) => {
          const name = String(r.artifactPath || "").split(/[\\/]/).pop() || r.artifactPath;
          const size = r.bytes != null ? `, ${esc(String(r.bytes))} bytes` : "";
          return `<li>${code(name)} (${esc(r.event || "recorded")} ${esc(r.collectedAt || "")}${size})</li>`;
        });
        box.innerHTML = `<div>Custody receipt${items.length > 1 ? "s" : ""} with the same hash:</div><ul data-safe-style="margin:2px 0 2px 16px;padding:0">${items.join("")}</ul>`;
      })
      .catch(() => {
        if (stillShowing(caseId)) box.innerHTML = "<div>Could not read the custody record.</div>";
      })
      .finally(() => { el.disabled = false; });
  }

  function renderRecords(box, target, note, next, caseId, group) {
    const rows = loaded.get(target) || [];
    const more = next != null
      ? `<button type="button" class="ev-jump" data-act="evTrailRecords" data-case="${escAttr(caseId)}" data-group="${escAttr(group)}" data-target="${escAttr(target)}" data-after="${escAttr(String(next))}">[next page]</button>`
      : "";
    box.innerHTML = `<ul data-safe-style="margin:2px 0 2px 16px;padding:0">${rows.join("")}</ul>${note}${more}`;
  }

  function evTrailLoadRecords(el) {
    const { case: caseId, group, target, after } = el.dataset;
    const box = document.getElementById(target);
    if (!box || !caseId || !group) return;
    if (!after) loaded.delete(target);
    el.disabled = true;
    const q = `?limit=${PAGE}${after ? `&after=${encodeURIComponent(after)}` : ""}`;
    fetch(`/cases/${encodeURIComponent(caseId)}/source-records/${encodeURIComponent(group)}${q}`)
      .then((r) => r.json().then((j) => ({ ok: r.ok, status: r.status, j })))
      .then(({ ok, status, j }) => {
        if (!stillShowing(caseId)) return;
        if (!ok) {
          const why = status === 501
            ? "Source record paging is not configured on this server."
            : "Could not read the source records.";
          return renderRecords(box, target, `<div>${esc(why)}</div>`, after || null, caseId, group);
        }
        const rows = (loaded.get(target) || []).concat(((j && j.members) || []).map((m) =>
          `<li>${code(m.ref)} ${m.locator ? code(m.locator) : `<span data-safe-style="${MUTED}">no locator</span>`}</li>`));
        loaded.set(target, rows);
        renderRecords(box, target, `<div data-safe-style="${MUTED}">${esc(String(rows.length))} of ${esc(String(j.total))} shown.</div>`, j.next, caseId, group);
      })
      .catch(() => {
        if (stillShowing(caseId)) renderRecords(box, target, "<div>Could not read the source records.</div>", after || null, caseId, group);
      })
      .finally(() => { el.disabled = false; });
  }

  window.evidenceTrailHtml = evidenceTrailHtml;
  window.evTrailCheckCustody = evTrailCheckCustody;
  window.evTrailLoadRecords = evTrailLoadRecords;
})();
