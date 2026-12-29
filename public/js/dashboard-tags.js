// Analyst triage tags — extracted from dashboard.html (issue #415, tier 3).
//
// Two escapes, and they cross in opposite directions, so they get different answers.
//
// tagTarget was WRITTEN from js/dashboard-bulk-select.js — `tagTarget = { bulk: true, ... }` —
// to aim the tag modal at a multi-selection. That is an operation, not a variable, so it is
// setBulkTagTarget(). tagsByTarget was READ by two modules, one iterating every list and one
// looking a single target up, so it exports the two questions they actually ask rather than the
// Map: eachTagList() and tagsForTarget().
//
// None of the three could be published as the binding itself — the manifest requires published
// names to be callable.
(function () {
  "use strict";

  // Hand labels on any entity, independent of AI severity. Stored in a per-case side file
  // (state/tags.json); survive synthesis. Shown inline as colored pills + a 🏷 add button.
  let tagsByTarget = new Map(); // "type:id" -> [tag]
  let tagTarget = null; // currently-open { type, id } in the tag modal
  const SUGGESTED_TAGS = [
    "confirmed-malicious",
    "false-positive",
    "needs-review",
    "benign-admin",
    "key-evidence",
    "pivot-point",
    "persistence",
    "lateral-movement",
    "c2-comms",
    "exfil",
    "credential-access",
    "initial-access",
  ];

  // An annotation's keys (#1715): its own `type:id`, plus the event it lives on today when correlation
  // folded the one it was made on into another (the server adds resolvedTargetId for that case only).
  function annotationKeys(a) {
    const keys = [targetKey(a.targetType, a.targetId)];
    if (a.resolvedTargetId) keys.push(targetKey(a.targetType, a.resolvedTargetId));
    return keys;
  }

  // ---- the automatic tagger's labels, carried by the pages (#2059) ----
  // GET /tags carries analyst tags only: on an auto-tagged case the tagger's event tags are one per
  // matched event and label (~10 MB), and every tag change made every dashboard re-read them all. They
  // now arrive with each timeline page — `eventTaggerTags` on /state and /super-timeline, keyed by row
  // id — and gather here, so a row shows exactly the pills it did. A page is authoritative for the
  // rows it lists (a listed row it does not tag has no tagger tags) and says nothing about the rest;
  // a removal on rows held but not on a page shows up as a new tagger version on the tag list
  // (X-Tagger-Tags-Version), and then every row held is asked again.
  const TAGGER_ASK_CHUNK = 5000; // the server's per-request bound (analysis/taggerRowTags.ts)
  let taggerCase = null;
  let taggerByEvent = new Map(); // event id -> [{ id, label, author }]
  let taggerKnown = new Set(); // event ids whose tagger tags are known, or asked for
  let taggerVersion = null;
  // #2929: moves when the owner changes or a case load is cancelled, so an ask sent before a cancel
  // and a reopen of the same case never replaces what the reopened case's pages carried.
  let taggerGen = 0;

  function taggerForCase(caseId) {
    if (!caseId || caseId === taggerCase) return;
    taggerGen++;
    taggerCase = caseId;
    taggerByEvent = new Map();
    taggerKnown = new Set();
    taggerVersion = null;
  }

  // A page landed (a /state reply, a push, a super-timeline page). A page that carries tagger tags is
  // taken as given for every row it lists; rows a push brought (it carries no page tags) that nobody
  // has described yet are asked about once.
  function absorbPage(data, rows) {
    if (!data || !Array.isArray(rows)) return;
    if (typeof data.caseId === "string") taggerForCase(data.caseId);
    const carried = data.eventTaggerTags && typeof data.eventTaggerTags === "object" ? data.eventTaggerTags : null;
    const unknown = [];
    rows.forEach((e) => {
      const id = e && typeof e.id === "string" ? e.id : null;
      if (!id) return;
      if (carried && Object.prototype.hasOwnProperty.call(carried, id) && Array.isArray(carried[id])) {
        taggerByEvent.set(id, carried[id]);
        taggerKnown.add(id);
      } else if (carried) {
        // The page is authoritative for its own rows: a listed row it does not tag has none now.
        taggerByEvent.delete(id);
        taggerKnown.add(id);
      } else if (!taggerKnown.has(id)) {
        unknown.push(id);
      }
    });
    if (unknown.length) askTaggerTags(unknown);
  }

  function heldRowIds() {
    // Read through the accessors, never cached (tests/dashboard/dashboardState.test.ts).
    const rows = [].concat(
      (DfirState.lastState() && DfirState.lastState().forensicTimeline) || [],
      (DfirState.lastSuperData() && DfirState.lastSuperData().events) || [],
    );
    return [...new Set(rows.map((e) => e && e.id).filter((id) => typeof id === "string"))];
  }

  // Ask the server for these rows' tagger tags (bounded chunks), replace what is known of them, repaint.
  function askTaggerTags(ids) {
    const caseId = taggerCase;
    if (!caseId || !ids.length) return;
    const gen = taggerGen;
    const live = () => gen === taggerGen && taggerCase === caseId;
    ids.forEach((id) => taggerKnown.add(id));
    const chunks = [];
    for (let i = 0; i < ids.length; i += TAGGER_ASK_CHUNK) chunks.push(ids.slice(i, i + TAGGER_ASK_CHUNK));
    chunks
      .reduce(
        (prev, chunk) =>
          prev.then(() =>
            fetch(`/cases/${encodeURIComponent(caseId)}/tags/tagger-for`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ ids: chunk }),
            })
              .then((r) => {
                if (!r.ok) throw new Error("HTTP " + r.status);
                return r.json();
              })
              .then((body) => {
                if (!live()) return;
                const found = (body && body.eventTaggerTags) || {};
                chunk.forEach((id) => {
                  if (Object.prototype.hasOwnProperty.call(found, id) && Array.isArray(found[id])) taggerByEvent.set(id, found[id]);
                  else taggerByEvent.delete(id);
                });
              }),
          ),
        Promise.resolve(),
      )
      .then(() => {
        if (live()) repaintTags();
      })
      .catch(() => {
        // Left unknown, so the next page or tag change asks again; the pills shown stay as they were.
        if (live()) ids.forEach((id) => taggerKnown.delete(id));
      });
  }

  if (typeof DfirState !== "undefined" && DfirState.onLastStateChange) {
    DfirState.onLastStateChange((next) => absorbPage(next, next && next.forensicTimeline));
    DfirState.onLastSuperDataChange((next) => absorbPage(next, next && next.events));
  }

  // The tagger tags of one event, shaped like the list's tags so the pills and the modal read both.
  function taggerTagsOf(type, id) {
    if (type !== "event") return [];
    const key = String(id);
    return (taggerByEvent.get(key) || []).map((t) => ({
      id: t.id,
      targetType: "event",
      targetId: key,
      label: t.label,
      author: t.author,
    }));
  }
  function tagsOf(type, id) {
    return taggerTagsOf(type, id).concat(tagsByTarget.get(targetKey(type, id)) || []);
  }

  // The hover text of a tag pill. A collector-footprint tag (#2487) says what its author encodes —
  // the collection whose identity and run window the row matches — instead of the raw author string.
  const COLLECTOR_NOTE_PREFIX = "tagger:dfir-collector:";
  const TRUSTED_NOTE_PREFIX = "tagger:trusted-activity:";
  function tagPillTitle(t) {
    const author = String((t && t.author) || "");
    if (author.startsWith(COLLECTOR_NOTE_PREFIX)) {
      return `Matches the identity and run window of DFIR Companion collection ${author.slice(COLLECTOR_NOTE_PREFIX.length)} — the collector's own API call (grade unchanged)`;
    }
    if (author.startsWith(TRUSTED_NOTE_PREFIX)) {
      // #2561: tagger:trusted-activity:<label>:<value> — the value may hold colons (an ARN).
      const rest = author.slice(TRUSTED_NOTE_PREFIX.length);
      const at = rest.indexOf(":");
      return `Analyst-marked trusted source (${rest.slice(0, at)}: ${rest.slice(at + 1)}) — routine activity, grade unchanged`;
    }
    return `tag by ${author}`;
  }

  function tagPills(type, id) {
    // One pill per label: a tag on an event correlation folded into this one (#1715) may repeat a label.
    const list = tagsOf(type, id).filter(
      (t, i, all) =>
        !(t.label === "starred" && t.targetType === "event") &&
        all.findIndex((o) => o.label === t.label) === i,
    );
    return list
      .map((t) => {
        const c = tagColor(t.label);
        return `<span class="tag-pill" data-safe-style="color:${c};border-color:${c}" title="${escAttr(tagPillTitle(t))}">${esc(t.label)}</span>`;
      })
      .join("");
  }
  // A super-timeline row's pills (js/dashboard-super-timeline.js): each one filters the super-timeline
  // to that single tag (the st-tag-filter click sets the Tags box and reloads). A collector-footprint
  // tag (#2487) also says which collection's identity and run window the row matches.
  function filterTagPills(type, id) {
    return tagsOf(type, id)
      .filter((t) => !(t.label === "starred" && t.targetType === "event"))
      .map((t) => {
        const c = tagColor(t.label);
        const note = String(t.author || "").startsWith(COLLECTOR_NOTE_PREFIX) ? `${tagPillTitle(t)}. ` : "";
        return `<span class="tag-pill st-tag-filter" data-label="${escAttr(t.label)}" data-safe-style="color:${c};border-color:${c};cursor:pointer" title="${escAttr(note)}Filter the super-timeline to this tag">${esc(t.label)}</span>`;
      })
      .join("");
  }
  function tagAddBtn(type, id) {
    return `<button class="tag-add" data-tt="${escAttr(type)}" data-ti="${escAttr(String(id))}" title="Add / edit triage tags">${ICON_TAG}</button>`;
  }
  function tagChip(type, id) {
    return tagPills(type, id) + tagAddBtn(type, id);
  }

  // Repaint what shows tags from what is held — no fetch.
  function repaintTags() {
    if (DfirState.lastState()) render(DfirState.lastState());
    if (typeof refreshSuperRows === "function") refreshSuperRows();
    if (tagTarget) renderTagModal();
  }

  // The tagger version on the list moved: the tagger tags the pages carried may be stale.
  function noteTaggerVersion(version) {
    if (typeof version !== "string" || !version) return;
    const moved = taggerVersion !== null && version !== taggerVersion;
    taggerVersion = version;
    if (moved) askTaggerTags(heldRowIds());
  }

  // Every tag change broadcasts tags_changed, and a bulk star sends one per event (#2059). One fetch
  // runs at a time; whatever arrives meanwhile is answered by ONE trailing fetch after it.
  //
  // THE LOCK IS A TOKEN, NOT A FLAG (#2400). The case load and the reconnect catch-up hand an
  // abandoned request a promise that never settles (js/case-load-progress.js), so a lock released
  // only when its fetch settles stayed on for the rest of the session: one cancelled or switched-away
  // case load froze tags and stars in every case. runPanelLoaders announces each abandonment and
  // resetTagLoads() drops the token; a fetch whose token is no longer current — one that does settle
  // late — neither paints nor releases the newer fetch's lock nor takes its trailing fetch.
  let tagsLoad = null; // { caseId } of the fetch holding the lock, or null
  let tagsAgain = null; // the case a change arrived for while a fetch was out
  // #2904: is `caseId` still the case on screen? Fails open when there is no #caseId to read.
  function tagsOnScreen(caseId) {
    const el = typeof document === "undefined" ? null : document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  // #2904: the case whose tags the index holds. Event ids recur across cases, so a load for another
  // case drops the previous case's tags — and closes an open tag editor, whose save would
  // land on this case — at once (no render: this case's render reads the empty index).
  let tagsCase = null;
  let tagsGen = 0; // #2933: an add's answer applies only in the generation it was sent in (owner change / cancel)
  function clearTags(caseId) {
    tagsGen++;
    tagsCase = caseId;
    tagsByTarget = new Map(); // the stars were reset with the case switch (dashboard-case-connect.js)
    if (tagTarget) closeTagModal();
  }
  // #2915: a cancelled or failed case load drops the index, the lock (the aborted fetch never
  // settles) and an open editor — no render, as at the switch. The next open — the same case
  // included — reads the tags again.
  // #2940: another case opening does the same at the switch (this loader may never run for it).
  function onTagsReset(caseId) {
    if (caseId !== null && caseId === tagsCase) return;
    resetTagLoads();
    clearTags(caseId);
    taggerGen++; // #2929: an ask on its way is dropped, and every row may be asked about again
    taggerKnown = new Set();
  }
  function loadTags(caseId) {
    if (!tagsOnScreen(caseId)) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onTagsReset);
    if (tagsCase !== caseId) clearTags(caseId);
    if (tagsLoad) {
      tagsAgain = caseId;
      return;
    }
    const token = { caseId };
    tagsLoad = token;
    fetchTags(caseId, token)
      .catch((e) => {
        // #3229: a background reload that fails keeps the old pills; say so once on the console.
        if (tagReloadWarned) return;
        tagReloadWarned = true;
        if (typeof console !== "undefined") console.warn((e && e.message) || "tag list reload failed");
      })
      .then(() => {
        if (tagsLoad !== token) return; // abandoned meanwhile: the lock is no longer this fetch's
        tagsLoad = null;
        const next = tagsAgain;
        tagsAgain = null;
        if (next !== null) loadTags(next);
      });
  }
  let tagReloadWarned = false;
  function resetTagLoads() {
    tagsLoad = null;
    tagsAgain = null;
  }
  if (typeof addEventListener === "function")
    addEventListener("dfir:panel-requests-abandoned", resetTagLoads);

  function fetchTags(caseId, token) {
    taggerForCase(caseId);
    return fetch(`/cases/${caseId}/tags`)
      .then((r) => {
        // #3229: a refused reload must not touch the index — the pills already held stay.
        if (!r.ok) throw new Error("tag list reload failed: HTTP " + r.status);
        const version = r.headers && r.headers.get ? r.headers.get("X-Tagger-Tags-Version") : null;
        return r.json().then((list) => ({ list, version }));
      })
      .then(({ list, version }) => {
        if (token && tagsLoad !== token) return; // abandoned — a newer load owns the tag list now
        if (tagsAgain !== null && tagsAgain !== caseId) return; // the analyst moved to another case meanwhile
        if (!tagsOnScreen(caseId)) return; // #2904: the same, when no newer load was queued
        if (!Array.isArray(list)) throw new Error("tag list reload failed: not a list");
        noteTaggerVersion(version);
        tagsByTarget = new Map();
        list.forEach((t) => {
          // A tag on an event correlation later folded into another (#1715) shows on both: the raw
          // super-timeline row keeps its own id, and the forensic event lives on as resolvedTargetId.
          annotationKeys(t).forEach((k) => {
            let arr = tagsByTarget.get(k);
            if (!arr) {
              arr = [];
              tagsByTarget.set(k, arr);
            }
            arr.push(t);
          });
        });
        deriveStarred(); // stars are tags — rebuild the star lookup with every tag load
        migrateLocalStars(caseId); // one-time: push legacy localStorage stars up as tags
        if (DfirState.lastState()) typeof renderSoon === "function" ? renderSoon() : render(DfirState.lastState()); // refresh inline pills
        // A tag change alters the super-timeline's Tags filter facet + tag-filtered results (both now
        // server-driven by tags), so reload it rather than a cache re-render — but only when its section
        // has already been loaded, so we don't fire a fetch on the initial case-load loadTags().
        if (DfirState.lastSuperData()) loadSuperTimeline();
        if (tagTarget) renderTagModal(); // refresh an open editor (live collaboration)
      });
  }

  function openTagModal(type, id) {
    tagTarget = { type, id };
    document.getElementById("tagOverlay").classList.add("open");
    renderTagModal();
    document.getElementById("tagInput").focus();
  }
  function closeTagModal() {
    tagTarget = null;
    document.getElementById("tagOverlay").classList.remove("open");
    document.getElementById("tagInput").value = "";
    document.getElementById("tagMsg").textContent = "";
  }
  function renderTagModal() {
    if (!tagTarget) return;
    // Bulk mode: tag N entities at once (current tags not shown, only add-flow)
    if (tagTarget.bulk) {
      const t = tagTarget.targetType || "event";
      document.getElementById("tagTitle").textContent =
        `Add tags to ${tagTarget.ids.length} selected ${t}${tagTarget.ids.length !== 1 ? "s" : ""}`;
      document.getElementById("tagCurrent").innerHTML =
        `<div data-safe-style='color:var(--text-muted);font-size:12px'>Tags will be added to all selected ${t}s. Individual existing tags are not shown in bulk mode.</div>`;
      const sug = document.getElementById("tagSuggest");
      sug.innerHTML = SUGGESTED_TAGS.map((l) => {
        const c = tagColor(l);
        return `<button class="tag-suggest-btn" data-safe-style="color:${c};border-color:${c}" data-label="${escAttr(l)}">+ ${esc(l)}</button>`;
      }).join("");
      sug
        .querySelectorAll(".tag-suggest-btn")
        .forEach(
          (b) => (b.onclick = () => addTag(b.getAttribute("data-label"))),
        );
      return;
    }
    // Single-target mode
    const list = tagsOf(tagTarget.type, tagTarget.id); // the tagger's too, each removable (#2059)
    document.getElementById("tagTitle").textContent =
      `Tags on ${tagTarget.type} ${tagTarget.id}`;
    const cur = document.getElementById("tagCurrent");
    cur.innerHTML = list.length
      ? list
          .map((t) => {
            const c = tagColor(t.label);
            return (
              `<span class="tag-current-pill" data-safe-style="color:${c};border-color:${c}" title="by ${escAttr(t.author)}">${esc(t.label)}` +
              `<button class="tag-del" data-id="${escAttr(t.id)}" title="Remove">✕</button></span>`
            );
          })
          .join("")
      : "<div data-safe-style='color:var(--text-muted);font-size:12px'>No tags yet.</div>";
    cur
      .querySelectorAll(".tag-del")
      .forEach((b) => (b.onclick = () => deleteTag(b.getAttribute("data-id"))));
    const applied = new Set(list.map((t) => t.label));
    const sug = document.getElementById("tagSuggest");
    sug.innerHTML = SUGGESTED_TAGS.filter((l) => !applied.has(l))
      .map((l) => {
        const c = tagColor(l);
        return `<button class="tag-suggest-btn" data-safe-style="color:${c};border-color:${c}" data-label="${escAttr(l)}">+ ${esc(l)}</button>`;
      })
      .join("");
    sug
      .querySelectorAll(".tag-suggest-btn")
      .forEach((b) => (b.onclick = () => addTag(b.getAttribute("data-label"))));
  }
  function addTag(label) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId || !tagTarget || !String(label || "").trim()) return;
    const msg = document.getElementById("tagMsg"), gen = tagsGen;
    const live = () => gen === tagsGen && tagsOnScreen(caseId);
    msg.textContent = "adding…";
    // Bulk mode: add the tag to every selected entity. Serialize the POSTs — the server's
    // TagsStore.add() is read-modify-write on tags.json, so concurrent requests clobber each
    // other (last write wins) and only one tag would survive. Await each before the next.
    if (tagTarget.bulk) {
      (async () => {
        try {
          const ids = tagTarget.ids;
          const bulkTargetType = tagTarget.targetType || "event";
          for (let i = 0; i < ids.length; i++) {
            if (!live()) return; // #2933: a cancel or a switch stops the run — no more tags for it
            msg.textContent = `adding… (${i + 1}/${ids.length})`;
            const r = await fetch(`/cases/${caseId}/tags`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                targetType: bulkTargetType,
                targetId: ids[i],
                author: investigatorName(),
                label,
              }),
            });
            if (!r.ok) throw new Error("HTTP " + r.status);
          }
          if (!live()) return;
          document.getElementById("tagInput").value = "";
          msg.textContent = "";
          loadTags(caseId);
        } catch (e) {
          if (live()) msg.textContent = "failed: " + e.message;
        }
      })();
      return;
    }
    // Single-target mode
    fetch(`/cases/${caseId}/tags`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetType: tagTarget.type,
        targetId: tagTarget.id,
        author: investigatorName(),
        label,
      }),
    })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(() => {
        if (!live()) return;
        document.getElementById("tagInput").value = "";
        msg.textContent = "";
        loadTags(caseId);
      })
      .catch((e) => live() && (msg.textContent = "failed: " + e.message));
  }
  function deleteTag(id) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    // #3229: a refused delete used to be silent and reload as if it had worked. Say why in the
    // modal the ✕ lives in, as addTag does, while that case is still on screen.
    const gen = tagsGen;
    const live = () => gen === tagsGen && tagsOnScreen(caseId);
    fetch(`/cases/${caseId}/tags/${id}`, { method: "DELETE" })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        loadTags(caseId);
      })
      .catch((e) => {
        const msg = document.getElementById("tagMsg");
        if (live() && msg) msg.textContent = "remove failed: " + ((e && e.message) || "network error");
      });
  }

  // The modal's four controls, which had been left in the page's wiring block and read their
  // handlers at LOAD — with this module extracted a 404 would throw there before the facade could
  // report anything. Fourteenth wrong-owner case in this PR.
  function initTagModal() {
    document.getElementById("tagAddBtn").onclick = () =>
      addTag(document.getElementById("tagInput").value);
    document.getElementById("tagClose").onclick = closeTagModal;
    document.getElementById("tagOverlay").addEventListener("click", (e) => {
      if (e.target.id === "tagOverlay") closeTagModal();
    });
    document.getElementById("tagInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addTag(e.target.value);
      }
    });
  }

  // ---- what the other modules ask ----
  // js/dashboard-bulk-select.js, aiming the modal at a multi-selection.
  function setBulkTagTarget(ids, targetType) {
    tagTarget = { bulk: true, ids, targetType: targetType || "event" };
  }
  // js/dashboard-starred.js, deriving the starred set from every tag list.
  // Each tag ONCE, like eachCommentList: a tag on a folded event sits in two buckets (#1715).
  function eachTagList(fn) {
    const seen = new Set();
    tagsByTarget.forEach((list) => fn(list.filter((t) => !seen.has(t.id) && seen.add(t.id))));
  }
  // js/dashboard-super-timeline.js, rendering one row's pills.
  // `key` is targetKey(type, id); the row's tagger tags come from its page (#2059).
  function tagsForTarget(key) {
    const k = String(key);
    const at = k.indexOf(":");
    return at < 0 ? tagsByTarget.get(k) || [] : tagsOf(k.slice(0, at), k.slice(at + 1));
  }

  window.initTagModal = initTagModal;
  window.addTag = addTag;
  window.closeTagModal = closeTagModal;
  window.loadTags = loadTags;
  window.openTagModal = openTagModal;
  window.renderTagModal = renderTagModal;
  window.tagAddBtn = tagAddBtn;
  window.tagChip = tagChip;
  window.tagPills = tagPills;
  window.setBulkTagTarget = setBulkTagTarget;
  window.eachTagList = eachTagList;
  window.tagsForTarget = tagsForTarget;
  window.tagPillTitle = tagPillTitle;
  window.filterTagPills = filterTagPills;
})();
