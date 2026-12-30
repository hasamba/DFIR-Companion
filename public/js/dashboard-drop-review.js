// The review of a large drop (#4334) — the #dropReview banner: what was dropped, by log type, with a
// suggested choice for each; Start import; and the files set to Later.
// loadDropStatus() (dashboard-import-changes.js) asks for it, and its case reset retires it. The server
// sends drop_status_changed on every change, so there is no timer here.
// NOT AN ES MODULE: published as window.loadDropReview / window.resetDropReview.
(function () {
  "use strict";

  const SHOWN = 500; // file rows drawn at once; the filter and the date range reach the rest
  const HINT = { import: "Import", part: "Part first", later: "Later" };
  const LABEL = { import: "Import", choose: "Choose files", later: "Later" };

  const fresh = () => ({ data: null, choices: {}, open: null, files: {}, from: "", to: "", name: "", busy: false });
  let view = fresh();
  let reviewCase = null;
  let reviewSeq = 0; // moves on with every read and every reset: an older answer paints nothing
  let saving = Promise.resolve();

  const box = () => document.getElementById("dropReview");
  const onScreen = (caseId) => {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  };
  const say = (text) => {
    document.getElementById("status").textContent = text;
  };
  const url = (path, caseId = reviewCase) => `/cases/${encodeURIComponent(caseId)}/drop/review${path}`;
  const plural = (n, one) => `${Number(n).toLocaleString("en-US")} ${one}${n === 1 ? "" : "s"}`;
  function size(bytes) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let n = Number(bytes) || 0;
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i++;
    }
    return `${i && n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
  }
  const readJson = (r) =>
    r.json().then(
      (j) => (r.ok ? j : Promise.reject(new Error((j && j.error) || r.status))),
      () => Promise.reject(new Error(r.status)),
    );
  // The case is named by the caller: a request that waited for a save must not follow a case switch.
  const send = (caseId, method, path, body) =>
    fetch(url(path, caseId), { method, headers: { "content-type": "application/json" }, body: JSON.stringify(body) }).then(readJson);

  // --- the choices -------------------------------------------------------------------------------------
  const pickedOf = (id) => new Set((view.choices[id] || { picked: [] }).picked);
  function choose(id, choice, picked) {
    const was = view.choices[id] || { picked: [] };
    view.choices = { ...view.choices, [id]: { choice, picked: picked || was.picked } };
    save();
  }
  // Kept on the server after each change, one write after the other, so a reload or a restart shows them.
  function save() {
    const caseId = reviewCase;
    const at = reviewSeq;
    const body = { id: view.data.review.id, choices: view.choices };
    saving = saving
      .then(() => send(caseId, "PUT", "/choices", body))
      .catch((e) => {
        if (caseId === reviewCase && at === reviewSeq) say("could not keep the choice: " + e.message);
      });
  }

  // --- the file list of one type -----------------------------------------------------------------------
  const listKey = (list, id) => `${list}:${id}`;
  function openList(list, id) {
    const key = listKey(list, id);
    view = { ...view, open: key, from: "", to: "", name: "" };
    if (view.files[key]) return paint();
    paint();
    const at = reviewSeq;
    fetch(url(`/files?type=${encodeURIComponent(id)}${list === "later" ? "&list=later" : ""}`))
      .then(readJson)
      .then((d) => {
        if (at !== reviewSeq) return;
        view.files = { ...view.files, [key]: d.files || [] };
        paint();
      })
      .catch((e) => at === reviewSeq && say("could not list the files: " + e.message));
  }
  const day = (iso) => String(iso || "").slice(0, 10);
  // By day. A file whose end was not read (a compressed one) counts by its first time only.
  const inRange = (f) =>
    !!f.from && (!view.to || day(f.from) <= view.to) && (!view.from || day(f.to || f.from) >= view.from);
  const named = (f) => !view.name || f.relpath.toLowerCase().includes(view.name.toLowerCase());

  // The rows the name filter leaves; typing in it redraws only these, so the box keeps the cursor.
  function fileRows(files, picked) {
    const match = files.filter(named);
    const rows = match
      .slice(0, SHOWN)
      .map(
        (f) =>
          `<label class="dr-file"><input type="checkbox" data-dr="tick" data-path="${esc(f.relpath)}"` +
          `${picked.has(f.relpath) ? " checked" : ""}><span class="dr-path">${esc(f.relpath)}</span>` +
          `<span>${size(f.size)}</span><span>${f.from ? esc(f.from.slice(0, 16).replace("T", " ")) : "no time read"}</span></label>`,
      )
      .join("");
    const more = match.length - SHOWN;
    return (
      (rows || "No file with this name.") +
      (more > 0 ? `<div class="dr-note">${plural(more, "more file")} not shown: use the dates or the name filter.</div>` : "")
    );
  }
  function fileList(list, id, picked) {
    const files = view.files[listKey(list, id)];
    if (!files) return `<div class="dr-list">Reading the list…</div>`;
    return (
      `<div class="dr-list"><div class="dr-tools">` +
      `<label>From <input type="date" data-dr="from" value="${esc(view.from)}"></label>` +
      `<label>To <input type="date" data-dr="to" value="${esc(view.to)}"></label>` +
      `<button class="rb-no" data-dr="tick-range">Tick these dates</button>` +
      `<input type="search" data-dr="name" placeholder="Filter by name" value="${esc(view.name)}">` +
      `<button class="rb-no" data-dr="tick-shown">Tick all that match</button>` +
      `<button class="rb-no" data-dr="tick-none">Clear</button>` +
      `<b>${plural(picked.size, "file")} ticked</b></div>` +
      `<div class="dr-note">Times are the first ones read from each file (UTC). A compressed file counts by its first time only; a file with no time read is not ticked by date.</div>` +
      `<div class="dr-files">${fileRows(files, picked)}</div></div>`
    );
  }

  // --- the card ----------------------------------------------------------------------------------------
  function typeRow(t) {
    const c = view.choices[t.id] || { choice: t.choice, picked: t.picked };
    const buttons = (t.whole ? ["import", "later"] : ["import", "choose", "later"])
      .map(
        (k) =>
          `<button class="dr-pick" data-dr="choice" data-type="${esc(t.id)}" data-choice="${k}" ` +
          `aria-pressed="${c.choice === k}">${LABEL[k]}</button>`,
      )
      .join("");
    const none = c.choice === "choose" && !c.picked.length;
    const state =
      c.choice !== "choose"
        ? ""
        : none
          ? `<div class="dr-note">No file is chosen, so all of them go to Later.</div>`
          : `<div class="dr-note">${plural(c.picked.length, "file")} chosen; the others go to Later.</div>`;
    const open = c.choice === "choose" && view.open === listKey("review", t.id);
    return (
      `<tr><td><b>${esc(t.label)}</b>${t.notImported ? `<div class="dr-note">${esc(t.notImported)}</div>` : ""}</td>` +
      `<td class="dr-num">${plural(t.files, "file")}</td><td class="dr-num">${size(t.bytes)}</td>` +
      `<td><b>${HINT[t.advice] || ""}</b><div class="dr-note">${esc(t.reason)}</div></td>` +
      `<td class="dr-choice">${buttons}${state}</td></tr>` +
      (open ? `<tr><td colspan="5">${fileList("review", t.id, new Set(c.picked))}</td></tr>` : "")
    );
  }
  function capacity(r) {
    const out = [];
    if (Number.isFinite(r.freeBytes)) out.push(`Free disk space: ${size(r.freeBytes)}.`);
    if (r.superCap > 0 && Number.isFinite(r.superRows)) {
      const pct = Math.min(100, Math.round((100 * r.superRows) / r.superCap));
      out.push(
        `Super-timeline: ${plural(r.superRows, "row")} of ${Number(r.superCap).toLocaleString("en-US")} (${pct}% full). ` +
          `When it is full, new rows push out older ones, so a very large import can remove rows you need.`,
      );
    } else if (r.superCap === null && Number.isFinite(r.superRows)) {
      out.push(`Super-timeline: ${plural(r.superRows, "row")}, no row limit. Watch the free disk space.`);
    }
    return out.length ? `<div class="dr-line">${out.join(" ")}</div>` : "";
  }
  function reviewCard(d) {
    const r = d.review;
    return (
      `<div class="rb-head">📥 Large drop: ${plural(r.files, "file")}, ${size(r.bytes)}. Choose what to import</div>` +
      `<div class="dr-line">Nothing in this list is imported until you press Start import. The type comes from a small sample of each file. ` +
      `No file is deleted: what you set to Later stays in the drop folder, and you can import it from here at any time.</div>` +
      (r.lacksAudit
        ? `<div class="dr-line dr-warn">No audit or endpoint logs were found in this drop. The types marked Part first matter more here.</div>`
        : "") +
      capacity(r) +
      `<div class="dr-scroll"><table class="dr-table"><thead><tr><th>Sampled as</th><th>Files</th><th>Size</th><th>Advice</th><th>Your choice</th></tr></thead>` +
      `<tbody>${r.types.map(typeRow).join("")}</tbody></table></div>` +
      (d.late > 0
        ? `<div class="dr-line">${plural(d.late, "file")} came after this list was made. They are checked on their own after you start.</div>`
        : "") +
      `<button class="rb-yes" data-dr="start">Start import</button>`
    );
  }
  function laterCard(d) {
    const files = d.later.reduce((n, t) => n + t.files, 0);
    const rows = d.later
      .map((t) => {
        const open = view.open === listKey("later", t.id);
        const picked = pickedOf(listKey("later", t.id));
        return (
          `<div class="rb-row"><b>${esc(t.label)}</b> ${plural(t.files, "file")}, ${size(t.bytes)} ` +
          `<button class="rb-no" data-dr="later-all" data-type="${esc(t.id)}">Import all</button>` +
          (t.whole ? "" : `<button class="rb-no" data-dr="later-open" data-type="${esc(t.id)}">${open ? "Close the list" : "Choose files"}</button>`) +
          (open && picked.size
            ? `<button class="rb-yes" data-dr="later-picked" data-type="${esc(t.id)}">Import ${plural(picked.size, "ticked file")}</button>`
            : "") +
          `</div>${open ? fileList("later", t.id, picked) : ""}`
        );
      })
      .join("");
    return (
      `<div class="rb-head">🕒 Later: ${plural(files, "file")} in the drop folder not examined</div>` +
      `<div class="dr-line">The report says so too. Import ${files === 1 ? "it when you need it" : "them when you need them"}.</div>${rows}`
    );
  }
  function paint() {
    const el = box();
    if (!el) return;
    const d = view.data;
    const parts = [];
    if (d && d.error)
      parts.push(
        `<div class="rb-head">⚠ The drop folder is paused: nothing in it is imported</div>` +
          `<div class="dr-line">${esc(d.error)}. Without this record the Companion cannot know which files you set to Later. ` +
          `Restore the file, or remove it to have every waiting file reviewed again.</div>`,
      );
    if (d && d.copying && !d.review)
      parts.push(
        `<div class="rb-head">📥 Large drop: ${plural(d.copying.files, "file")}, ${size(d.copying.bytes)} so far</div>` +
          `<div class="dr-line">When the copy has stopped, you choose here what to import.</div>`,
      );
    if (d && d.review) parts.push(reviewCard(d));
    if (d && d.later && d.later.length) parts.push(laterCard(d));
    const list = el.querySelector(".dr-files");
    const top = list ? list.scrollTop : 0;
    const keyOf = (n) => JSON.stringify({ ...n.dataset });
    const active = document.activeElement;
    const focused = active && active.closest && active.closest("#dropReview") ? keyOf(active) : null;
    el.innerHTML = parts.map((p) => `<div class="dr-part">${p}</div>`).join("");
    el.style.display = parts.length ? "block" : "none";
    const now = el.querySelector(".dr-files");
    if (now) now.scrollTop = top;
    if (focused) {
      const again = [...el.querySelectorAll("[data-dr]")].find((n) => keyOf(n) === focused);
      if (again) again.focus({ preventScroll: true });
    }
    if (view.busy) el.querySelectorAll("button,input").forEach((b) => (b.disabled = true));
  }

  // --- the actions -------------------------------------------------------------------------------------
  function act(method, path, body, done) {
    const caseId = reviewCase;
    view.busy = true;
    paint();
    saving
      .then(() => send(caseId, method, path, body))
      .then((r) => onScreen(caseId) && say(done(r)))
      .catch((e) => onScreen(caseId) && say("could not start the import: " + e.message))
      .then(() => {
        if (reviewCase !== caseId || !onScreen(caseId)) return;
        view = fresh();
        loadDropReview(caseId);
      });
  }
  const actor = () => (typeof investigatorName === "function" ? investigatorName() : "");
  const started = (n) => `${plural(n, "file")} will import on the next drop sweep`;

  // The open list's type and whether it is a review list or a Later list.
  function openKey() {
    const at = (view.open || "").indexOf(":");
    return { list: view.open.slice(0, at), id: view.open.slice(at + 1) };
  }
  function setPicked(change) {
    const { list, id } = openKey();
    const key = list === "later" ? view.open : id;
    const next = [...change(pickedOf(key), view.files[view.open] || [])];
    // What is ticked in Later is not stored: it is sent with its own button.
    if (list === "later") view.choices = { ...view.choices, [key]: { choice: "choose", picked: next } };
    else choose(id, "choose", next);
    paint();
  }
  const add = (test) =>
    setPicked((was, files) => new Set([...was, ...files.filter(test).map((f) => f.relpath)]));

  const CLICK = {
    choice: (b) => {
      const { type, choice } = b.dataset;
      choose(type, choice);
      if (choice === "choose") return openList("review", type);
      if (view.open === listKey("review", type)) view.open = null;
      paint();
    },
    "tick-range": () => (view.from || view.to ? add(inRange) : say("set a first or a last date first")),
    "tick-shown": () => add(named),
    "tick-none": () => setPicked(() => []),
    "later-open": (b) => {
      if (view.open !== listKey("later", b.dataset.type)) return openList("later", b.dataset.type);
      view.open = null;
      paint();
    },
    "later-all": (b) => act("POST", "/later/import", { types: [b.dataset.type], actor: actor() }, (r) => started(r.importing)),
    "later-picked": () =>
      act("POST", "/later/import", { paths: [...pickedOf(view.open)], actor: actor() }, (r) => started(r.importing)),
    start: () =>
      act("POST", "/start", { id: view.data.review.id, choices: reviewChoices(), actor: actor() }, (r) =>
        r.later ? `${started(r.importing)}; ${plural(r.later, "file")} set to Later` : started(r.importing),
      ),
  };
  // Every type as the card shows it, so what starts is what was on screen.
  const reviewChoices = () =>
    Object.fromEntries(
      view.data.review.types.map((t) => [t.id, view.choices[t.id] || { choice: t.choice, picked: t.picked }]),
    );

  function onClick(e) {
    const b = e.target.closest ? e.target.closest("button[data-dr]") : null;
    if (b && !view.busy && CLICK[b.dataset.dr]) CLICK[b.dataset.dr](b);
  }
  function onChange(e) {
    const { dr, path } = e.target.dataset || {};
    if (dr === "tick") {
      const on = e.target.checked;
      setPicked((was) => (on ? new Set([...was, path]) : new Set([...was].filter((p) => p !== path))));
    } else if (dr === "from" || dr === "to") view[dr] = e.target.value;
  }
  function onInput(e) {
    if (!e.target.dataset || e.target.dataset.dr !== "name") return;
    view.name = e.target.value;
    const { list, id } = openKey();
    const rows = box().querySelector(".dr-files");
    if (rows) rows.innerHTML = fileRows(view.files[view.open] || [], pickedOf(list === "later" ? view.open : id));
  }
  let wired = null;
  function wire(el) {
    if (wired === el) return;
    wired = el;
    el.addEventListener("click", onClick);
    el.addEventListener("change", onChange);
    el.addEventListener("input", onInput);
  }

  function adopt(d) {
    const was = view.data;
    // A poll with no news leaves the card alone, so it never closes a list or moves the page.
    if (was && JSON.stringify(was) === JSON.stringify(d)) return;
    const same = was && was.review && d.review && was.review.id === d.review.id;
    // Another review, or a file of this one is gone: take what the server kept.
    if (!same || was.review.files !== d.review.files) {
      const types = (d.review && d.review.types) || [];
      view.choices = Object.fromEntries(types.map((t) => [t.id, { choice: t.choice, picked: t.picked }]));
    }
    view.data = d;
    if (!same || was.review.files !== d.review.files) view.files = {};
    const { list, id } = view.open ? openKey() : {};
    const still = list === "later" ? d.later.some((t) => t.id === id) : same;
    if (view.open && !still) view.open = null;
    if (view.open && !view.files[view.open]) return openList(list, id);
    paint();
  }

  function loadDropReview(caseId) {
    if (!onScreen(caseId)) return; // a late caller for a case the analyst has left
    if (reviewCase !== caseId) resetDropReview(caseId);
    const el = box();
    if (el) wire(el);
    const at = ++reviewSeq;
    fetch(url(""))
      .then((r) => r.json().then((j) => (r.ok ? j : r.status === 500 && j.error ? { error: String(j.error) } : null)))
      .then((d) => d && at === reviewSeq && onScreen(caseId) && !view.busy && adopt({ later: [], ...d }))
      .catch(() => {});
  }
  function resetDropReview(caseId) {
    reviewSeq++;
    reviewCase = caseId;
    view = fresh();
    paint();
  }

  window.loadDropReview = loadDropReview;
  window.resetDropReview = resetDropReview;
})();
