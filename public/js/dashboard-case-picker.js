// Case picker — the toolbar box shows the case NAME (#1523).
//
// The dashboard reads the open case's id from #caseId in ~200 places, and the extension, deep
// links and localStorage all carry the id too. So the id stays where it is: #caseId is a hidden
// input, and #casePicker is the visible box the analyst types in and picks from.
//
// #caseId IS THE LOADED CASE, NOT THE PICKED ONE (#2399). A pick used to land in #caseId at once,
// before Connect, so with case A still on screen every Import, Re-synthesize, Close, Undo, Promote
// and Notebook action went to the newly picked case B. Now a pick only resolves into `pick` here
// (pickedCaseId()); Connect loads it, and the case load commits it to #caseId (commitLoadedCase).
// A cancelled load clears #caseId (clearLoadedCase) — nothing is loaded, so nothing is targeted —
// and keeps the cancelled case as the pick so retrying is one click.
//
// Text the analyst types that matches no case is passed through as an id, exactly as the old box
// did: Connect creates a case by that id. Two cases with the same name are listed as `name (id)`
// so a pick is never ambiguous.
(function () {
  let byId = new Map(); // caseId -> the text the picker shows for it
  let byText = new Map(); // that text -> caseId
  let pick = null; // the case the picker has chosen for Connect; null = no pending choice

  function displayTextFor(c, dupNames) {
    const name = String(c.name || "").trim();
    if (!name || name === c.caseId) return c.caseId;
    return dupNames.has(name) ? `${name} (${c.caseId})` : name;
  }

  function dupNamesOf(cases) {
    const seen = new Set();
    const dups = new Set();
    for (const c of cases) {
      const name = String(c.name || "").trim();
      if (!name) continue;
      if (seen.has(name)) dups.add(name);
      seen.add(name);
    }
    return dups;
  }

  // The server set part of a case's second line. Set names come from analysts: they only ever reach
  // option.label, which the browser shows as text.
  function setLabelOf(c) {
    const name = c.serverSet && typeof c.serverSet.name === "string" ? c.serverSet.name : "";
    return name || "no server set";
  }

  // Populate the datalist with existing cases from the server, so the field shows a dropdown of
  // available cases while still accepting free text. Safe on older servers / offline — it just
  // leaves the field as free text.
  function loadCaseList() {
    return fetch("/cases")
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then((cases) => {
        const showArchived = document.getElementById("showArchivedToggle")?.checked;
        const dl = document.getElementById("caseList");
        if (!dl) return;
        dl.innerHTML = "";
        const nextById = new Map();
        const nextByText = new Map();
        const dups = dupNamesOf(cases);
        const currentId = (document.getElementById("caseId")?.value || "").trim();
        for (const c of cases) {
          const text = displayTextFor(c, dups);
          nextById.set(c.caseId, text);
          nextByText.set(text, c.caseId);
          if (c.status === "archived" && !showArchived) continue;
          const o = document.createElement("option");
          o.value = text;
          // The label is the second line under the name in the dropdown: the case id, so two
          // similar names are told apart. A lock prefix marks password-protected cases, an
          // [Archived] prefix marks cases moved to _archived/ (both can apply at once). Shown
          // beside the name, never typed into it. A case whose name IS its id adds no id line.
          // The open case gets a "● Current" prefix: a native datalist cannot style one row, so
          // the label is the only place to mark it. The case's server set follows the id
          // (`id · set`), so this line is the one place the toolbar's old set label went. A server
          // with no server set store sends no serverSet field, and the line stays as it was.
          const prefix =
            (c.caseId === currentId ? "\u25CF Current \u00B7 " : "") +
            (c.status === "archived" ? "[Archived] " : "") +
            (c.hasPassword ? "\u{1F512} " : "");
          if (c.serverSet !== undefined) o.label = prefix + c.caseId + " \u00B7 " + setLabelOf(c);
          else if (text !== c.caseId || prefix) o.label = prefix + c.caseId;
          dl.appendChild(o);
        }
        byId = nextById;
        byText = nextByText;
        // Never rewrite the box while the analyst is in it: focus empties it (and so does the x) and
        // starts this reload, and writing the name back would undo that a moment later. Blur
        // restores the name when nothing was picked.
        if (document.activeElement !== document.getElementById("casePicker")) syncCasePicker();
        // The "Demo case" button is an onboarding affordance — show it only on an empty instance.
        const demoBtn = document.getElementById("seedDemoBtn");
        if (demoBtn) demoBtn.style.display = cases.length === 0 ? "" : "none";
      })
      .catch(() => {});
  }

  // The id of a listed case the text names (its name, `name (id)`, or its exact id), else "".
  function knownCaseId(text) {
    const t = String(text || "").trim();
    if (byText.has(t)) return byText.get(t);
    const m = /\(([^()]+)\)$/.exec(t); // `name (id)` typed by hand or half-edited
    if (m && byId.has(m[1])) return m[1];
    if (byId.has(t)) return t;
    return "";
  }

  function resolveCaseId(text) {
    return knownCaseId(text) || String(text || "").trim();
  }

  // Make the visible box show the name of the pending pick, or of the loaded case when there is
  // none. Called after every pick, every commit and each list refresh (a freshly created case's
  // name is only known once the list has it).
  function syncCasePicker() {
    const picker = document.getElementById("casePicker");
    const idEl = document.getElementById("caseId");
    if (!picker || !idEl) return;
    const id = pick !== null ? pick : idEl.value.trim();
    picker.value = byId.get(id) || id;
    // The box is narrow, so a long name is cut off. The tooltip carries the full name and id.
    const text = picker.value;
    picker.title = id && id !== text ? `${text}\n${id}` : text;
  }

  // The case Connect should load: the pending pick, else the loaded case (a same-case reconnect).
  function pickedCaseId() {
    if (pick !== null) return pick;
    const idEl = document.getElementById("caseId");
    return idEl ? idEl.value.trim() : "";
  }

  // A programmatic pick (deep link, remembered case, new or imported case, the cross-case switch).
  function setCasePick(id) {
    pick = String(id || "").trim();
    syncCasePicker();
  }

  // Drop a pending pick: the box shows the loaded case again (a cancelled password prompt, #2442).
  // With NO case loaded (a deep link into a locked case, then Cancel) the pick is kept, so the box
  // still names the case and Connect retries it — the same rule as a cancelled load.
  function clearCasePick() {
    const idEl = document.getElementById("caseId");
    if (!idEl || !idEl.value.trim()) return;
    pick = null;
    syncCasePicker();
  }

  function pushPickerToPick() {
    const picker = document.getElementById("casePicker");
    if (!picker) return;
    pick = resolveCaseId(picker.value);
  }

  // Writes the loaded case into #caseId, replaying input+change for its listeners (the hunt
  // workbench reloads its saved hunts on a case change) — a programmatic write is silent otherwise.
  function writeLoadedCase(id) {
    const idEl = document.getElementById("caseId");
    if (!idEl || idEl.value === id) return;
    idEl.value = id;
    idEl.dispatchEvent(new Event("input", { bubbles: true }));
    idEl.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // The case load started for `caseId`: it is now the case every action targets. A NEWER pick made
  // while this connect was probing the lock survives; only the pick this load answers is consumed.
  // The list is rebuilt so its "● Current" marker moves with the loaded case.
  function commitLoadedCase(caseId) {
    const id = String(caseId || "").trim();
    writeLoadedCase(id);
    if (pick === id) pick = null;
    syncCasePicker();
    // #3620: a refresh the case load starts by itself, so it takes a background lane.
    if (typeof dfirBackgroundRead === "function") dfirBackgroundRead("caseList", loadCaseList);
    else loadCaseList();
  }

  // The load was cancelled: no case is loaded, so no action may target one. The box keeps showing
  // the cancelled case as the pick, so Connect retries it.
  function clearLoadedCase(cancelledId) {
    const id = String(cancelledId || "").trim();
    if (id && pick === null) pick = id;
    writeLoadedCase("");
    syncCasePicker();
  }

  function initCasePicker() {
    const picker = document.getElementById("casePicker");
    if (!picker) return;
    // A datalist pick fires `input` (not `change`) in Chromium, so `input` pushes at once — but
    // only text that names a listed case. Half-typed ids wait for `change` (blur) or Enter, which
    // pass any text through so Connect can still create a new case (#1962).
    picker.addEventListener("input", () => {
      if (knownCaseId(picker.value)) pushPickerToPick();
    });
    picker.addEventListener("change", pushPickerToPick);
    picker.addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      pushPickerToPick();
      if (typeof connect === "function") connect();
    });
    // A <datalist> filters its suggestions by the field's current text, so a pre-filled name hides
    // every other case. On focus: refresh the list and clear the box so the FULL dropdown shows;
    // on blur, restore the prior text if the analyst didn't pick or type one. The pick is untouched
    // while the box is empty, so a focus-then-blur is not a new choice.
    let prev = "";
    picker.addEventListener("focus", () => {
      loadCaseList();
      prev = picker.value;
      picker.value = "";
    });
    picker.addEventListener("blur", () => {
      if (!picker.value.trim()) picker.value = prev;
    });
    document.getElementById("showArchivedToggle")?.addEventListener("change", loadCaseList);
    initClearButton(picker);
  }

  // The x inside the box empties it. mousedown is cancelled so the box keeps focus — a blur would
  // put the name straight back. Focus BEFORE emptying: on an unfocused box the focus handler saves
  // the name to restore, so clearing is only a fresh start; a blur without a pick still restores it.
  // The loaded case and the pick are untouched.
  function initClearButton(picker) {
    const btn = document.getElementById("casePickerClear");
    if (!btn) return;
    btn.addEventListener("mousedown", (e) => e.preventDefault());
    btn.addEventListener("click", () => {
      picker.focus();
      picker.value = "";
    });
  }

  window.initCasePicker = initCasePicker;
  window.loadCaseList = loadCaseList;
  window.syncCasePicker = syncCasePicker;
  window.pickedCaseId = pickedCaseId;
  window.setCasePick = setCasePick;
  window.clearCasePick = clearCasePick;
  window.commitLoadedCase = commitLoadedCase;
  window.clearLoadedCase = clearLoadedCase;
})();
