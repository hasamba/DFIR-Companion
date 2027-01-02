// What the analyst typed belongs to the case it was typed in. A field left holding case A's text
// after case B opens sends that text to B with the next click. This is the one place that runs on a
// case switch: every typed field is put back to its markup default, so a new field is covered
// without being listed anywhere. Fields in KEPT_PER_CASE come back on a return to their case.
//
// Drafts live in memory only, and are gone with the page: case text must not stay at rest in the
// browser profile (the same rule as the notebook's own drafts, #3225).
// NOT AN ES MODULE: published as window.DfirCaseDrafts.
(function () {
  "use strict";

  const GLOBAL_AREAS = {
    settingsOverlay: "app settings, the same for every case",
    wizOverlay: "first-run setup of the app",
    serverSetEditorOverlay: "server sets are shared by all cases",
    newCaseOverlay: "describes the case being created, not the one on screen",
    cmdpOverlay: "command search, not case text",
  };
  const GLOBAL_FIELDS = {
    casePicker: "names the case to open",
    hqAuthor: "the analyst's own name, kept per browser",
  };
  const OWNED_ELSEWHERE = {
    nbText: "js/dashboard-notebook.js keeps its own per-case drafts, with the entry being edited",
  };
  // Text the analyst wrote, not a filter and not a value read from the server: a filter put back
  // without its event would claim to filter and not do it, and a server value would be stale.
  const KEPT_PER_CASE = [
    "nlqInput",
    "hqQuery",
    "hqParameters",
    "hypTitle",
    "hypOutcome",
    "pbTitle",
    "meDesc",
    "meAsset",
    "meMitre",
    "miValue",
    "miNote",
    "iocExcludePattern",
    "iocExcludeNote",
    "trustedSourceValue",
    "assetAddName",
    "assetLinkAsset",
    "assetLinkIoc",
    "ceDomainInput",
    "ceEmailInput",
    "veloExtRef",
    "veloMonArtifactManual",
    "veloMonClient",
    "taggerSuggestInput",
    "mcpAgentPrompt",
    "mcpRunTarget",
    "mcpRunTool",
    "mcpRunArgs",
  ];
  // Editors opened on one case's text: left open, Save would act on the next case. An open one comes
  // back with its text and the version it was opened on, so the server still refuses a stale save.
  const EDITORS = [
    ["narrativeEditWrap", "narrativeView", "narrativeText"],
    ["attackPathEditWrap", "attackerPath", "attackPathText"],
  ];
  const TYPED = new Set(["textarea", "text", "search", "email", "url", "tel", "password", "number", "date", "datetime-local"]);

  const kept = new Map(); // case id -> { fields: { field id: text }, editors: [{ row, text, base }] }
  let owner = ""; // the case whose text is in the fields

  const isGlobal = (field) =>
    (field.id || "").startsWith("env-") ||
    field.id in GLOBAL_FIELDS ||
    field.id in OWNED_ELSEWHERE ||
    Object.keys(GLOBAL_AREAS).some((area) => field.closest("#" + area));

  function park() {
    const drafts = {};
    for (const id of KEPT_PER_CASE) {
      const field = document.getElementById(id);
      if (field && field.value !== field.defaultValue) drafts[id] = field.value;
    }
    const editors = EDITORS.flatMap((row) => {
      // An editor hides the text it edits while it is open.
      const field = document.getElementById(row[2]);
      if (!field || document.getElementById(row[1])?.style.display !== "none") return [];
      return [{ row, text: field.value, base: field.dataset.base }];
    });
    kept.set(owner, { fields: drafts, editors });
  }

  function clearAll() {
    for (const field of document.querySelectorAll("input, textarea")) {
      if (!TYPED.has(field.type) || isGlobal(field)) continue;
      field.value = field.defaultValue;
      // "Typed by hand" marks: js/dashboard-mcp.js and js/dashboard-scope.js.
      if (field.dataset) {
        delete field.dataset.touched;
        delete field.dataset.edited;
      }
    }
    for (const row of EDITORS) showEditor(row, false);
  }

  function showEditor([editor, view], open) {
    const wrap = document.getElementById(editor);
    const shown = document.getElementById(view);
    if (wrap) wrap.style.display = open ? "" : "none";
    if (shown) shown.style.display = open ? "none" : "";
  }

  function restore(caseId) {
    const { fields, editors } = kept.get(caseId) || { fields: {}, editors: [] };
    for (const [id, text] of Object.entries(fields)) {
      const field = document.getElementById(id);
      if (field) field.value = text;
    }
    for (const { row, text, base } of editors) {
      const field = document.getElementById(row[2]);
      field.value = text;
      if (base !== undefined) field.dataset.base = base;
      showEditor(row, true);
    }
  }

  // Called by the case load before it names the new case. The owner outlives a cancelled load, so
  // its text is still taken off the screen when another case opens afterwards.
  function enter(caseId) {
    if (owner && owner !== caseId) {
      park();
      clearAll();
      restore(caseId);
    }
    owner = caseId;
  }

  window.DfirCaseDrafts = { enter, GLOBAL_AREAS, GLOBAL_FIELDS, OWNED_ELSEWHERE, KEPT_PER_CASE };
})();
