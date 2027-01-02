// The tier-3 feature manifest, shared by every suite that asks something per feature.
//
// Extracted from dashboardFeatureModules.test.ts when that file passed the repo's 800-line limit
// (#415). The limit does not reach tests — check:size walks src/ and public/ only — so nothing
// would have failed; growing the one file until nobody reads the bottom of it is the actual cost.

import { readFile } from "node:fs/promises";
import type { DashboardScript } from "../helpers/dashboardAst.js";
import {
  dashboardScripts,
  functionBindingsOf,
  scriptFromSource,
  topLevelBindings,
} from "../helpers/dashboardAst.js";
import { globalNamesOf } from "../helpers/dashboardModule.js";

// TIER 3 (#415): whole features moved out of the inline script, each owning its own state.
//
// One suite for eight modules rather than eight suites, because the assertions are identical in
// shape and the differences that matter are data — which names each publishes, which state each
// keeps private. A per-module file would be eight copies of the same five checks.
//
// WHY THESE EIGHT, AND WHY AN IIFE. The measurement for this tier found nine features with ZERO
// escaping reads: every mutable binding they touch is read by nothing else, so the binding travels
// with the feature. That is the ADR's own plan for tier 3 — "they move into their feature's module
// as `let` at module scope and never become anyone's API" — with one correction. In a CLASSIC
// script a top-level `let` joins the shared global lexical environment, so it would still be
// reachable by name from every other script; js/dashboard-tagger.js and js/dashboard-kev.js got
// away with top-level declarations only because they hold no state. These do, so they are wrapped,
// and only the names the page actually calls are published.

export const DASHBOARD = new URL("../../../public/dashboard.html", import.meta.url);

export interface Feature {
  file: string;
  /** Names the inline script calls by bare name, so the module must put them on `window`. */
  publish: string[];
  /** State that must NOT be reachable from outside the closure. */
  private: string[];
  /** A published entry point that does the feature's load-time work, if it has one. */
  initializer?: string;
  /** Names that only exist AFTER the initializer has run. */
  postInitPublish?: string[];
}

export const FEATURES: Feature[] = [
  {
    file: "dashboard-anomalies.js",
    publish: ["loadAnomalies", "scheduleAnomaliesReload", "markAnomalySpikeFalsePositive"],
    private: ["anomaliesData", "anomaliesTimer"],
  },
  {
    file: "dashboard-sessions.js",
    // sessionsCollapsed came home: its only reader is this feature's own collapse-all control.
    publish: ["loadSessions", "scheduleSessionsReload", "summarizeSession", "toggleSessionsCollapse"],
    private: ["sessionsData", "sessionsTimer", "sessionSummaries", "sessionsCollapsed"],
  },
  {
    file: "dashboard-compliance.js",
    publish: [
      "loadCompliance",
      "scheduleComplianceReload",
      "setComplianceDiscovered",
      "clearComplianceDiscovered",
      "toggleComplianceFramework",
    ],
    private: ["complianceData", "complianceTimer"],
  },
  {
    file: "dashboard-d3fend.js",
    publish: ["loadD3fend", "scheduleD3fendReload"],
    private: ["d3fendData", "d3fendTimer"],
  },
  {
    file: "dashboard-geo.js",
    publish: [
      "loadGeoMap",
      "scheduleGeoMapReload",
      "renderGeoView",
      "ensureGeoMap",
      "renderGeoMarkers",
      // Pure HTML helpers, published so iocClientReportedLabel.test.ts can assert the popup and
      // list flags without Leaflet (#1326).
      "geoIpFlags",
      "geoPopupHtml",
      "geoFocusIp",
      "geoDownloadCsv",
      "geoToggleFullscreen",
    ],
    private: [
      "geoMapData",
      "geoMap",
      "geoLayer",
      "geoFlowLayer",
      "geoMapTimer",
      // geoMapInitializing and geoTileUrl were here. Both belonged to the client fetching /health
      // to learn which tile server to name in its <img> URLs — the arrangement the CSP refused.
      // The tile proxy resolves that server-side, so the client names one fixed same-origin
      // template, map creation is synchronous again, and neither binding has anything to hold.
    ],
  },
  {
    file: "dashboard-custody.js",
    publish: ["initCustodyButtons", "loadCustody", "verifyCustodyOnOpen"],
    private: ["custodyRecords", "custodyFailedPaths", "custodyVerifiedAt"],
    // Declared late. The page guards and calls initCustodyButtons() exactly as it does the other
    // two initializers, but this entry omitted the field, so every check keyed on
    // `f.initializer` skipped it — and the only thing standing behind it was
    // `expect(html).toContain("initCustodyButtons();")`, a check on prose. The manifest
    // completeness test below now derives the expected set from the page instead of trusting
    // this list, so a fourth initializer cannot be added without an entry either.
    initializer: "initCustodyButtons",
  },
  {
    // Evidence trail in row details (#3234): eventDetailsBlock calls evidenceTrailHtml; the
    // data-act table calls the two button handlers. `loaded` holds the paged source-record rows.
    file: "dashboard-evidence-trail.js",
    publish: ["evidenceTrailHtml", "evTrailCheckCustody", "evTrailLoadRecords"],
    private: ["loaded", "trailSeq"],
  },
  {
    // What was run or requested (#4153): eventDetailsBlock and render() call these two by bare name.
    file: "dashboard-action-text.js",
    publish: ["eventActionTextHtml", "findingCommandsHtml"],
    private: ["COMMANDS_SHOWN"],
  },
  {
    // The intel retirement review (#1024): the page's case loader calls loadIntelRetirement by bare
    // name; the review, the current case id and the decision handler stay inside the closure.
    file: "dashboard-intel-retirement.js",
    publish: ["loadIntelRetirement"],
    private: ["review", "currentCaseId"],
  },
  {
    file: "dashboard-remediation.js",
    publish: ["loadRemediation"],
    private: ["boundaries", "facts", "currentCaseId", "loadGen", "verifyGen"],
  },
  {
    file: "dashboard-campaign-scope.js",
    publish: ["loadCampaignScope"],
    private: ["scope", "currentCaseId", "loadGen", "status"],
  },
  {
    file: "dashboard-served-exposure.js",
    publish: ["loadServedExposure"],
    private: ["exposure", "currentCaseId", "loadGen", "status", "mutationError"],
  },
  {
    file: "dashboard-handoff.js",
    publish: ["loadHandoff", "initHandoff", "openHandoffCheckpoint"],
    private: [
      "brief",
      "markdown",
      "currentCaseId",
      "loadGen",
      "status",
      "view",
      "frozen",
      "checkpointList",
      "pendingPublish",
    ],
  },
  {
    file: "dashboard-tls-graph.js",
    publish: ["loadTlsGraph", "initTlsGraph"],
    private: ["graph", "currentCaseId", "loadGen", "status", "gv", "kindsEnabled"],
  },
  {
    file: "dashboard-kerberoast-chain.js",
    publish: ["loadKerberoastChain"],
    private: ["chain", "currentCaseId", "loadGen", "status"],
  },
  {
    file: "dashboard-sensitive-access.js",
    publish: ["loadSensitiveAccess"],
    private: ["reading", "currentCaseId", "loadGen", "status", "mutationError"],
  },
  {
    file: "dashboard-indicator-check.js",
    publish: ["loadIndicatorCheck"],
    private: ["currentCaseId", "loadGen", "timer", "view", "runId", "ui", "tickedValues", "openRows"],
  },
  {
    file: "dashboard-data-leaving.js",
    publish: ["loadDataLeaving"],
    private: ["summary", "currentCaseId", "loadGen", "status", "errorText", "openLists", "evidence"],
  },
  {
    file: "dashboard-collect-requests.js",
    initializer: "initCollectRequests",
    publish: ["initCollectRequests", "refreshCollectRequests"],
    private: ["requests", "currentCaseId", "loadGen", "timer", "bound"],
  },
  {
    // The Missed Evidence Review's pure formatting half — split out when #1552's "Stop waiting"
    // control put dashboard-jev-review.js over the 800-line budget. Holds nothing; the review
    // calls these at paint time. GRADES is private: published as an accessor, never as the array.
    file: "dashboard-jev-review-format.js",
    publish: [
      "jevGrades",
      "jevGradeRank",
      "jevGradeClass",
      "jevPct",
      "jevWhen",
      "jevMoney",
      "jevNum",
      "jevUnreadRows",
      "jevFullReadPlan",
      "jevCaptionHtml",
      "jevSignalsText",
      "jevFullReadConfirmHtml",
      "jevCapWarningHtml",
    ],
    private: ["GRADES", "STRENGTH_WORDS", "STRENGTH_CUTS", "IMPACT_WORDS"],
  },
  {
    // #1540. The busy flag is listed as private on purpose: it is the flag whose wedging this
    // feature exists to avoid, and a version of it reachable from outside the closure is a flag
    // another module can leave on.
    file: "dashboard-jev-review.js",
    publish: ["loadJevReview", "initJevReview"],
    initializer: "initJevReview",
    private: [
      "currentCaseId",
      "loadGen",
      "status",
      "statusState",
      "statusError",
      "result",
      "reviewError",
      "busy",
      // #1552. The in-flight request's controller: a reachable copy would let another module abort
      // a review, or keep one alive past the panel's own bookkeeping.
      "activeRun",
      "reviewNote",
      "hideTooling",
      "wired",
      // #1568's write half. `promoting` is listed for the same reason as `busy`; `picked` and
      // `sentIds` because a reachable copy of either would let another module decide what this
      // panel writes into the forensic timeline.
      "minGrade",
      "minConfidence",
      "picked",
      "sentIds",
      "promoting",
      "promoteGen",
      "confirmingPromote",
      "promoteError",
      "promoteResult",
    ],
  },
  { file: "dashboard-backup.js", publish: ["loadCaseBackups", "restoreCaseBackup"], private: [] },
  {
    // The load-time-heavy one: everything it does on load is wrapped in initTicketIntegrations(),
    // which the page calls where the block used to sit. openIrisImportModal is published from
    // INSIDE that function, so it is not on this list — the exact-globals check below would
    // otherwise fail, which is the honest signal that it appears later rather than at load.
    file: "dashboard-tickets.js",
    // refreshIrisImportOption is called by js/dashboard-server-sets.js after a set save (#3143).
    publish: [
      "pushFindingToTicket",
      "bulkPushFindingsToTicket",
      "initTicketIntegrations",
      "refreshIrisImportOption",
    ],
    private: [
      // The re-entry latch this PR added. It was missing from the first version of this list, and
      // moving it out to shared global scope passed every test in the file — the same lesson the
      // geoTileUrl note above records, one tier later.
      "initialised",
      "pushSelect",
      "notionHasDefault",
      "clickupDefaultList",
      "notionOverlay",
      "irisImportOverlay",
      // The Settings → Integrations connection-test table (the per-button element captures moved
      // into its loop, so the old irisReconnectBtn binding is gone with them).
      "INTEGRATION_TESTS",
      "clickupOverlay",
      "irisPushOverlay",
    ],
    // Everything this module does happens when the page calls initTicketIntegrations(), so the
    // checks that matter have to RUN it — see the block at the bottom of this file.
    initializer: "initTicketIntegrations",
    postInitPublish: ["openIrisImportModal"],
  },
  {
    // MCP Analysis (#296) — the agent-driven tool runner. The cleanest tier-3 candidate left when
    // this was measured: 29 top-level declarations in the block and exactly ONE name crossing the
    // boundary (loadMcpRun, called by the lazy-section table). Its three outward calls — esc,
    // fileToBase64, mcpJobDuration — all resolve to tier-1 helper modules tagged before it.
    file: "dashboard-mcp.js",
    publish: ["loadMcpRun", "initMcp"],
    private: [
      "_mcpRunServers",
      "_mcpWatchToken",
      "_mcpActiveJobId",
      "_mcpRetry",
      "_mcpPreviewJob",
      "MCP_BROWSER_FILE_MAX_MB",
    ],
    initializer: "initMcp",
  },
  {
    // Hunting Profile (#157). The only candidate on the board with ZERO escaping bindings: its one
    // module-scope value is a frozen label/colour lookup, and its second function is internal.
    // No initializer — it has no load-time DOM work to defer, so there is nothing for the page to
    // call at load and nothing that could wire against markup that does not exist yet.
    file: "dashboard-hunt-profile.js",
    publish: ["loadHuntProfile"],
    // renderHuntProfile is private too, but deliberately not listed: this check exists to catch a
    // binding assigned without being declared, and a function declaration cannot become an implicit
    // global. The exact-globals check above already proves it stays off window.
    private: ["HP_STATUS"],
  },
  {
    // Five server-derived panels in one file — see the module header for why they are not five
    // files. The manifest treats it as one module because that is what it is; the publish list is
    // the union of the five load/schedule pairs the page calls.
    file: "dashboard-derived-panels.js",
    publish: [
      "loadBeacons",
      "scheduleBeaconsReload",
      "loadEvidenceGaps",
      "scheduleEvidenceGapsReload",
      "loadPlaybookMatch",
      "schedulePlaybookMatchReload",
      "loadAttackMitigations",
      "scheduleAttackMitigationsReload",
      "generateRemediation",
      "loadCloudCoverage",
      "scheduleCloudCoverageReload",
    ],
    private: [
      "beaconsData",
      "beaconsTimer",
      "evidenceGapsData",
      "evidenceGapsTimer",
      "playbookMatchData",
      "playbookMatchTimer",
      "mitigationsData",
      "mitigationsTimer",
      "cloudCoverageData",
      "cloudCoverageTimer",
    ],
  },
  {
    // Deep pass (#282). Two of its four bindings used to escape and both were closed rather than
    // published — see the module header. It calls back into the page's job registry, which is the
    // established shape (js/dashboard-swimlane.js does it seven times), not a new dependency.
    // Its five controls came home in #415: they had been left under the "Background jobs" banner.
    file: "dashboard-deep-pass.js",
    initializer: "initDeepPass",
    publish: [
      "initDeepPass",
      "runDeepPass",
      "cancelDeepPass",
      "resetDeepPass",
      "applyDeepPassGate",
      "loadDeepPassPreview",
      "deepPassGuidance",
      "deepPassBusy",
      "deepPassJob",
      "setDeepPassSynthesisEnabled",
    ],
    private: ["deepPassSynthesisEnabled", "deepPassPreviewLoaded", "deepPassPreviewSeq", "deepPassPosting"],
  },
  {
    // Super timeline (#188). The largest tier-3 move: 591 lines, 16 mutable bindings, and the two
    // that used to be written from outside became setters rather than staying public.
    file: "dashboard-super-timeline.js",
    initializer: "initSuperTimeline",
    publish: [
      "applyTimeframe",
      "clearSuperTime",
      "initSuperTimeline",
      "closeSuperCtxMenu",
      "filterSuperTimelineToOrigin",
      "genStarredReport",
      "genViewSummary",
      "loadSavedStarredReport",
      "loadSavedTimeframes",
      "loadSuperTimeline",
      "openSuperCtxMenu",
      "promoteSuperSelected",
      "refreshSuperRows",
      "renderSuperTimeline",
      "resetSuperPagination",
      "saveTimeframe",
      "setSuperLabelFilter",
      "superBulkStar",
      "superBulkTag",
      "superCaseId",
      "superPage",
      "superQueryString",
      "superScopeToWindow",
      "toggleSuperPromote",
      "toggleSuperSelectAll",
      "toggleSuperStarredOnly",
      "toggleSuperTaggedOnly",
      "toggleSuperHideCollector",
      "toggleSuperGroupRepeats",
    ],
    private: [
      "superOffset",
      "superTotal",
      "superOrigins",
      "superSelectedOrigins",
      "superKnownOrigins",
      "superHosts",
      "superSelectedHosts",
      "superKnownHosts",
      "superLabelsAvail",
      "superSelectedLabels",
      "superPromote",
      "superTaggedOnly",
      "superStarredOnly",
      "superSavedTimeframes",
      "superLoadRequestToken",
    ],
  },
  {
    // Playbook (#230). Zero state escapes — the two that looked like escapes were a mention in a
    // comment and an HTML id attribute, which is why the block check reads code and not text.
    file: "dashboard-playbook.js",
    initializer: "initPlaybook",
    publish: [
      "loadPlaybook",
      "pbPatch",
      "pbDelete",
      "pbMove",
      "pbToggleDep",
      "pbToggleDeps",
      "pbJumpFinding",
      "doSuggestPlaybookHunts",
      "resetPlaybookHuntSuggest",
      "initPlaybook",
    ],
    private: ["playbookTasks", "pbOpenOnly", "pbDepsOpen", "pbHuntFlat", "pbHuntCollapsed"],
  },
  {
    // Health / Diagnostics (#118). Its five controls were wired from the page's Settings block,
    // which meant five bare references to this file evaluated at load; initDiagnostics() owns that
    // binding now so the page guards one name instead of five.
    file: "dashboard-diagnostics.js",
    initializer: "initDiagnostics",
    publish: [
      "initDiagnostics",
      "loadDiagnostics",
      "renderPreflightStatus",
      "loadPreflightStatus",
      "loadCaseStats",
      "loadClockSkew",
      "clockSkewMutate",
      "diagAiTest",
      "diagComputeSizes",
      "diagCopy",
      "diagDownloadSupport",
      "diagPreviewSupport",
    ],
    private: ["diagCopyText", "diagSupportText", "diagSupportFilename"],
  },
  {
    // Report versions (#77). Its three controls were bound in the page's shared modal-wiring block,
    // not in its own — the block wires nothing, which is not the same as nothing wiring the block.
    file: "dashboard-report-versions.js",
    initializer: "initReportVersions",
    publish: ["initReportVersions", "openReportVersions", "closeReportVersions", "doReportVersionsDiff"],
    private: ["rvReviewMode", "rvReviewers", "rvReleased"],
  },
  {
    // Settings → Tools, MCP servers and the update check (#127). Three panels under one banner that
    // named only the last of them; they are one Settings screen and share nothing with the rest.
    file: "dashboard-settings-tools.js",
    initializer: "initSettingsTools",
    publish: ["initSettingsTools", "loadTools", "loadUpdateCheck"],
    private: ["_mcpDiscovered"],
  },
  {
    // Sigma draft (#89) + the hunt modal. showToast sits under the same banner and did NOT move: it
    // is a page-wide helper and js/dashboard-tickets.js calls it, so moving it would have made an
    // unrelated module depend on this feature for a toast.
    file: "dashboard-sigma-hunt.js",
    initializer: "initHuntModal",
    publish: [
      "initHuntModal",
      "exportFindingSigma",
      "findingSigmaYaml",
      "sigmaExportChip",
      "openHuntModal",
      "closeHuntModal",
      "launchHuntInto",
      "sigmaCompileCardHtml",
      "sigmaCompileResultHtml",
      "compileSigmaRule",
      "openSigmaCompileWith",
      "sigmaCompileChip",
      "compileFindingSigma",
      "huntEsql",
      "huntYara",
      "huntSuricata",
    ],
    // The Sigma/hunt helpers: YAML quoting and value-list building, and the per-format escapers.
    // No mutable state — toastTimer was the only `let` under this banner and it stayed with
    // showToast.
    private: ["yqNorm", "yq", "sigmaVals", "yaraHashFn", "suriContent", "suriMsg"],
  },
  {
    // Push ingest token (#84). The banner it sat under also covers eleven velo* functions that
    // belong to the Velociraptor bundle builder above it — only these five moved.
    file: "dashboard-push-token.js",
    initializer: "initPushToken",
    publish: ["initPushToken", "loadPushToken"],
    // Only the binding. renderPushToken/pushTokenGenerate/pushTokenClear are function
    // declarations, which cannot become implicit globals, and this list is checked against
    // let/const/var.
    private: ["_pushTokenInfo", "_justGenerated"],
  },
  {
    // Reproducible analysis runs (#377). No state of its own — the modal reads what it needs on
    // open — so there is no `private` list to declare.
    file: "dashboard-analysis-runs.js",
    initializer: "initAnalysisRuns",
    publish: ["initAnalysisRuns", "openAnalysisRuns", "closeAnalysisRuns", "compareAnalysisRuns"],
    private: [],
  },
  {
    // Report Templates (#60). Two of its four controls were bound by passing the function as a
    // value, so the page could not simply keep calling them by name once they moved.
    file: "dashboard-report-templates.js",
    initializer: "initReportTemplates",
    publish: ["initReportTemplates", "loadReportTemplates", "rtFillEditor", "rtSave", "rtDelete"],
    private: ["rtTemplates", "rtCurrentId", "rtEditSections", "rtRequiredSections"],
  },
  {
    // Adversary Hints (#46). No initializer: measured, not assumed — nothing in the block runs at
    // load and nothing outside binds its functions while the page parses.
    file: "dashboard-adversary-hints.js",
    publish: ["loadAdversaryHints", "scheduleAdversaryHintsReload", "huntForTechnique"],
    private: ["adversaryHintsData", "adversaryHintsTimer", "gapLeadsData"],
  },
  {
    // Gap Hypotheses (#96). Same shape, and GH_SEV_COLOR is why the IIFE matters: unwrapped it
    // would be a page-wide global named after one panel.
    file: "dashboard-gap-hypotheses.js",
    publish: ["doHypothesizeGaps", "resetGapHypotheses"],
    private: ["GH_SEV_COLOR", "ghArtMeta"],
  },
  {
    // Narrative Timeline. Two of the six module-scope bindings under its banner stayed in the page:
    // they wire the import undo/redo buttons to a function six hundred lines away.
    //
    // Second look (#1554) used to live here too, on the argument that the synthesis strip this file
    // renders is where the sweep's summary is read. The control moved out to its own panel and its
    // own module; the ONE-LINE SUMMARY ON THE STRIP STAYED, because it is synthesis metadata, not
    // the control. loadSynthMeta still renders it.
    file: "dashboard-narrative.js",
    initializer: "initNarrativeTimeline",
    publish: ["initNarrativeTimeline", "genNarrative", "loadSynthMeta"],
    private: [],
  },
  {
    // Analyst edits (#3215): the Attack Path editor, key-question answer editor and the AI-version
    // notes. The open editor's draft is private: render() reads it only through questionEditorOpen.
    file: "dashboard-analyst-edits.js",
    publish: [
      "sectionEditNoteHtml",
      "questionEditNoteHtml",
      "questionEditHtml",
      "questionEditorOpen",
      "editQuestionAnswer",
      "cancelQuestionAnswer",
      "saveQuestionAnswer",
      "analystEditCompare",
      "analystEditDecide",
      "editAttackPath",
      "saveAttackPath",
      "cancelAttackPath",
    ],
    private: ["openQuestion", "draftsBound"],
  },
  {
    // Second look (#1554), a panel of its own beside Missed Evidence Review — same shape as
    // dashboard-jev-review.js, and for the same reason: it reads the raw archive and writes to the
    // forensic record, so the analyst has to be able to find it in the nav.
    //
    // The busy flag is listed as private for the reason #1540's is: it is the flag whose wedging
    // this feature exists to avoid, and a copy of it reachable from outside the closure is a flag
    // another module can leave on.
    file: "dashboard-second-look.js",
    initializer: "initSecondLook",
    publish: ["initSecondLook", "loadSecondLookPreview", "runSecondLook", "scheduleSecondLookReload"],
    private: [
      "slCaseId",
      "slPreview",
      "slPreviewError",
      "slPreviewState",
      "slResult",
      "slRunError",
      "slBusy",
      "slRunGen",
      "slLoadGen",
    ],
  },
  {
    // Second-look collection leads (#3212): the last sweep's leads, each trackable as a Playbook
    // task. Its own module so dashboard-second-look.js does not grow; that module calls
    // loadSecondLookLeads whenever it re-measures. The in-flight set and the visit counter are
    // private: a copy reachable from outside could unlock a press that is still pending.
    file: "dashboard-second-look-leads.js",
    initializer: "initSecondLookLeads",
    publish: ["initSecondLookLeads", "loadSecondLookLeads", "trackSecondLookLead", "refreshSecondLookLeads"],
    private: ["leCaseId", "leData", "leLoadError", "leMessage", "leGen", "leVisit", "lePending"],
  },
  {
    // Host & Account Ranking (#202). One delegated listener rather than per-row handlers, because
    // the rows are re-rendered on every refresh.
    file: "dashboard-host-ranking.js",
    initializer: "initHostRanking",
    publish: ["initHostRanking", "loadHostRanking", "scheduleHostRankingReload", "applyHostRankingScope"],
    private: ["hostRankingData", "hostRankingTimer", "hostRankingExpanded"],
  },
  {
    // NSRL known-good hashes (#63). Six of its nine bindings pass the function as a value, so the
    // page could not have kept calling them by name once they moved.
    file: "dashboard-nsrl.js",
    initializer: "initNsrl",
    publish: [
      "initNsrl",
      "loadNsrl",
      "nsrlImport",
      "nsrlImportFile",
      "nsrlClear",
      "nsrlApplyToCase",
      "nsrlDbConnect",
      "nsrlDbDisconnect",
    ],
    private: [],
  },
  {
    // Dashboard Views EDITOR (#142) — not "Dashboard view presets (#142)", a separate and larger
    // block that applies a view to the page. They share an issue number, not a boundary.
    file: "dashboard-views-editor.js",
    initializer: "initDashboardViewsEditor",
    publish: ["initDashboardViewsEditor", "loadDashboardViewsEditor", "dvFillEditor", "dvSave", "dvDelete"],
    private: ["dvViews", "dvCurrentId", "dvEditSections"],
  },
  {
    // Import undo / redo (#76). Its two toolbar buttons were bound beside the Narrative Timeline's
    // controls purely by proximity; that extraction left them behind and this one collects them.
    // The AI Ask box sat under the same banner and stayed behind (since retired for Watson).
    file: "dashboard-import-undo.js",
    initializer: "initImportUndoRedo",
    publish: ["initImportUndoRedo", "loadUndoStack", "doImportUndoRedo"],
    private: [],
  },
  {
    // Case lifecycle (#119). Its wiring was already a self-calling wireLifecycleButtons() — the
    // same load-time trap in a shape that looks deliberate — and is 113 of the block's 149 lines.
    file: "dashboard-case-lifecycle.js",
    initializer: "initCaseLifecycle",
    publish: ["initCaseLifecycle", "loadCaseLifecycle", "loadLifecycleChange"],
    // The last painted case + status (#2443): a live change hides a menu opened before it.
    private: ["paintedLifecycle"],
  },
  {
    // Close case: asks Delete or Keep for the case's cloud credentials first (#2347).
    // No `initializer`: initCaseLifecycle() runs initCaseClose(), not the inline script.
    file: "dashboard-case-close.js",
    publish: ["initCaseClose", "closeCaseWithCredentials"],
    private: ["pending"],
  },
  {
    // Threat-intel enrichment. `enrichProviders` is also an element id in the markup, which is why
    // a global named after a panel is a bad idea and the IIFE is not ceremony.
    file: "dashboard-enrichment.js",
    initializer: "initEnrichment",
    publish: ["initEnrichment", "loadEnrichToggle", "openEnrichModal", "saveEnrich"],
    private: ["enrichProviders", "enrichAvailable", "enrichOnCount"],
  },
  {
    // Unified import. The block was two statements of listener wiring, so the module publishes
    // only its initializer; its one piece of state is the in-flight flag that keeps two batches
    // from interleaving (#1511).
    file: "dashboard-unified-import.js",
    initializer: "initUnifiedImport",
    publish: ["initUnifiedImport"],
    private: ["importInFlight", "IMPORT_BUSY_MESSAGE"],
  },
  {
    // Asset overrides. Same shape: six statements of wiring, nothing else, nothing published but
    // the initializer.
    file: "dashboard-asset-overrides.js",
    initializer: "initAssetOverrides",
    publish: ["initAssetOverrides"],
    private: [],
  },
  {
    // Encrypted case archive export. Two of its three bindings pass a function as a value.
    file: "dashboard-encrypted-export.js",
    initializer: "initEncryptedExport",
    publish: ["initEncryptedExport", "openEncryptedExport", "closeEncryptedExport", "doEncryptedExport"],
    private: [],
  },
  {
    // Redacted case export (#54). Same shape as the encrypted archive beside it.
    file: "dashboard-redacted-export.js",
    initializer: "initRedactedExport",
    publish: ["initRedactedExport", "openRedactedExport", "closeRedactedExport", "doRedactedExport"],
    private: [],
  },
  {
    // Preview what the AI will see (#2491). A dialog inside the Anon overlay; initAiPreview binds it.
    file: "dashboard-ai-preview.js",
    initializer: "initAiPreview",
    publish: ["initAiPreview", "openAiPreview"],
    private: [],
  },
  {
    // The preview's GitHub-style diff (#2531). No initializer: the dialog calls it after a capture.
    file: "dashboard-ai-preview-diff.js",
    publish: ["aiPreviewDiffHtml", "aiPreviewDiffWire", "aiPreviewDiffSummary"],
    private: [],
  },
  {
    // Explain Event (#141). Its only caller is the timeline's delegated click handler, which calls
    // it from inside a listener rather than binding it — nothing evaluated at load, nothing to defer.
    file: "dashboard-explain-event.js",
    publish: ["openExplainPanel"],
    private: [],
  },
  {
    // Timeline Gaps (#83). Refreshed from the reload chain and the WebSocket handler, both calls
    // rather than bindings, so no initializer.
    file: "dashboard-timeline-gaps.js",
    publish: ["loadTimelineGaps", "scheduleTimelineGapsReload"],
    private: ["timelineGapsData", "timelineGapsTimer"],
  },
  {
    // Unified export menu. Wiring, plus the Timesketch JSONL download helper that reports the
    // omitted undated rows (#957), the evidence-safety note on the report status line (#1006), and
    // the fetch-and-save helper that keeps a refused export on the status line (#3646).
    file: "dashboard-unified-export.js",
    initializer: "initUnifiedExport",
    publish: ["downloadViaFetch", "initUnifiedExport"], // downloadViaFetch: the column CSV (#4389)
    private: [],
  },
  {
    // Manual add. One shared POST helper in the body, eight statements of form wiring in the
    // initializer.
    file: "dashboard-manual-add.js",
    initializer: "initManualAdd",
    publish: ["initManualAdd"],
    private: [],
  },
  {
    // Correlation profile. CORR_PROFILE_WINDOWS is the reason for the IIFE — a per-profile time
    // window table has no business being a page-wide global.
    file: "dashboard-correlation-profile.js",
    initializer: "initCorrelationProfile",
    publish: ["initCorrelationProfile", "loadCorrProfile", "applyCorrProfile"],
    private: ["CORR_PROFILE_WINDOWS"],
  },
  {
    // Settings modal. openSettingsTab is called from three places across the page, so it publishes.
    file: "dashboard-settings-modal.js",
    initializer: "initSettingsModal",
    publish: ["initSettingsModal", "openSettingsTab", "closeSettingsModal", "openSettingsModal"],
    private: ["SETTINGS_MODE_KEY"],
  },
  {
    // Responsive toolbar. Wiring only — one statement forty lines long.
    file: "dashboard-toolbar-responsive.js",
    initializer: "initResponsiveToolbar",
    publish: ["initResponsiveToolbar"],
    private: [],
  },
  {
    // Section height reserve (#3917). Started by restoreCaseFromUrl (dashboard-case-connect.js), not
    // by the inline script, so it names no initializer.
    file: "dashboard-section-reserve.js",
    publish: ["initSectionReserve"],
    private: ["started"],
  },
  {
    // Save as Template. Both controls were bound by assigning the function as a value.
    file: "dashboard-save-template.js",
    initializer: "initSaveTemplate",
    publish: ["initSaveTemplate", "openSaveTemplate", "closeSaveTemplate", "saveAsTemplate"],
    private: [],
  },
  {
    // ZIP case archive — the unencrypted sibling of dashboard-encrypted-export.js.
    file: "dashboard-zip-archive.js",
    initializer: "initZipArchive",
    publish: ["initZipArchive", "openZipArchive", "closeZipArchive", "doZipArchive"],
    private: [],
  },
  {
    // Timeline columns (#4389). Every call into it is guarded: without it both timelines draw in
    // the default layout with every row.
    file: "dashboard-columns.js",
    initializer: "initTimelineColumns",
    publish: [
      "initTimelineColumns",
      "timelineCells",
      "timelineColumnSorted",
      "timelineColumnValue",
      "timelineForensicHead",
      "timelineSortKey",
      "timelineSuperHead",
      "timelineSuperPageQuery",
      "timelineSuperStale",
      "timelineSuperSortQuery",
    ],
    private: [],
  },
  {
    // Timeline row display toggles.
    file: "dashboard-timeline-display.js",
    initializer: "initTimelineDisplay",
    // The count label and the truncated-search bar (#928) live here rather than in the inline
    // script: public/dashboard.html#inline-js is frozen at its length by check-file-size.mjs, and
    // "what the timeline row area shows" is already this module's subject.
    publish: [
      "initTimelineDisplay",
      "sortArrows",
      "loadTlDisplay",
      "renderTlChecks",
      "applyTlDisplayFromChecks",
      "tlShow",
      "timelineCountLabel",
      "renderTimelineCount",
      "timelineMoreMatchesBar",
      // The promotion rule the forensic timeline shares with companion/src/analysis/forensicGate.ts
      // (#1554). It lives here because "what a timeline row shows, and what the count label says
      // it is not showing" is already this module's subject, and because #inline-js is frozen.
      "isPromotedEvent",
      "promotedBadge",
      "promotedKeptCount",
      // #1919: a hand-entered (manual-) row is kept at any severity too, and counted apart.
      "isManualEvent",
      "keepsAnySeverity",
      "manualKeptCount",
      // The pager's "a refresh keeps the page" rule (#1652), the timeline twin of #1649.
      "timelineFilterKey",
      "resolveTimelinePage",
      // Which page a jump to an event opens, counted the way the pager renders (#1658).
      "timelineJumpPage",
    ],
    private: ["timelineTotalIsFloor"],
  },
  {
    // Setup wizard AI step (#181). Its wiring was a self-calling IIFE — the fourth in this PR.
    // WIZ_MODEL_HINTS and LOCAL_PROVIDERS came home in #415, in a second pass — they interleaved
    // with the setup-wizard bindings and could not move in the same splice.
    file: "dashboard-wizard-ai-step.js",
    initializer: "initWizardAiStep",
    publish: ["initWizardAiStep", "wizResetAiStep", "wizAiSynthUpdates"],
    private: [],
  },
  {
    // Disk-space warning (#1). Its initializer takes a declaration with it: the dismiss button was
    // captured by `const … = document.getElementById(…)` at module scope, which is null in a <head>
    // script, so the lookup and its wiring had to move together.
    file: "dashboard-disk-warning.js",
    initializer: "initDiskWarning",
    publish: ["initDiskWarning", "loadDiskStats"],
    private: ["diskWarnDismissed"],
  },
  {
    file: "dashboard-ioc-blocklist.js",
    initializer: "initIocBlocklist",
    publish: ["initIocBlocklist", "openIocBlocklist", "closeIocBlocklist", "downloadIocBlocklist"],
    private: ["blSummaryGen"],
  },
  {
    // The analyst's IOC attribution label (#2543): the chip, the row selector and the side-file I/O.
    // No initializer: its one control is rendered into each IOC row and dispatched by data-act.
    file: "dashboard-ioc-attribution.js",
    publish: [
      "loadIocAttribution",
      "iocAttributionOf",
      "iocAttributionChip",
      "attackerRaiseBadge", // #4029: the raised-row badge the timeline draws
      "iocAttributionSelect",
      "setIocAttribution",
    ],
    private: [],
  },
  {
    // Trusted-source activity (#2561): the honoured trusted rows, the timeline "Hide trusted" toggle and
    // the IOC panel's "Mark a source" form. No initializer: its two buttons dispatch by data-act.
    file: "dashboard-trusted-activity.js",
    publish: [
      "loadTrustedActivity",
      "trustedRowInfo",
      "isTrustedRow",
      "trustedRowsHidden",
      "trustedCountIn",
      "trustedRowTotal",
      "toggleTrustedHidden",
      "markTrustedSourceFromForm",
    ],
    private: [],
  },
  {
    // Hide out-of-scope (#3344): the forensic timeline toggle for hosts marked out of scope. Fed by
    // dashboard-host-scope.js; no initializer, its button dispatches by data-act. Also marks those
    // hosts in the Attack Path and owns its "Hide out-of-scope hosts" choice (#3436).
    file: "dashboard-oos-filter.js",
    publish: [
      "setOutOfScopeHosts",
      "outOfScopeDeferred",
      "outOfScopeHideChosen",
      "outOfScopeRowsHidden",
      "isOutOfScopeAsset",
      "outOfScopeCountIn",
      "toggleOutOfScopeHidden",
      "offerHideOutOfScope",
      "outOfScopeLiveChange",
      "isOutOfScopeHostKnown", // #3436: Attack Path marks, whatever the timeline toggle says
      "paintAttackPathOos",
      "paintNowStoryOos", // #3447: the Now panel's story labels
      "toggleAttackPathOosHidden",
    ],
    private: ["spellings", "owner", "hide", "marksCase", "apRowsHidden"],
  },
  {
    // Its one control passes saveCaseTemplate as a value.
    file: "dashboard-case-template-picker.js",
    initializer: "initCaseTemplatePicker",
    publish: [
      "initCaseTemplatePicker",
      "loadCaseTemplatePicker",
      "refreshCaseTemplatePicker",
      "saveCaseTemplate",
    ],
    private: [],
  },
  {
    // Five of six bindings moved: wlApplyBtn calls wlApplyToCase, declared below the block.
    file: "dashboard-ioc-whitelist.js",
    initializer: "initWhitelist",
    publish: ["initWhitelist", "loadWhitelist", "wlAddRule", "wlImport", "wlExport", "wlApplyToCase"],
    private: [],
  },
  {
    // Search bar, time range and scope. 220 lines, nineteen statements, no declarations and nothing
    // published but the initializer — three of the nineteen were self-calling IIFEs.
    // setDeepReasoningCapability (#1468) crosses as a setter the /health poller writes, the same
    // shape as the second-opinion capability flags: this module owns the Synthesize click that
    // reads the 🧠 box, so it owns greying the box out.
    file: "dashboard-search-scope.js",
    initializer: "initSearchAndScope",
    // resynthesize (#1675) is the Synthesize click, published so its pill paint can be driven
    // without the ~20 other bindings initSearchAndScope needs a whole page for.
    // resynthesizeInFlight lets dashboard-jobs.js keep the button off while the POST is pending.
    publish: ["initSearchAndScope", "setDeepReasoningCapability", "resynthesize", "resynthesizeInFlight"],
    private: [],
  },
  {
    // Import case. The whole block is the initializer: two module-scope `const`s read the DOM, so
    // nothing here can safely sit in the module body.
    file: "dashboard-import-case.js",
    initializer: "initImportCase",
    // encryptionUpgradeNotice and importProvenanceNote are published even though the inline script
    // never calls them: they are the two functions here that touch no DOM, so they are the two that
    // can be tested without standing up fifteen elements (#672, #904). Keeping them inside the
    // closure would make the decisions they encode — warn about a weak archive or stay quiet, name
    // the source case or stay quiet — reachable only through the whole import flow.
    publish: ["initImportCase", "encryptionUpgradeNotice", "importProvenanceNote"],
    private: [],
  },
  {
    // Executive summary. No initializer — the three load-time statements in its banner range were
    // all guard stanzas belonging to other features.
    file: "dashboard-exec-summary.js",
    publish: ["genExecSummary"],
    private: [],
  },
  {
    // Import minimum-severity preference. Same: both load-time statements in range were stanzas.
    file: "dashboard-import-severity.js",
    publish: [
      "askMinSeverity",
      "probeBareWindowsExport",
      "probeHostlessKapeCsv",
      "askImportAssetHost",
      "setImportSevPref",
      "syncImportSevDefaultSelect",
      "getWebTrailerProfile",
      "setWebTrailerProfile",
    ],
    private: [],
  },
  {
    file: "dashboard-merge-picker.js",
    initializer: "initMergePicker",
    publish: ["openMergeModal", "initMergePicker"],
    private: [],
  },
  {
    // Velociraptor settings "Browse…" file picker + "Download latest release" button. Deliberately
    // independent of dashboard-merge-picker.js beside it — see the module header for why.
    // wirePathBrowseControls is published for the setup wizard, whose Velociraptor step renders
    // its own Browse… / Download-latest buttons and rebuilds them on every visit.
    file: "dashboard-velo-fs-browse.js",
    initializer: "initFsBrowse",
    publish: ["initFsBrowse", "wirePathBrowseControls"],
    private: ["state"],
  },
  {
    file: "dashboard-preflight-banner.js",
    initializer: "initPreflightBanner",
    publish: ["initPreflightBanner"],
    private: [],
  },
  {
    // data-act dispatch. ACTIONS stays a fixed literal — it is deliberately not a window[name]
    // lookup, because the name comes from a DOM attribute.
    file: "dashboard-data-act.js",
    initializer: "initDataAct",
    publish: ["initDataAct"],
    private: [],
  },
  {
    file: "dashboard-tooltip.js",
    initializer: "initTooltip",
    publish: ["initTooltip"],
    private: [],
  },
  {
    file: "dashboard-presentation-mode.js",
    initializer: "initPresentationMode",
    publish: ["initPresentationMode"],
    private: [],
  },
  {
    // Finding assignment + workflow status (#87). Split out of a banner that also covered Pinned
    // findings; the cohesion check reported clusters of 7 and 10 and was right.
    file: "dashboard-finding-workflow.js",
    // #3219 added the assignee picker, bulk status/assign and the reads the findings keys need.
    publish: [
      "loadFindingWorkflow",
      "findingWorkflowControls",
      "setFindingWorkflowStatus",
      "assignFinding",
      "bulkAssignFindings",
      "bulkSetFindingWorkflow",
      "knownFindingAssignees",
      "findingWorkflowStatus",
      "findingWorkflowLoaded",
      "findingAssigneePickerOpen",
      // #3295: the cockpit assign waits in this module's ordered write queue.
      "queueFindingWorkflowWrite",
    ],
    private: ["workflowByFinding", "FINDING_WF_STATUS_LABELS", "patchSeq", "picker"],
  },
  {
    // Finding attack outcome (#930 item 8): two analyst-set axes (execution, control) per finding,
    // server-backed like workflow so synthesis cannot wipe them.
    file: "dashboard-finding-outcome.js",
    publish: [
      "loadFindingOutcome",
      "findingOutcomeControls",
      "setFindingExecution",
      "setFindingControl",
      "findingSimulationChip",
      "setSimulationOverride",
      "setSeverityRestore",
    ],
    private: [
      "outcomeByFinding",
      "activeCase",
      "patchSeq",
      "EXECUTION_LABELS",
      "CONTROL_LABELS",
      "CAP_GATE_LABELS",
      "bound",
    ],
  },
  {
    // Per-finding containment check (#1925): Jev answers + suggested steps, added to the Playbook
    // on the analyst's tick. Results are memory-only and cleared on a case switch.
    file: "dashboard-containment-check.js",
    publish: [
      "loadContainmentCheck",
      "containmentCheckChip",
      "containmentCheckPanel",
      "containmentAttributionHtml",
      "containmentSyncPlaybook",
    ],
    private: [
      "ccByFinding",
      "ccActiveCase",
      "ccCaseGen",
      "ccConfigured",
      "ccPlaybookKeys",
      "ccClock",
      "ccSyncAt",
      "ccBound",
      "IN_PROGRESS_CAVEAT",
      "RERUN_MESSAGE",
      "NOT_CONFIGURED",
    ],
  },
  {
    // Pinned findings (#220) — the other half of that banner. Nothing here references the feature
    // above it and nothing there references this.
    // The three bindings and loadPins() came home in #415: the feature had moved out but its state
    // and writer stayed in the page, so the module was reading globals it did not own.
    file: "dashboard-pinned-findings.js",
    publish: ["renderPinned", "togglePin", "loadPins", "pinBtn"],
    private: ["pinDragActive", "_pinnedSig", "pinMsgTimer", "pinnedList", "pinnedSet", "pinLimit"],
  },
  {
    // Command palette registry (#238). Split from the section-order code sharing its banner.
    // DfirPaletteConfig is published from an initializer so the assignment happens in order.
    file: "dashboard-palette-registry.js",
    initializer: "initPaletteConfig",
    publish: ["revealSection", "buildPaletteActions", "initPaletteConfig"],
    private: ["PALETTE_BUTTONS"],
  },
  {
    // Section order and visibility (#238) — the other half of that banner.
    file: "dashboard-section-order.js",
    publish: [
      "saveSectionsOrder",
      "getEffectiveOrder",
      "applySecOrder",
      "applySectionsVis",
      // The palette's in-memory reveal set: one to add to it, one for the two explicit layout
      // decisions (view switch, Settings save) that end the detour.
      "markSectionRevealed",
      "clearSectionReveals",
      "renderSecChecks",
      // #2854: js/dashboard-panel-defer.js counts a palette reveal as shown.
      "isSectionRevealed",
    ],
    private: [],
  },
  {
    // Query Translator — one of THREE features that shared a banner (clusters 5, 4 and 1).
    file: "dashboard-query-translator.js",
    initializer: "initQueryTranslator",
    publish: ["initQueryTranslator", "renderNlqPlatforms", "doTranslateQuery", "nlqCardHead"],
    private: ["NLQ_PLATFORM_LABELS", "NLQ_PLATFORM_ORDER"],
  },
  {
    // applyScope — the singleton cluster. Called from js/dashboard-search-scope.js, so it is its
    // own module rather than a passenger in whichever neighbour was extracted first.
    file: "dashboard-scope-apply.js",
    publish: ["applyScope"],
    private: [],
  },
  {
    // #2915: the case-load scope read and the scope_changed push, sharing one version so the
    // newest word on the window wins. Moved out of the inline script and dashboard-case-connect.js.
    file: "dashboard-scope-load.js",
    publish: ["loadScope", "receiveScopePush", "noteScopeConfirmed"],
    private: [],
  },
  {
    // The per-case AI on/off toggle — the third feature under that banner.
    file: "dashboard-ai-toggle.js",
    publish: ["loadAiToggle", "toggleAi"],
    private: [],
  },
  {
    // Live CLIENT_EVENT monitoring (#84) — one of two features under its banner. No initializer:
    // the per-row buttons are wired by renderVeloMonitors() as the rows are built.
    // Its four static controls were bound by the bundle builder's wireVeloTriage(); they drive
    // THIS feature and moved here, which is why it has an initializer at all.
    file: "dashboard-velo-monitors.js",
    initializer: "initVeloMonitors",
    publish: [
      "initVeloMonitors",
      "loadVeloMonitors",
      "veloMonBrowse",
      "veloMonSyncAllClients",
      "veloMonStart",
      "veloMonAuto",
    ],
    private: [],
  },
  {
    // Velociraptor triage bundles — the other half. Its wiring was a self-calling IIFE.
    // veloArtifactCache, veloEditingId and veloSelected moved here from the inline block. The
    // first two were declared there and used only here; veloSelected had thirteen uses here and
    // two assignments, against one reset in the page — ownership follows use.
    file: "dashboard-velo-bundles.js",
    initializer: "initVeloBundles",
    publish: [
      "initVeloBundles",
      "resetVeloSelected",
      "renderVeloSelected",
      "veloClearBuilder",
      "veloEdit",
      "veloDuplicate",
      "veloDeleteBundle",
      "veloResetBuiltin",
      "veloOnOsChange", // #3336: OS change unticks the other OS's artifacts
      "veloReadCollectorSettings", // #3336: the "Offline collector" section's values
      "veloSaveBundle",
    ],
    private: [],
  },
  {
    // Import progress bar helpers. Split from the AI status banner that shared its heading.
    file: "dashboard-import-progress.js",
    publish: [
      "showImportProgress",
      "showImportProgressIndeterminate",
      "hideImportProgress",
      "cancelImportProgress",
      "importPermissionMessage",
      "readFileTextWithProgress",
    ],
    private: ["_ipb"],
  },
  {
    // The AI status banner — the singleton cluster under that heading.
    file: "dashboard-ai-status.js",
    // refreshAiState is the derived-state corrector: case-connect, the websocket onopen handler and
    // both gate panels call it by bare name to re-read GET /cases/:id/ai-state.
    publish: ["applyAiStatus", "clearTransientStatus", "refreshAiState"],
    private: [],
  },
  {
    // Custom importers. wlApplyToCase sat here by position and went home to the whitelist module.
    file: "dashboard-custom-importers.js",
    initializer: "initCustomImporters",
    publish: [
      "initCustomImporters",
      "loadImporters",
      "impAdd",
      "impReload",
      "impSetPrecedence",
      "impCopyPrompt",
    ],
    private: [],
  },
  {
    // Dashboard view PRESETS (#142) — applying a saved layout. Not the views EDITOR of the same
    // issue number, which is a separate module.
    file: "dashboard-view-presets.js",
    initializer: "initViewPresets",
    publish: [
      "initViewPresets",
      "viewFilters",
      "viewMeetsMinSev",
      "viewTopN",
      "applyDashboardView",
      "applySavedViewForCase",
      "loadDashboardViews",
    ],
    private: ["RT_FRIENDLY"],
  },
  {
    // Settings → AI model pickers: the server's key / base-URL chain, copied for the model-list
    // request (#3132). Pure functions over the form's values; holds no state of its own.
    file: "dashboard-ai-picker-resolve.js",
    publish: ["aiPickerOperatorHost", "aiPickerProvider", "aiPickerSetting", "aiPickerBaseUrlOwners"],
    private: ["NEVER_BORROWS_BASE_URL", "VISION_FIELDS"],
  },
  {
    // The .env settings form. loadedEnvValues is why the IIFE matters: it is the snapshot that
    // decides which integration groups get rebuilt on save (#178).
    // wireAiModelPicker is published so the setup wizard's AI step drives the SAME model combo
    // box as Settings → AI instead of carrying a second copy of it.
    file: "dashboard-env-settings.js",
    initializer: "initEnvSettings",
    // isLocalPresidioUrl is published so the setup wizard's Presidio step warns on exactly the
    // same hosts as Settings → AI (#2197).
    publish: [
      "initEnvSettings",
      "fetchEnvSettings",
      "saveSettings",
      "wireAiModelPicker",
      "isLocalPresidioUrl",
    ],
    private: ["loadedEnvValues", "RELOADABLE_ENV_PREFIXES", "LOCAL_PRESIDIO_HOSTS"],
  },
  {
    // Settings → the Clear control beside a masked secret (#2465). Called by the settings form as it
    // loads and saves; the pending mark lives on the field itself, so there is no module state.
    file: "dashboard-env-secret-clear.js",
    publish: ["decorateSecretClear", "secretClearPending", "secretClearSettle"],
    private: ["SET_HINT", "PENDING_HINT"],
  },
  {
    // Settings → empty KEY= lines already in .env (#2496). emptyLines is private: only the settings
    // form's load and save may change which keys a save removes.
    file: "dashboard-env-empty-lines.js",
    publish: ["recordEmptyEnvLines", "isEmptyEnvLine", "settleEmptyEnvLines", "switchLoadValue"],
    private: ["emptyLines", "SWITCH_LOAD_VALUE"],
  },
  {
    // Settings → Built-in HTTPS line + local-CA download link (#2285). Called by the settings form
    // each time it loads; holds no state of its own.
    file: "dashboard-tls-info.js",
    publish: ["renderTlsInfo"],
    private: [],
  },
  {
    // Settings → Decision model picker (#2224). requestVersion is private: a reachable copy would let
    // another module make a stale model list paint over the provider the analyst just switched to.
    file: "dashboard-decision-model-picker.js",
    initializer: "initDecisionModelPicker",
    publish: ["initDecisionModelPicker", "refreshDecisionModels"],
    private: ["requestVersion", "CUSTOM", "DEFAULT_MODEL"],
  },
  {
    // Memory Next Steps (#101). No initializer — the only load-time statement in its range was a
    // guard stanza an earlier extraction left there.
    file: "dashboard-memory-next-steps.js",
    publish: ["toggleMemNextSteps", "resetMemNextSteps", "doMemNextSteps"],
    private: ["MNS_SEV_COLOR", "MNS_SEV_RANK"],
  },
  {
    // Delete case. Its archive-choice radios AND its three modal controls move — the latter were
    // in the page's shared modal-wiring block, which every other modal extraction has also taken
    // its own lines out of.
    file: "dashboard-delete-case.js",
    initializer: "initDeleteCase",
    publish: ["initDeleteCase", "openDeleteCase", "closeDeleteCase", "doDeleteCase"],
    private: [],
  },
  {
    // Case password protection. Nothing outside calls in, so it publishes only its initializer.
    file: "dashboard-case-password.js",
    initializer: "initCasePassword",
    publish: ["initCasePassword"],
    private: [],
  },
  {
    // Comprehensive setup wizard (#181). Everything load-time is in the initializer, including two
    // `const`s that read the DOM and would be null in a <head> script.
    // Its state came home in #415: the module existed but WIZ_DISMISS_KEY, F, WIZARD_STEPS,
    // WIZ_ORDER, WIZARD_BY_ID, wizCurrent and wizStatus had stayed in the page.
    file: "dashboard-setup-wizard.js",
    initializer: "initSetupWizard",
    publish: [
      "initSetupWizard",
      "openSetupWizard",
      "closeSetupWizard",
      "wizRefreshStatus",
      "fetchLogLevel",
      "wizBindStepSave",
    ],
    private: [],
  },
  {
    // Multi-select and its bulk actions. The selection itself lives in DfirSelection (tier 2); this
    // is the UI over it. No initializer: the bars re-render on every selection change.
    file: "dashboard-bulk-select.js",
    publish: [
      "updateBulkBar",
      "clearSelection",
      "updateIocBulkBar",
      "clearIocSelection",
      "bulkStarIds",
      "bulkToggleStar",
      "openBulkTagModal",
      "bulkMarkFalsePositive",
    ],
    private: [],
  },
  {
    // Bulk IOC operations — the sibling of the module above. They share DfirSelection, nothing else.
    file: "dashboard-bulk-ioc.js",
    publish: ["bulkEnrichIocs", "bulkTagIocs", "bulkMarkIocsFalsePositive"],
    private: [],
  },
  {
    // Case unlock prompt. What followed its controls in the inline block is the page's own startup
    // sequence — loadCaseList(), restore() and two guard stanzas — and none of it came along.
    file: "dashboard-case-unlock.js",
    initializer: "initCaseUnlock",
    publish: [
      "initCaseUnlock",
      "promptCaseUnlock",
      "forgetActiveCaseIfNotRemembered",
      "adoptCaseUnlock",
      "beginCaseSwitch",
      "isCurrentCaseSwitch",
      "dfirOn401",
    ],
    // The case-switch generation (#2442): only beginCaseSwitch and a cancel may move it.
    private: ["switchGen"],
  },
  {
    // Case picker (#1523). The visible box shows the case NAME; #caseId is hidden and keeps the id.
    // loadCaseList() moved here from the inline block, where it was page machinery; the two maps
    // that translate between a name and an id are the state the closure keeps.
    file: "dashboard-case-picker.js",
    initializer: "initCasePicker",
    publish: [
      "initCasePicker",
      "loadCaseList",
      "syncCasePicker",
      "pickedCaseId",
      "setCasePick",
      "commitLoadedCase",
      "clearLoadedCase",
      "clearCasePick",
    ],
    private: ["byId", "byText", "pick"],
  },
  {
    // New case creation. Its banner is 692 lines and 595 of them are the page's shared wiring run
    // with nineteen guard stanzas threaded through it — only this feature's own eight lines moved.
    file: "dashboard-new-case.js",
    initializer: "initNewCase",
    publish: ["initNewCase", "openNewCase", "closeNewCase", "createNewCase", "loadDemoCase"],
    private: [
      "lastServerSet",
      "serverSetChosen",
      "serverSetsReady",
      "huntClients",
      "huntClientCreate",
      "lastHuntClient",
    ],
  },
  {
    // Settings → Server sets and the set editor. fetchServerSets is shared with the New Case picker
    // and the case header's Change… dialog.
    // No `initializer`: initCaseConnect() runs initServerSets(), not the inline script.
    file: "dashboard-server-sets.js",
    publish: [
      "initServerSets",
      "loadServerSets",
      "fetchServerSets",
      "repaintServerSetLabels",
      "openServerSetEditor",
    ],
    private: ["lastList", "editing", "editorOpts"],
  },
  {
    // Settings → Server sets → Clean up temporary artifacts (#3334): the preview/confirm modal.
    // No `initializer`: the set row's button opens it, and opening wires its controls.
    file: "dashboard-velo-temp-artifacts.js",
    publish: ["openVeloTempArtifacts", "closeVeloTempArtifacts"],
    private: ["current", "opening"],
  },
  {
    // Settings → Cloud accounts (#2307): the vault-backed account list and its form.
    // No `initializer`: initCaseConnect() runs initCloudAccounts(), not the inline script.
    file: "dashboard-cloud-accounts.js",
    publish: ["initCloudAccounts", "loadCloudAccounts"],
    private: ["editing", "policies", "checking", "selected"],
  },
  {
    // The Cloud Collection panel and its toolbar button (#2311).
    // No `initializer`: initCaseConnect() runs initCloudCollect(), not the inline script.
    file: "dashboard-cloud-collect.js",
    publish: ["initCloudCollect", "loadCloudCollect"],
    private: ["pollTimer", "pollCase", "pending", "renderGen", "rowsBox", "renderedCase"],
  },
  {
    // The AI Agent Forensics panel, its sweep overlay and its toolbar button (#2690).
    // No `initializer`: initCaseConnect() runs initAiAgentPanel(), not the inline script.
    file: "dashboard-ai-agent.js",
    publish: ["initAiAgentPanel", "loadAiAgentPanel"],
    private: ["rules"],
  },
  {
    // The Threat Hunt panel (#2670): coverage, graded hunt items, Convert to incident, Re-grade.
    // No `initializer`: the case loader in dashboard-case-connect.js runs loadHuntCase per case.
    file: "dashboard-hunt-case.js",
    publish: ["loadHuntCase"],
    private: ["huntCaseRenderGen"],
  },
  {
    // Client management in the Client Baseline panel (#2941): Edit / Archive / Unarchive / Delete
    // client and Show archived, for the instance administrator. No `initializer`: the panel's
    // loadClientBaseline asks clientAdminBar for the bar on every render.
    file: "dashboard-client-admin.js",
    publish: ["isClientAdmin", "clientAdminBar"],
    private: ["SERVER_SETS_URL"],
  },
  {
    // The Client Baseline confirm-list table (#3427): filters, grouping, paging, tick count.
    // No `initializer`: loadClientBaseline mounts it once the list has loaded.
    file: "dashboard-client-baseline-table.js",
    publish: ["mountClientBaselineTable"],
    private: ["PAGE", "NO_PATH_LABEL", "EVIDENCE", "COLUMNS"],
  },
  {
    // The Client Baseline panel (#2670): client link, confirm-list exports, marks, download policy.
    // No `initializer`: the case loader in dashboard-case-connect.js runs loadClientBaseline per case.
    file: "dashboard-client-baseline.js",
    publish: ["loadClientBaseline"],
    private: ["baselineRenderGen", "showArchived"],
  },
  {
    // The open case's server set: header label, Change… and its dialogs, and the one writer of the
    // IRIS / Timesketch / Velociraptor tool flags (caseToolEnabled).
    // No `initializer`: initCaseConnect() runs initCaseServers(), not the inline script.
    file: "dashboard-case-servers.js",
    publish: [
      "initCaseServers",
      "refreshCaseServers",
      "caseToolEnabled",
      "caseServerSetLabel",
      "setDefaultServerTools",
    ],
    private: ["current", "defaults", "pendingSetId", "caseLabel"],
  },
  {
    // Case templates and incident types. Its `_cachedTemplates` was written from
    // js/dashboard-save-template.js across the shared global lexical environment; the escape is
    // CLOSED by publishing invalidateTemplateCache() rather than the binding.
    file: "dashboard-case-templates.js",
    publish: [
      "loadTemplates",
      "loadIncidentTypes",
      "populateTemplateSelect",
      "selectedNewCasePlaybook",
      "onTemplateSelectChange",
      "invalidateTemplateCache",
    ],
    // CP_LABELS moved here from the inline block: declared under a keyboard-navigation banner
    // it had nothing to do with, and read only here.
    private: ["_cachedTemplates", "_cachedIncidentTypes", "CP_LABELS"],
  },
  {
    // Velociraptor triage. Seven bindings crossed the boundary: three were simply declared in the
    // wrong file and moved to the module that used them, four are genuinely shared and are handed
    // out through accessors while the writes stay here.
    file: "dashboard-velo-triage.js",
    publish: [
      "loadVeloTriage",
      "loadVeloBundles",
      "loadVeloClients",
      "loadVeloHuntJobs",
      "applyVeloEnabled",
      "doRefreshVeloClients",
      "doVeloReconnect",
      "veloImportExternal",
      "veloRunBundle",
      "veloTimeScopePreview",
      "veloBundlesList",
      "veloClientsList",
      "acceptVeloClientInventory",
      "veloMonAutoBrowsed",
      "setVeloMonAutoBrowsed",
    ],
    private: ["_veloBundles", "_veloClients", "_veloMonAutoBrowsed"],
  },
  {
    // "Server busy, retrying" (#1915): wraps fetch at load so a GET the server queued past its cap
    // (503 + X-DFIR-Server-Busy) is retried after Retry-After instead of breaking the panel. The
    // retry counters are private: nothing outside may clear the analyst's "could not load" note.
    file: "dashboard-busy-retry.js",
    publish: ["dfirServerBusy"],
    private: ["retrying", "gaveUp", "baseFetch"],
  },
  {
    // The case's live WebSocket (#1675): open, reconnect with capped backoff, catch up after a gap,
    // and re-derive on tab wake. Split from dashboard-case-connect.js, which had no room for it.
    // The session and timer state is private: a retry timer reachable from outside could reopen a
    // socket for a case the analyst has already left.
    file: "dashboard-live-socket.js",
    publish: ["openCaseSocket", "closeCaseSocket"],
    private: [
      "liveCaseId",
      "liveOnMessage",
      "sockGen",
      "reconnectDelay",
      "reconnectTimer",
      "stableTimer",
      "connectTimer",
      "hiddenAt",
      "visibilityBound",
      "wakeTimer",
      "lastTick",
      "statePushes",
    ],
  },
  {
    // The case-load path. Second non-feature extraction, same contract as dashboard-render.js:
    // connect and proceedConnect are NOT stubbed. A stubbed connect() means the Connect button
    // does nothing with no error, and the analyst concludes the case is broken.
    // restoreCaseFromUrl is the page-load half of the same decision: it is what turns ?caseId=
    // into a connect() and, deliberately, what does NOT turn the remembered case into one.
    file: "dashboard-case-connect.js",
    initializer: "initCaseConnect",
    publish: ["initCaseConnect", "restoreCaseFromUrl", "connect", "proceedConnect"],
    private: [],
  },
  {
    // render(). The one module js/dashboard-facade.js must NOT stub: a stub returns quietly and
    // leaves the analyst on an empty dashboard, which is the exact failure the facade exists to
    // prevent. It is detected and reported AT LOAD instead. See the module header.
    // The *Soon helpers need no stub either: every caller falls back to drawing at once.
    file: "dashboard-render.js",
    publish: ["render", "renderSoon", "renderIocsSoon", "renderTimelineSoon"],
    private: [],
  },
  {
    // Facet filter renderers. The first extraction whose absence degrades a CORE render rather than
    // a feature: renderIocs and the timeline path call these. Every call site is guarded, and the
    // stated failure is "no filter menus, lists still render in full" — more evidence, not less.
    // sortTimelineEvents stayed behind: skipping a SORT silently misrepresents evidence.
    file: "dashboard-facet-filters.js",
    publish: [
      "renderIocTypeFilter",
      "renderIocExcludeRules",
      "renderSourceFilter",
      "renderOriginFilter",
      "renderHostFilter",
      "iocTypeFacets",
      "sourceFacets",
      "hostFacets",
      "hostFacetValue",
    ],
    // The two facet sentinels stayed in the page: renderTimelineEvents reads them too.
    private: ["IOC_TYPE_ORDER"],
  },
  {
    // AI-suggested hunts + the cross-panel jump helpers. Fourth block out of the 1,145-line
    // "Activity Log" banner, which was never 1,145 lines of Activity Log.
    file: "dashboard-hunts-jumps.js",
    publish: [
      "clearEvIdFilter",
      "doSuggestHunts",
      "filterTimelineToEventIds",
      "jumpToEvent",
      "jumpToEventFromHash",
      "jumpToFinding",
      "jumpToHypothesis",
      "jumpToQuestion",
      "renderEvIdFilterChip",
      "renderVeloHuntSuggest",
    ],
    private: [],
  },
  {
    // Run a CQL hunt on CrowdStrike Next-Gen SIEM (#2666): the card's Run button, the confirm step
    // and following the search job. The rows are imported by the server.
    file: "dashboard-siem-search.js",
    publish: [
      "loadSiemSearch",
      "siemRunButtonHtml",
      "siemBadge",
      "wireSiemRun",
      "falconSearchUrl", // #2685 Open in Falcon
      "falconOpenLinkHtml",
      "falconConsoleOrigins", // #2696 pinned to falconConsole.ts by siemSearchRun.test.ts
    ],
    private: ["siem", "siemCase"],
  },
  {
    // The case's main evidence source line + override, and the copy-ready hunt cards in that
    // source's query language (#2559). VQL cards stay in dashboard-hunts-jumps.js / -playbook.js.
    file: "dashboard-main-source.js",
    publish: [
      "loadMainSource",
      "playbookHuntButton", // #2594 the playbook button's label for the main source
      "renderLanguageHunts",
      "setPlaybookLanguageHunts",
      "playbookLanguageHuntsHtml",
      "wirePlaybookLanguageHunts",
    ],
    private: ["msState", "fleetLangHunts", "pbLangHunts"],
  },
  {
    // Forensic timeline controls. All-initializer: every statement runs at load, so there is no
    // module body. My dispatch rule flagged this as core; the previous commit argues why that flag
    // is over-broad, and this is that argument acted on.
    file: "dashboard-timeline-controls.js",
    initializer: "initTimelineControls",
    // setTimelineSort: the view picker applies a view's declared sort through it (#3811).
    publish: ["initTimelineControls", "setTimelineSort"],
    private: [],
  },
  {
    // "Story so far" rendering + the plain-text brief (#1487, #1493). Split from the cockpit when
    // the shape strip, the missing-stage cards and the brief pushed it past 650 lines. No
    // initializer: nothing here runs at load; renderCockpit calls cockpitStoryHtml at paint time.
    file: "dashboard-cockpit-story.js",
    publish: ["cockpitStoryCopy", "cockpitStoryHtml"],
    private: [],
  },
  {
    // "Now" investigator cockpit. Its 440-line banner read as core only because render() sat at the
    // end of it; the cockpit itself is 187 lines with zero escapes.
    file: "dashboard-cockpit.js",
    initializer: "initCockpit",
    publish: [
      "initCockpit",
      "cockpitAction",
      "cockpitJumpEvent",
      "cockpitOpenTarget",
      "cockpitReadSince",
      "cockpitShowLoading",
      "cockpitStoryFinding",
      "cockpitStoryOpen",
      "cockpitStoryStage",
      "cockpitWorkspace",
      "loadCockpit",
    ],
    private: [],
  },
  {
    // Customer exposure, false-positive markers, learned patterns, source trust. Four features that
    // shared a banner with renderIocs — which is the only reason the 637-line block read as core.
    file: "dashboard-exposure-fp.js",
    initializer: "initExposureFp",
    publish: [
      "initExposureFp",
      "ceAddTarget",
      "ceAutosaveTargets",
      "ceRemoveTarget",
      "fpEventIdSet",
      "fpFindingMarks",
      "fpIocValueSet",
      "loadCustomerExposure",
      "loadFalsePositives",
      "commitFalsePositives",
      "loadLearnedPatterns",
      "loadSourceTrust",
      "renderFalsePositives",
      "runCustomerExposureCheck",
      // #2933: callers in other modules capture the false-positive panel's cancel generation.
      "falsePositiveGen",
    ],
    private: [],
  },
  {
    // MITRE ATT&CK matrix (#1764). DfirMitreMatrix is published by the initializer, as
    // DfirPaletteConfig is, so nothing but the entry point exists before the page calls it.
    file: "dashboard-mitre-matrix.js",
    initializer: "initMitreMatrix",
    publish: ["initMitreMatrix"],
    private: ["mmCatalogue", "mmLast", "mmEntries", "mmExpanded", "mmPopoverId"],
  },
  {
    // Kill chain tactic phase view. Split out of the 1,145-line "Activity Log" banner, which held
    // ten features and two spine functions — it read as core machinery only because of what else
    // shared its banner.
    file: "dashboard-kill-chain.js",
    publish: ["kcSelect", "renderKcDetail", "renderKillChain"],
    private: ["KC_TECHNIQUE_TACTIC", "KC_KEYWORD_TACTIC", "KC_CONTEXT_REFINEMENT"],
  },
  {
    // Background jobs (#225) — the last banner holding feature code. Its one escape, _jobsCache, is
    // read by dashboard-deep-pass.js, which asks runningJob(kind) rather than taking the array:
    // nothing outside should be able to mutate the cache the badge renders from.
    file: "dashboard-jobs.js",
    initializer: "initJobs",
    publish: [
      "initJobs",
      "runningJob",
      "applyHeavyAiJobLock",
      "cancelJob",
      "loadJobs",
      "pollCount",
      // The cancel path's counterpart to pollCount: stopCount only pauses, this forgets the case.
      "retireCount",
      "scheduleJobUiRefresh",
      // dashboard-ai-status.js tells the menu whether a gate still holds the case, so a held job
      // offers Re-run only once nothing does.
      "setJobsGateCleared",
    ],
    // countTimer is NOT here: it lives in the page's state block with the other shared bindings.
    private: ["_jobsCache", "_jobsMenuShape"],
  },
  {
    // The thread index and the open-modal target stay private; dashboard-render.js reads every
    // thread through eachCommentList() rather than the Map, mirroring tagsForTarget().
    file: "dashboard-comments.js",
    publish: [
      "commentChip",
      "loadComments",
      "openCommentModal",
      "closeCommentModal",
      "renderCommentModal",
      "postComment",
      "deleteComment",
      "eachCommentList",
    ],
    private: ["commentsByTarget", "commentTarget"],
  },
  {
    // The unload flush registers in an initializer, not at load: this is a <head> script and the
    // test harness that runs these modules has no window listener API either, so registering on
    // the way down would make the module unloadable rather than merely early.
    file: "dashboard-confidence-control.js",
    initializer: "initConfidenceControl",
    publish: [
      "initConfidenceControl",
      "loadConfidenceControl",
      "saveConfidenceControl",
      "saveFindingOriginFilters",
    ],
    private: ["confSaveTimer", "confPending"],
  },
  {
    // setReportLogo is the operation the page's file picker calls; rmLogo and its size cap never
    // leave the closure, which is what stopped the upload handler owning half this feature.
    file: "dashboard-report-meta.js",
    publish: [
      "fillReportMeta",
      "loadReportMeta",
      "reloadReportMetaIfClean",
      "saveReportMeta",
      "setReportLogo",
    ],
    private: ["rmLogo", "LOGO_MAX_LEN"],
  },
  {
    file: "dashboard-activity-log.js",
    initializer: "initActivityLog",
    publish: ["loadActivityLog", "initActivityLog"],
    private: ["ACTIVITY_CATEGORY_LABELS", "activityFilterValue"],
  },
  {
    // Analyst triage tags. Two escapes crossing in opposite directions: bulk-select WROTE tagTarget
    // (so it gets an operation), and two modules READ tagsByTarget in two different ways (so they
    // get the two questions they ask, not the Map).
    file: "dashboard-tags.js",
    initializer: "initTagModal",
    publish: [
      "initTagModal",
      "addTag",
      "closeTagModal",
      "loadTags",
      "openTagModal",
      "renderTagModal",
      "tagAddBtn",
      "tagChip",
      "tagPills",
      "setBulkTagTarget",
      "eachTagList",
      "tagsForTarget",
      "tagPillTitle",
      "filterTagPills",
    ],
    private: ["tagTarget", "tagsByTarget"],
  },
  {
    // Theme (#53). Its three escapes were read by renderThemeMenu and the menu handlers, which sat
    // on the wrong side of the "Theme picker" banner — that banner is the page's state hub, not a
    // theme feature. Moving the boundary past the menu left this with no escapes.
    file: "dashboard-theme.js",
    initializer: "initTheme",
    publish: ["initTheme", "applyTheme", "storedTheme", "systemTheme", "themeColor", "pageZoom"],
    private: ["DFIR_THEMES", "THEME_GROUP_LABELS", "THEME_GROUP_ORDER", "DFIR_FONTS", "TEXT_SIZE"],
  },
  {
    // Setup-wizard step definitions — pure data, split out when moving the wizard's state home put
    // dashboard-setup-wizard.js over the 800-line budget. Accessors, because published names must
    // be callable.
    file: "dashboard-wizard-steps.js",
    publish: ["wizardOrder", "wizardStepById"],
    private: ["WIZARD_STEPS", "WIZ_ORDER", "WIZARD_BY_ID", "F"],
  },
  {
    // Asset↔IoC graph, split out of the Login Graph banner. Its expand handler came along; the
    // .asset-type-toggle handlers beside it did not — those mutate the Compromised-assets
    // section's state and only call in here afterwards.
    file: "dashboard-asset-graph.js",
    initializer: "initAssetGraph",
    publish: [
      "initAssetGraph",
      "assetEnsureGV",
      "renderAssetGraph",
      "renderAssetList",
      "hasAssetGraph",
      "assetGraphAssets",
      "assetVisibleIocs",
      "assetOverrideMerges",
      "loadAssetGraph",
      "loadAssetOverrides",
      "scheduleAssetGraphReload",
    ],
    private: [
      "assetGV",
      "ASSET_STYLE",
      "assetTypesEnabled",
      "assetIocView",
      "assetGraphData",
      "assetOverridesData",
      "assetGraphTimer",
    ],
  },
  {
    // Login Graph. The banner it shared with the asset↔IoC graph was split first — that graph's
    // helpers are used by the "Compromised assets" section next door. lgEl is published for the
    // same reason: a shared DOM helper, not state.
    file: "dashboard-login-graph.js",
    initializer: "initLoginGraph",
    publish: ["initLoginGraph", "loadLoginGraph", "scheduleLoginGraphReload", "renderLoginGraph", "lgEl"],
    private: ["lgData", "lgTimer", "lgGV", "LG_STYLE"],
  },
  {
    // Unusual Sign-ins (#4386). No initializer: its one click handler is set on each render.
    file: "dashboard-signin-leads.js",
    publish: ["loadSigninLeads", "scheduleSigninLeadsReload"],
    private: [
      "slReport",
      "slCase",
      "slSeq",
      "slTimer",
      "slAdded",
      "slBusy",
      "slRetry",
      "PROVIDER",
      "CHANGING",
    ],
  },
  {
    // Notifications (#58). No initializer. Zero state escapes — it sat off the queue only because
    // the queue was filtered on sharedMachinery, which is an argument about what to publish rather
    // than a blocker. loadCaseList, the one entry, is page machinery below this block and stays.
    file: "dashboard-notifications.js",
    initializer: "initNotifications",
    publish: [
      "initNotifications",
      "loadNotifications",
      "ntfAddChannel",
      "ntfTest",
      "ntfToggle",
      "ntfTypeChanged",
    ],
    private: ["ntfChannels", "NTF_TYPE_LABEL", "NTF_WEBHOOK_PLACEHOLDER", "NTF_TG_TOKEN_PLACEHOLDER"],
  },
  {
    // SIEM audit export (#929). Owns more of its own wiring than the others — its pane delegation
    // and the observer that loads the list when the pane becomes visible both live in the module,
    // so the page spends one line on it rather than sixteen.
    file: "dashboard-audit-export.js",
    initializer: "initAuditExport",
    publish: [
      "initAuditExport",
      "loadAuditExport",
      "axAddDestination",
      "axBackfill",
      "axTest",
      "axToggle",
      "axTypeChanged",
    ],
    private: ["axDestinations", "AX_TYPE_LABEL"],
  },
  {
    // Starred events. No initializer. Reported five escapes until the IOC view state that shared
    // its banner — and belongs to renderIocs, not to starring — moved out to the page's shared state.
    file: "dashboard-starred.js",
    publish: ["deriveStarred", "isSystemPathIoc", "migrateLocalStars", "toggleStar", "unstarAll"],
    private: ["starredKey", "SYSTEM_PATH_RE"],
  },
  {
    // Event-density heatmap. No initializer. Reported 470 lines and zero escapes until the banner
    // it shared with renderTimelineEvents was split — a spine reports no escapes because it
    // declares everything it touches, which is the opposite of what the number usually means.
    file: "dashboard-heatmap.js",
    publish: ["renderTimelineHeatmap", "zoomToTimeWindow"],
    private: ["HM_SEV_ORDER", "HM_MAX_BUCKETS"],
  },
  {
    // Mark-false-positive modal. Two ranges: the feature, and the six controls of its own that sat
    // 3,300 lines away in the page's wiring block, which is where its one escape was read.
    file: "dashboard-false-positive.js",
    initializer: "initFalsePositiveModal",
    publish: [
      "initFalsePositiveModal",
      "openFalsePositiveModal",
      "closeFalsePositiveModal",
      "renderFpCandidates",
    ],
    private: ["fpTarget"],
  },
  {
    // #3233: the false-positive cascade preview overlay — what a mark changes, before it is saved.
    // Used by the mark modal, the anomaly-spike suppression and the recurring-pattern bulk mark.
    // No initializer: the overlay binds its buttons on first use.
    file: "dashboard-fp-preview.js",
    publish: ["fpPreviewConfirm", "fpPreviewRender", "fpPreviewCancel"],
    private: ["pending", "bound"],
  },
  {
    // Bulk finding operations + hunt-query builders. No initializer: nothing here runs at load.
    // Reported eight escapes for most of #415 and had none — five were const arrow helpers the
    // inventory miscounted, three belonged to other owners.
    file: "dashboard-bulk-findings.js",
    publish: [
      "baseName",
      "bulkCopyIocs",
      "bulkExcludeIocs",
      "bulkAssignSelectedFindings",
      "bulkMarkFindingsFalsePositive",
      "bulkSetFindingsStatus",
      "bulkStatusChosen",
      "bulkTagFindings",
      "cleanWinPath",
      "clearFindingSelection",
      "explainChip",
      "hasAny",
      "huntChip",
      "huntContextFor",
      "huntKql",
      "huntSigma",
      "huntSpl",
      "huntVql",
      "huntVqlNotebook",
      "pushUniq",
      "showToast",
      "updateFindingBulkBar",
    ],
    private: [],
  },
  {
    // Analyst notebook. Its one escape was a cross-module read from dashboard-hypotheses.js, which
    // reached into notebookEntries to build the notebook→hypothesis bridge from the far side.
    file: "dashboard-notebook.js",
    initializer: "initNotebook",
    publish: ["initNotebook", "loadNotebook", "loadNbAiToggle", "nbDelete", "nbStartEdit", "notebookEntry"],
    private: ["notebookEntries", "notebookCaseId"],
  },
  {
    // Collapsible + reorderable sections. Reported blocked on a `sections` escape for most of #415
    // and never was: it is a const-declared arrow function, and the inventory keyed on the keyword.
    file: "dashboard-collapsible.js",
    initializer: "initCollapsible",
    publish: ["initCollapsible", "setupCollapsible", "setupReorder"],
    private: ["COLLAPSE_KEY"],
  },
  {
    // IOC provenance, corroboration and risk. No initializer: its controls stayed where they are
    // (the page's delegated click block, and the risk <select> in dashboard-search-scope.js) and
    // hand their values over — the plumbing is theirs, the state is this feature's.
    file: "dashboard-ioc-provenance.js",
    initializer: "initIocProvenance",
    publish: [
      "initIocProvenance",
      "iocCorroborationCount",
      "applyIocProvenanceFilters",
      "iocProvenanceFiltersActive",
      "iocChainFor",
      "setIocProvenanceFilter",
      "setRiskIocsFilter",
      "riskIocsFilterValue",
      "iocProvenanceFilterValue",
      "loadIocSources",
      "scheduleIocSourcesReload",
      "loadIocProvenance",
      "scheduleIocProvenanceReload",
      "loadIocProvenanceChains",
      "scheduleIocProvenanceChainReload",
      "flushDeferredIocProvenanceReloads",
      "loadIocRisk",
      "scheduleIocRiskReload",
      "iocProvenanceOf",
      "iocClientReportedChip",
      "iocProvenanceBadge",
      "iocRiskRankOf",
      "iocRoleOf",
      "iocRiskBadge",
      "iocCorroBadge",
      "iocChainChip",
      "openIocChainPanel",
      "findingEvidenceDetails",
      "citeEvents",
    ],
    private: [
      "iocSourcesById",
      "iocProvenanceFilter",
      "riskIocsFilter",
      "iocProvenanceChains",
      "iocProvenance",
      "iocRisk",
    ],
  },
  {
    // Attack Phases. Reunited with its own renderPhases first — 230 lines of IOC provenance code
    // shared its banner and had split the feature in two. That split banner took the block from
    // five state escapes to one, and the one crosses as hasPhases().
    file: "dashboard-attack-phases.js",
    initializer: "initAttackPhases",
    publish: ["initAttackPhases", "loadPhases", "schedulePhasesReload", "renderPhases", "hasPhases"],
    private: ["phasesData", "phOpen", "phasesTimer"],
  },
  {
    // Second LLM opinion (#116). Two sources: the section, and the button + panel handler that
    // dashboard-search-scope.js had been carrying since an earlier extraction swept them in. The
    // capability flags cross as a setter (the /health poller writes them) and a predicate.
    file: "dashboard-second-opinion.js",
    initializer: "initSecondOpinion",
    publish: [
      "initSecondOpinion",
      "setSecondOpinionCapabilities",
      "isFpAiConfigured",
      "loadSecondOpinion",
      "scheduleSecondOpinionReload", // #1590 — the state push refreshes the "no longer applies" list
      "renderSecondOpinion",
      "runSecondOpinion",
      "applySecondOpinionDelta",
      "applyAllSecondOpinion",
      "rerunSecondOpinionReferee",
    ],
    private: [
      "soCollapsed",
      "SO_COLLAPSE_KEY",
      "lastSecondOpinionRec",
      "secondOpinionEnabled",
      "fpAiConfigured",
    ],
  },
  {
    // Screenshot OCR full-text search. All-initializer: it was a self-calling IIFE, so it only ever
    // ran at load. Publishes nothing else — nothing outside it calls in.
    file: "dashboard-ocr-search.js",
    initializer: "initOcrSearch",
    publish: ["initOcrSearch"],
    private: [],
  },
  {
    // Evidence Chain graph. Two ranges: the feature, and the six load-time statements that were its
    // own controls sitting 4,000 lines away in the page's wiring block. The boundary is exact — the
    // next statement belongs to report metadata.
    file: "dashboard-evidence-graph.js",
    initializer: "initEvidenceGraph",
    publish: [
      "initEvidenceGraph",
      "loadEvidenceGraph",
      "scheduleEvidenceGraphReload",
      "hasEvidenceGraph",
      "lateralPathGroups",
      // Pure "Hosts that share a binary or account" renderer (#3085): published so escaping is testable.
      "sharedHostLinksHtml",
      // Pure LOLBIN-chains selection (#2113): published so the filter order is testable headless.
      "evSelectGraph",
      "evLolbinSubset",
    ],
    private: [
      "evGraphData",
      "evTypesEnabled",
      "evMinSev",
      "evColorMode",
      "evGV",
      "evPathsData",
      "evPathsShowDismissed",
    ],
  },
  {
    // The "Watson" badge, Undo and synthesis notes on items Watson wrote, and the "Wrote:" link jump.
    // dashboard-watson.js hands it the applied proposals (watsonMarksSet); the findings, next-steps,
    // timeline-row and report-details renderers each call watsonMarkHtml / watsonMarkReportSlots once.
    file: "dashboard-watson-marks.js",
    publish: [
      "watsonMarksSet",
      "watsonMarkHtml",
      "watsonUndoTarget",
      "watsonMarkReportSlots",
      "watsonJump",
      "watsonSectionRefused",
      // Citation [n] clicks in the panel, which sits outside <main> (#3137).
      "watsonCitationClick",
    ],
    private: [
      "SECTION",
      "KIND_OF",
      "WATSON_MARKER",
      "REPORT_FIELDS",
      "applied",
      "signature",
      "lastReportMeta",
      "FLASH_MS",
      "EVENT_MISSING",
    ],
  },
  {
    // Watson's CrowdStrike Next-Gen SIEM search card (#2666).
    file: "dashboard-watson-cs.js",
    publish: ["watsonCsCardHtml"],
    private: [],
  },
  {
    // Watson panel's "Mirrored to Telegram" list with its Off button (#2647).
    file: "dashboard-watson-mirror.js",
    publish: [
      "watsonMirrorListHtml",
      "watsonMirrorRefresh",
      "watsonMirrorOff",
      "watsonMirrorReset",
      "watsonPooled",
    ],
    private: ["wMirrors", "wMirrorSeq", "currentCase", "api", "OFF_TIP"],
  },
  {
    // Watson's Velociraptor launch card, "connected" chip, Auto listing and the uncertain-launch answer.
    file: "dashboard-watson-velo.js",
    publish: [
      "watsonVeloCardHtml",
      "watsonVeloAutoListHtml",
      "watsonVeloResolve",
      "watsonVeloChipSync",
      "watsonVeloRiskArm",
      "watsonVeloRiskCancel",
      "watsonVeloApplyRisk",
      "watsonCaseReset",
    ],
    private: [
      "AUTO_HEADS",
      "UNCERTAIN",
      "NO_UNDO",
      "NO_IDS",
      "STALLED",
      "hasIds",
      "num",
      "rowsText",
      "where",
      "btn",
      "currentCase",
      "wVeloConnected",
      "RISK_TAIL",
      "wRiskArmed",
      "wRiskSending",
      "isRisky",
      "riskReasons",
      "rerender",
    ],
  },
  {
    // Watson's proposal cards, the "Wrote:" line and the paused-reactions banner. Pure builders.
    file: "dashboard-watson-cards.js",
    publish: ["watsonCardHtml", "watsonWroteHtml", "watsonPausedHtml", "watsonApplyLabel", "watsonApplyNoun"],
    private: [
      "HELD_SHOWN",
      "FIELD_LABEL",
      "PAUSED",
      "TITLE",
      "BODY",
      "btn",
      "APPLY",
      "applyLabel",
      "applyNoun",
      "HOST_SAFE",
    ],
  },
  {
    // Watson's question-change highlight: which question updates Watson applied on its own are still
    // unseen (per case, in this browser), and the card body that marks what changed.
    file: "dashboard-watson-qchange.js",
    publish: ["watsonQChangeSync", "watsonQChangeIsNew", "watsonQChangeSeen", "watsonQChangeBody"],
    private: ["AUTO_ACTOR", "KEY_PREFIX", "KEEP", "memory", "caseId", "watched", "norm", "mark"],
  },
  {
    // Watson's markup builders, split from dashboard-watson.js to keep both under 400 lines. Pure:
    // no state, no initializer; dashboard-watson.js calls the builders (and watsonCaseIsEmpty) by name.
    file: "dashboard-watson-view.js",
    publish: [
      "watsonTurnHtml",
      "watsonBoardHtml",
      "watsonEarlierButtonHtml",
      "watsonPanelHtml",
      "watsonCaseIsEmpty",
      "watsonComposerKey",
      "watsonInsertNewline",
    ],
    private: ["QSTATUS", "btn"],
  },
  {
    // Watson's Approve / Auto switch. dashboard-watson.js calls watsonModeSync on every render and routes
    // the "setMode" verb to watsonModeSwitch; the mode itself is private here. No initializer.
    file: "dashboard-watson-mode.js",
    publish: ["watsonModeSync", "watsonModeSwitch", "watsonChainSet", "watsonChainStop"],
    private: [
      "AUTO_CONFIRM",
      "MODES",
      "LABEL",
      "TIP",
      "wMode",
      "CHAIN_DEFAULT",
      "CHAIN_MAX",
      "wChain",
      "chainOf",
    ],
  },
  {
    // The Watson panel width (drag handle, saved per browser) and the full-screen board's Next steps
    // column, and the board's status / priority filter chips. initDataAct calls initWatsonLayout once at load.
    file: "dashboard-watson-layout.js",
    publish: [
      "watsonSetWidth",
      "watsonNextStepsHtml",
      "initWatsonLayout",
      "watsonJumpSync",
      "watsonJumpEnd",
      "watsonSetInputHeight",
      "watsonBoardFilterBar",
      "watsonBoardFiltered",
      "watsonBoardCountText",
      "watsonSetBoardFilter",
      "watsonSyncTop",
      "watsonSyncChrome",
      "watsonWatchHeader",
      "watsonCopyQuery",
    ],
    private: [
      "WIDTH_KEY",
      "SEC_KEY",
      "DEFAULT_WIDTH",
      "MIN_WIDTH",
      "MAX_SHARE",
      "KEY_STEP",
      "store",
      "maxWidth",
      "currentWidth",
      "onHandle",
      "each",
      "FILTER_KEY",
      "FILTERS",
      "knownValue",
      "itemValue",
      "filterValue",
      "lastState",
      "JUMP_SLACK",
      "atEnd",
      "INPUT_KEY",
      "INPUT_MIN",
      "INPUT_MAX_SHARE",
      "inputs",
      "onGrip",
    ],
  },
  {
    // Watson's status pill, the bar above the message box and the rail dot. dashboard-watson-run.js
    // calls watsonStatusSync on every render. "Show card" runs through data-act.
    file: "dashboard-watson-status.js",
    publish: [
      "watsonStatusOf",
      "watsonStatusSync",
      "watsonStatusShow",
      "watsonEmptyCaseHtml",
      "watsonBestPractice",
      "watsonModelFoot",
    ],
    private: [
      "LABEL",
      "pending",
      "watching",
      "nameOf",
      "btn",
      "EMPTY_TEXT",
      "BUNDLE_ID",
      "NAME_MAX",
      "footModel",
      "lastMode",
      "AUTO_DONE",
    ],
  },
  {
    // Watson's running state: the working line, the stop icon, the stop call and the per-send idempotency
    // key. dashboard-watson.js calls them by name. No initializer.
    file: "dashboard-watson-run.js",
    publish: [
      "watsonWorkingHtml",
      "watsonStopSync",
      "watsonStop",
      "watsonSendKey",
      "watsonSendSettled",
      "watsonNoCaseHtml",
      "watsonSendHeaders",
      "watsonStopReset",
    ],
    private: ["REFETCH_MS", "wPendingKey", "wStopping", "wPoll", "pollSync", "KEY_BYTES"],
  },
  {
    // Two Settings warnings for Watson (lookups without a cost or token limit; provider without model or
    // key). dashboard-env-settings.js calls watsonLimitWarnRefresh once the saved values are loaded; the
    // script wires its own input listeners on that first call. No initializer.
    file: "dashboard-watson-limit-warn.js",
    publish: ["watsonLimitWarnRefresh"],
    private: ["ID", "LIMIT_TEXT", "PROVIDER_TEXT", "NO_KEY", "LOCAL_HOST", "SAVED", "wired"],
  },
  {
    // Watson chat panel (rail, open, full). initWatson() is called from initDataAct (the inline script has no
    // spare line), so the manifest names no initializer. watsonAct is the one data-act entry.
    file: "dashboard-watson.js",
    publish: [
      "initWatson",
      "renderWatson",
      "toggleWatsonPanel",
      "setWatsonPanelState",
      "loadWatson",
      "watsonAct",
      "watsonActionLive",
    ],
    private: [
      "wChat",
      "wQuestions",
      "wEarlier",
      "wMore",
      "wCase",
      "wLoaded",
      "wSeq",
      "wGen",
      "wSeen",
      "wNotice",
      "wCardErr",
      "wEmpty",
      "wNoAi",
      "wState",
      "wBusy",
    ],
  },
  {
    // Last-import change tracking. All three escapes were READS from the page's two renderers, so
    // what crosses the boundary is a question — isNewEvent / isNewIoc — not the key sets. No
    // initializer: nothing here runs at load, and loadImportMeta() is already in the refresh fan-out.
    file: "dashboard-import-changes.js",
    publish: [
      "loadImportMeta",
      "loadDropStatus",
      "fetchRawToolExts",
      "askRunToolsOnImport",
      "propagateFalsePositive",
      "paintIocImportMeta",
      "isNewEvent",
      "isNewIoc",
    ],
    private: ["newEventKeys", "newIocKeys", "evKey", "evNorm"],
  },
  {
    // #3486: the held hunt-result files banner (#2746), moved out of dashboard-import-changes.js
    // with its single-flight re-poll. No initializer: loadDropStatus() asks for the list, and the
    // import-changes case reset retires it through resetDropHeld().
    file: "dashboard-drop-held.js",
    publish: ["loadDropHeld", "resetDropHeld"],
    private: ["heldSeq", "heldTimer", "heldBusySeq"],
  },
  {
    // #4334: the review of a large drop. No initializer: loadDropStatus() asks for it, and the
    // import-changes case reset retires it through resetDropReview().
    file: "dashboard-drop-review.js",
    publish: ["loadDropReview", "resetDropReview"],
    private: ["reviewCase", "reviewSeq"],
  },
  {
    // Presidio approval panel. Its escape was written from three places outside the section, each
    // open-coding the same assign-then-render pair. setPresidioPending() is that pair, owned here,
    // so a caller can no longer update the findings and forget the badge.
    // The anonymization block's six bindings and four loaders came home in #415: they were read
    // only here while the page held the declarations.
    file: "dashboard-presidio.js",
    initializer: "initPresidio",
    publish: [
      "initPresidio",
      "loadPresidioPending",
      "renderPresidioPending",
      "setPresidioPending",
      "suppressAllPresidioPending",
      // #1782: the one predicate and wording every AI button uses for a Presidio hold.
      "presidioHold",
      "presidioHoldText",
      "addCustomEntity",
      "openAnonModal",
      "saveAnon",
      "setAi",
      "loadAnonEntities",
      "loadAnonToggle",
      "renderAnonToggle",
      "renderAutoEntities",
      // #1839: the stale-save rebase, published so its merge rules are unit-tested directly.
      "rebaseAnonCustom",
      // #2933: callers in other modules capture the pending list's cancel generation.
      "presidioPendingGen",
    ],
    private: [
      "presidioPending",
      "ANON_CATEGORIES",
      "ANON_ENTITY_CATEGORIES",
      "anonAuto",
      "anonControl",
      "anonCustom",
      "anonCustomBase",
      "anonCustomVersion",
      "anonCustomCase",
      "anonSuppressed",
    ],
  },
  {
    // Hypotheses (#140). Its one escape was a WRITE from dashboard-data-act.js, which assigned
    // pendingHuntHypothesis = null directly. The owner exports clearPendingHuntHypothesis() and the
    // caller asks for it, so the binding can stay private here.
    file: "dashboard-hypotheses.js",
    initializer: "initHypotheses",
    publish: [
      "initHypotheses",
      "loadHypotheses",
      "hypPatch",
      "linkNextHuntToHypothesis",
      "consumePendingHuntHypothesis",
      "clearPendingHuntHypothesis",
      "clearHypothesesPanel",
      "hypDelete",
      "hypApplyReview",
      "hypExcludeStart",
      "hypExcludeCancel",
      "hypExcludeConfirm",
      "hypRestoreEvidence",
      "hypAcknowledgeReview",
      "hypToggleAlternative",
      "promoteToHypothesis",
    ],
    private: ["pendingHuntHypothesis"],
  },
  {
    // Inline IOC quick-actions. The audit mark is published, not private: it is the protocol between
    // this module (which writes it at the head of every audit comment) and render() in the page
    // (which reads it to pull those comments into the Investigation Log). It is published as an
    // accessor because the published surface is callables — and because a reader that must survive
    // this module being absent can then guard on `typeof`.
    file: "dashboard-ioc-quick-actions.js",
    initializer: "initIocQuickActions",
    publish: ["initIocQuickActions", "qaAudit", "qaLinkify", "qaResolveIocId", "qaAuditMark"],
    private: ["qaCur", "qaTrayEl", "qaCaseId", "QA_MATCHERS", "QA_FILE_EXT", "QA_AUDIT_MARK"],
  },
  {
    // Vim-style keyboard navigation. Four of the fifteen load-time statements under its banner were
    // its own — including #miValue's Escape handler, which reads as part of the manual-IOC form
    // until you notice it clears the one-shot recording whether the keyboard opened that form.
    file: "dashboard-keyboard-nav.js",
    initializer: "initKeyboardNav",
    publish: ["initKeyboardNav", "kbdShortcutsEnabled", "setKbdShortcutsEnabled", "kbdOpenHelp"],
    private: ["KBD_SHORTCUTS_KEY", "focusedEventId", "_kbdIocFormAutoOpened", "kbdScope", "focusedFinding"],
  },
  {
    // CP_MARK moved here from the inline block: declared under a keyboard-navigation banner and
    // read only here.
    file: "dashboard-collection-plan.js",
    publish: ["fetchCollectionResults", "renderCollectionPlan"],
    private: ["CP_MARK"],
  },
  {
    // Possible Entry Points (KEV) panel (#3598): renders the server's derived rows and keeps the
    // event-id index the timeline details read for the per-event note; #3601 adds the per-event KEV
    // matches (the "on CISA KEV" note and row badge), bound to the case they were fetched for.
    file: "dashboard-kev-entry-points.js",
    publish: [
      "renderKevEntryPoints",
      "kevEntryNoteHtml",
      "kevEntryAddTask",
      "kevMatchNoteHtml",
      "kevMatchBadgeHtml",
    ],
    private: ["lastSignature", "requestGen", "byEvent", "kevByEvent", "indexedCase"],
  },
  {
    // Host scope & clearance. Owns two pieces of view state (the loaded ledger and the status
    // filter), which is why it is an IIFE rather than bare declarations: a top-level `let` here
    // would join the shared global lexical environment. All five published names are plain
    // functions available at load. The case-connect loader calls loadHostScope(caseId) like every
    // other panel; initHostScope (#3480) only registers the case-load-stopped listener, so a page's
    // first case load stopped before this panel's turn still clears "Loading scope…".
    file: "dashboard-host-scope.js",
    publish: [
      "renderHostScope",
      "loadHostScope",
      "decideHostScope",
      "setHostScopeFilter",
      "repaintHostScope",
      "initHostScope",
    ],
    private: ["hostScopeLedger", "hostScopeFilter", "STATUS_LABEL", "STATUS_ORDER", "PRESENCE_LABEL"],
    initializer: "initHostScope",
  },
  {
    // Containment per host and per account (#3230), a block inside Scope & Clearance. Owns the
    // painted summary and a paint-generation token, hence the IIFE. No initializer: the summary rides
    // on the host-scope ledger and loadHostScope() hands it to paintContainment().
    file: "dashboard-containment.js",
    publish: ["renderContainment", "paintContainment", "recordContainment"],
    private: ["summary", "summaryCase", "paintSeq", "STATE_LABEL", "PROOF_LABEL"],
  },
  {
    // Collection generation diff (#1128) — a genuine top-level section (not a mini-panel) over
    // #1108's own collection-generation ledger. One piece of view state (the loaded cohorts) plus
    // a load-generation token, the same reason dashboard-host-scope.js is an IIFE. No initializer:
    // every expand/collapse is a plain <details> element, so there is no delegated listener to
    // bind — the case-connect loader calling loadCollectionGenerationDiff(caseId) is the whole
    // entry point.
    file: "dashboard-collection-generation-diff.js",
    // #1132 extends this SAME panel with a second, independent mobile-app-presence section
    // (rather than a new top-level dashboard section) — see its own file header comment.
    publish: [
      "renderCollectionGenerationDiff",
      "loadCollectionGenerationDiff",
      "openRecordForm",
      "closeRecordForm",
      "submitRecordForm",
    ],
    private: [
      "pCohorts",
      "pTruncatedCohorts",
      "pStatus",
      "pLoadSeq",
      "mCohorts",
      "mTruncatedCohorts",
      "mStatus",
      "mLoadSeq",
      "mCandidates",
      "mFormOpen",
      "mCandidateSeq",
      "mCandidatesCaseId",
      "DIRECTION_LABEL",
      "EXCLUSION_LABEL",
    ],
  },
  {
    // Analyst-attested evidence-class coverage (#1111). Owns two pieces of view state (the loaded
    // attestations and the load-generation token), the same reason dashboard-host-scope.js is an
    // IIFE. A compact mini-panel LIVING INSIDE the Hypotheses section rather than its own
    // top-level one — loadHypotheses() (dashboard-hypotheses.js) calls loadEvidenceAttestations()
    // directly, so there is no separate case-connect entry point to register.
    file: "dashboard-evidence-attestation.js",
    publish: [
      "renderEvidenceAttestations",
      "loadEvidenceAttestations",
      "attestEvidenceClass",
      "revokeEvidenceClass",
    ],
    private: ["attestations", "loadSeq", "loadCase", "EVIDENCE_CLASSES", "CLASS_LABEL"],
  },
  {
    // Cross-case IOC pivot (#679). One piece of view state (the last fetched list), so it is an
    // IIFE for the same reason dashboard-host-duplicates.js is. No initializer: the panel binds no
    // listeners of its own — every link in it is a plain anchor — so the case-connect loader
    // calling loadRelatedCases(caseId) is the whole entry point.
    file: "dashboard-related-cases.js",
    publish: ["loadRelatedCases", "renderRelatedCases", "setCrossCaseCapability"], // #1770
    private: ["relatedCases", "relatedCasesFor", "crossCaseEnabled"],
  },
  {
    // The live-snapshot choice on an AI-suggested hunt (#809): a pure "does this VQL read live
    // state" reader, the checkbox markup, and the reader that turns it into the deploy ctx. No
    // state, no initializer — the hunt-suggestion and playbook renderers call it at paint time.
    file: "dashboard-hunt-snapshot.js",
    publish: ["vqlReadsLiveState", "huntSnapshotToggleHtml", "huntSnapshotCtx"],
    private: ["LIVE_STATE_PLUGINS"],
  },
  {
    // The "Ran it" control on every hunt card (#3222): Found something / Found nothing / Could not
    // run, posted to the hunt-outcome ledger. One cached view of the case's reported runs (filled by
    // the Hunting Profile on each load), no initializer — the card renderers call it at paint time.
    file: "dashboard-hunt-report.js",
    publish: [
      "huntQueryFingerprint",
      "huntReportHtml",
      "wireHuntReport",
      "setHuntReportLedger",
      "huntVqlCardMeta",
      "huntPivotLanguage",
      "wirePivotHuntReport",
    ],
    private: ["OUTCOMES", "WORDS", "ledgerCase", "ledger", "PIVOT_LANGUAGES"],
  },
  {
    // Near-duplicate host review — the pre-synthesis merge gate's UI surface. One piece of view
    // state (the pending pairs), so it is an IIFE for the same reason dashboard-host-scope.js is.
    // initHostDuplicates exists only to bind the header badge's click-to-scroll handler: the panel
    // body itself binds its delegated listener lazily, from paint(), the same as dashboard-host-scope.js
    // does — but the badge lives outside #hostDuplicatesBody, so nothing else would ever wire it.
    file: "dashboard-host-duplicates.js",
    initializer: "initHostDuplicates",
    // revealHostDuplicates is published for the cockpit's blocker card (target panel
    // "host-duplicates"), which lives in js/dashboard-cockpit.js and calls it by bare name.
    // #2828: hostMergeHold / hostMergeHoldText are the one predicate and wording every AI button
    // uses for the duplicate-host gate's 409, as presidioHold / presidioHoldText are for Presidio's.
    publish: [
      "loadHostDuplicates",
      "hostMergeHold",
      "hostMergeHoldText",
      "renderHostDuplicates",
      "initHostDuplicates",
      "revealHostDuplicates",
    ],
    private: ["pending"],
  },
  {
    // The canvas chart. Like dashboard-tickets.js, all of its load-time work is DOM wiring —
    // eleven listeners on the canvas and toolbar plus a ResizeObserver — so it is wrapped in
    // initSwimlane() and the page calls it where the old IIFE sat. Unlike tickets the initializer
    // publishes nothing, so there is no postInitPublish list: all six names appear at load.
    //
    // swLocateInTable is NOT here on purpose. Its name says swimlane, its body scrolls a row in
    // #forensicTimeline, and both callers are inside jumpToEvent, which stayed in the page.
    file: "dashboard-swimlane.js",
    publish: [
      "loadSwimlane",
      "scheduleSwimlaneReload",
      "swRenderCanvas",
      "swSelToolbar",
      "swReflectSelection",
      "initSwimlane",
    ],
    private: [
      "SW_LANE_H",
      "SW_AXIS_H",
      "SW_DOT_R",
      "SW_SEV_TOKEN",
      "SW_LABEL_TOKEN",
      "SW_AXIS_LABEL",
      "swLanes",
      "swDataMinMs",
      "swDataMaxMs",
      "swViewStartMs",
      "swViewEndMs",
      "swDrag",
      "swDragMoved",
      "swDragStartX",
      "swDragViewStart",
      "swHoverEvId",
      "swSelEvId",
      "swTimer",
      "swRubber",
      "swTimeBrush",
      "swCanvas",
      "swTooltip",
      "swWiredCanvas",
      "swGlobalsWired",
    ],
    // The thirteen private FUNCTIONS (swFitView, swUpdateSubtitle, swZoomRatio, swTsToX, swXToTs,
    // swRenderLabels, swHitTest, swShowDetail, swUpdateZoomLabel, swSelectionChanged,
    // swFinishRubber, swScopeToView, swExportPng) are deliberately not on that list: it exists to
    // catch a binding that is assigned but never declared, and a function declaration cannot
    // become an implicit global. That they stay off `window` is already asserted by the
    // exact-globals check.
    initializer: "initSwimlane",
  },
];

/**
 * The names a loaded module put on the global object, ignoring the sandbox's own furniture.
 *
 * The vm context is seeded with `window`/`globalThis`, the host globals the loader borrows live
 * (Date, btoa, atob, console — see dashboardModule.ts) and whatever `extraGlobals` the caller
 * supplied. None of those are the module's doing.
 */
const SANDBOX_FURNITURE = new Set(["window", "globalThis", "Date", "btoa", "atob", "console"]);
const globalsOf = (api: Record<string, unknown>, seeded: string[] = []): string[] =>
  globalNamesOf(api).filter((k) => !SANDBOX_FURNITURE.has(k) && !seeded.includes(k));

export { SANDBOX_FURNITURE, globalsOf };

export const read = (f: string) => readFile(new URL(`../../../public/js/${f}`, import.meta.url), "utf8");
export const scripts = dashboardScripts();

/**
 * THE CENSUS SEAM: names the module binds that the inline script binds too.
 *
 * A named function rather than two lines inlined into the assertion, because the two lines are the
 * thing that has now been wrong twice and neither wrongness was reachable from a test. Its own
 * contract lives in the `describe` at the bottom of this file — synthetic module and inline sources
 * carrying the exact mutations that got through, so the seam is exercised and not just its helper.
 */
/**
 * Names a module declares that are ALSO still declared at the top level of the inline script.
 *
 * The question is "did the feature move as a unit, or is a copy of one of its declarations still
 * sitting in the page" — and the page's answer is only meaningful at its TOP level. That is what a
 * later script can see, what can shadow or be shadowed, and what "left behind" can mean.
 *
 * IT USED TO COMPARE BOTH SIDES AT ANY DEPTH, and that produced three false positives in one
 * session, each costing a rename that the code did not want: `tick` → `mcpTick`, `wire` →
 * `wireToolRules`, `poll` → `pollHuntResults`. The fourth would have been renaming `const v = (elId,
 * val) => …`, a two-character local, because three unrelated functions elsewhere in the page happen
 * to name a local `v` too. A nested local in the page is invisible to the module and cannot be a
 * leftover of anything; flagging it taught the reader to rename around the gate rather than to look.
 *
 * The module side stays at any depth on purpose: the module is the thing under test, and a
 * declaration anywhere in it that matches a page global is worth knowing about.
 */
const duplicateBindings = (
  moduleName: string,
  moduleSrc: string,
  inlineScripts: DashboardScript[],
): string[] => {
  const declared = functionBindingsOf(scriptFromSource(moduleName, moduleSrc)).map((b) => b.name);
  return inlineScripts.flatMap((s) => {
    const pageTopLevel = new Set(topLevelBindings(s).map((b) => b.name));
    return functionBindingsOf(s)
      .filter((b) => declared.includes(b.name) && pageTopLevel.has(b.name))
      .map((b) => `${s.name}:${b.line} ${b.name}`);
  });
};

export { duplicateBindings };

/**
 * The dashboard-*.js modules the page loads that are NOT tier-3 features.
 *
 * Exists so that "every module the page loads is classified" can be a real check. FEATURES alone
 * cannot be the source of truth for what shipped: review deleted a row, added a genuine defect to
 * that module, and the suite went green — the feature was simply not examined by anything. Listing
 * the non-features explicitly means a new dashboard-*.js tag fails until someone decides which it
 * is, rather than being skipped in silence.
 *
 * Nine pure helpers (#415 tier 1), four state owners (tier 2), the tagger and KEV panels — which
 * are tier 3 but hold no state, so they have no private-binding contract to assert — and the no-op
 * facade, which is tier 1 infrastructure.
 */
export const NON_FEATURES = new Set([
  "dashboard-state.js",
  "dashboard-case-gone.js", // pure helper: has the analyst left the case a request was sent for
  "dashboard-busy-button.js", // publishes DfirBusy: holds a dialog button while its request runs (busyButton.test.ts)
  "dashboard-case-drafts.js", // publishes DfirCaseDrafts: the case load's one call for typed text (caseSwitchDrafts.test.ts)
  "dashboard-velo-case.js", // pure helper: the connected case, and whether a bundle may run
  "dashboard-velo-coverage.js", // pure helper: a hunt card's accounting + in-flight lines, holds nothing
  "dashboard-velo-labels.js", // pure helper: the run form's label picker over the cached fleet, holds nothing
  "dashboard-ai-agent-hits.js", // pure helper: the AI Agent findings table's filters and shortened cells (#2911)
  "dashboard-velo-clients.js", // pure helper: the client lists' "list was cut" notice + the AI Agent picker's rows (#2887)
  "dashboard-velo-hunt-cancel.js", // pure helper: a hunt card's Cancel button + dialog, state on the overlay's dataset
  "dashboard-velo-collect.js", // pure helper: the Fleet Collection panel's run list + run form over the cached bundles; holds only the label-refresh token (#2970)
  "dashboard-velo-os.js", // pure helper: a bundle's OS label and the artifact-name OS rule (#3336), holds nothing
  "dashboard-offline-collection.js", // offline collection import (#3336): password dialog + parked-zip banner, holds nothing
  "dashboard-velo-collector.js", // a bundle card's Create collector form (#3336); holds only its build-status poll timers and per-form open tokens (#3376)
  "dashboard-velo-manual.js", // a bundle card's Copy as VQL form (no server needed); holds only per-form open tokens
  "dashboard-anon-patterns.js", // helper for the Anonymization panel's custom list (#2946): pattern entries + match tags
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-text.js",
  "dashboard-glyphs.js",
  "dashboard-filters.js",
  "dashboard-ioc.js",
  "dashboard-values.js",
  "dashboard-fragments.js",
  "dashboard-attack-path.js", // pure helper: the Attack Path panel's steps, hop line and swimlanes, holds nothing
  "dashboard-scope.js",
  "dashboard-selection.js",
  "dashboard-facets.js",
  "dashboard-timeline-view.js",
  "dashboard-timeline-search.js", // pure loader: re-asks /state for the search term (#928), owns no panel
  "dashboard-tagger.js",
  "dashboard-tagger-updates.js", // Content tagger → built-in rule updates (#2344): calls /tagger/rules/updates, holds only its review
  "dashboard-panel-defer.js", // Hidden sections load on reveal (#2854): one DfirPanelDefer namespace, owns no panel
  "dashboard-presidio-badge.js", // #3513: pure painter for the header ⚠ Presidio badge; one DfirPresidioBadge namespace
  "dashboard-anon-rebase.js", // #3526: pure stale-save rebase for the Anonymization custom list; one DfirAnonRebase namespace
  "dashboard-load-error.js", // #3502: the shared panel load-error line + read; one DfirLoadError namespace
  "dashboard-background-load.js", // #3626: the header "Loading in background" chip; one DfirBackgroundLoad namespace, holds its show/probe timers
  "dashboard-evidence-graph-load.js", // #3642: the Evidence Chain graph + lateral paths reads and their load-error lines; one DfirEvGraphRead namespace, holds only read state
  "dashboard-background-reads.js", // #3620: dfirBackgroundRead — automatic reads share the page's background lanes; owns no panel
  "dashboard-velo-bundles-read.js", // #3512: the Velociraptor bundle read + its load-error line; holds only the read sequence
  "dashboard-playbook-load-error.js", // #3494: the Playbook load-error line + read; one DfirPlaybookLoadError namespace
  "dashboard-detection-rules.js", // Content tagger → Detection rules box (#2389): calls /sigma/status, holds the two summary lines
  "dashboard-rule-pack.js", // Content tagger → Rule pack (#2349): calls /tagger/pack routes, holds only the open review
  "dashboard-kev.js",
  "dashboard-sigma-rules.js", // Settings → Sigma rules (#2204): reads the DOM, calls /sigma routes, holds no state
  "dashboard-sigma-coverage.js", // Hunt Workbench → Sigma coverage (#2217): reads the DOM, calls one route, holds no state
  "dashboard-sigma-dryrun.js", // Sigma paste card → Dry-run on this case (#2211): called by the card, calls one route, holds no state
  "dashboard-hunt-cql.js", // pure helper: the hunt modal's CrowdStrike CQL card (#2558), holds nothing
  "dashboard-hunt-quote.js", // pure helper: per-language string quoting for the hunt builders (#2572), holds nothing
  "dashboard-facade.js",
  "dashboard-wizard-server-set.js", // the wizard's save into the default server set: calls routes, holds no state
]);
