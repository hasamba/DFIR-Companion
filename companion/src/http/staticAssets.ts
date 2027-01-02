import type { Express } from "express";
import { loadVersionedAsset } from "./assetVersions.js";
import { sendMaybeGzipped } from "./compressibleResponse.js";

/**
 * Whitelisted static client assets: vendored libraries (Leaflet for the Geographic map, #133;
 * cytoscape+dagre for the graphs) plus first-party browser modules (the shared graph-view module
 * used by the Login/Assets/Evidence graphs, the command palette #238, the Settings search filter,
 * and the case-load progress bar).
 *
 * WHITELISTED PATHS ONLY — public/js is deliberately not served as a static directory. A new module
 * under public/js/ is NOT served until it is named here, and the browser's only symptom is a silent
 * 404 with the feature simply absent: no console error the dashboard surfaces, nothing failing in
 * any other suite. tests/settings/settingsSearch.test.ts pins every /js/ module dashboard.html
 * loads to an entry in this map, so the next one cannot ship half-wired.
 *
 * Lives in its own module rather than inline in server.ts because server.ts is one of the files
 * frozen by the file-size ratchet (#385): the map grows every time a browser module is added, and
 * a list that grows by design does not belong in a file that may not grow.
 */
export const STATIC_ASSETS: Record<string, string> = {
  "/vendor/leaflet/leaflet.js": "application/javascript; charset=utf-8",
  "/vendor/leaflet/leaflet.css": "text/css; charset=utf-8",
  "/vendor/cytoscape/cytoscape.min.js": "application/javascript; charset=utf-8",
  "/vendor/cytoscape/dagre.min.js": "application/javascript; charset=utf-8",
  "/vendor/cytoscape/cytoscape-dagre.js": "application/javascript; charset=utf-8",
  "/js/safe-dom.js": "application/javascript; charset=utf-8",
  "/js/mobile-cache-signout.js": "application/javascript; charset=utf-8", // #3224 sign-out clears /mobile's cache
  "/js/graph-view.js": "application/javascript; charset=utf-8",
  "/js/command-palette.js": "application/javascript; charset=utf-8",
  "/js/settings-search.js": "application/javascript; charset=utf-8",
  "/js/case-load-progress.js": "application/javascript; charset=utf-8",
  "/js/panel-lane-holder.js": "application/javascript; charset=utf-8", // #3623 imported by case-load-progress.js
  "/js/redraw-coalescer.js": "application/javascript; charset=utf-8", // imported by case-load-progress.js
  "/js/hunt-workbench.js": "application/javascript; charset=utf-8",
  "/js/hunt-library.js": "application/javascript; charset=utf-8",
  "/js/hunt-library-review.js": "application/javascript; charset=utf-8", // #4388 imported by hunt-library.js
  "/js/hunt-parameters.js": "application/javascript; charset=utf-8", // #4388 imported by hunt-workbench.js
  "/js/hunt-catalog.js": "application/javascript; charset=utf-8",
  "/js/hunt-results.js": "application/javascript; charset=utf-8",
  "/js/hunt-chains.js": "application/javascript; charset=utf-8", // #4387 imported by hunt-workbench.js
  "/js/hunt-workbench-style.js": "application/javascript; charset=utf-8", // #4387 imported by hunt-workbench.js
  "/js/hunt-history.js": "application/javascript; charset=utf-8",
  "/js/hunt-completion.js": "application/javascript; charset=utf-8", // #3810 imported by hunt-workbench.js
  "/js/diagnostics-panel.js": "application/javascript; charset=utf-8",
  // Pure helpers lifted out of dashboard.html's inline script (#415). CLASSIC scripts, not modules
  // — the dashboard calls them by bare name, so they have to declare real globals; see
  // public/js/dashboard-escape.js. That distinction matters here because the allowlist test used to
  // look only at `<script type="module">` tags, which would have skipped all eight of these.
  "/js/dashboard-state.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-marks.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-velo.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-cs.js": "application/javascript; charset=utf-8", // #2666 Watson's CrowdStrike search card
  "/js/dashboard-watson-cards.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-qchange.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-view.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-mirror.js": "application/javascript; charset=utf-8", // #2647 Telegram mirror list
  "/js/dashboard-watson-mode.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-limit-warn.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-run.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-status.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson-layout.js": "application/javascript; charset=utf-8",
  "/js/dashboard-watson.js": "application/javascript; charset=utf-8",
  "/js/dashboard-escape.js": "application/javascript; charset=utf-8",
  "/js/dashboard-time.js": "application/javascript; charset=utf-8",
  "/js/dashboard-text.js": "application/javascript; charset=utf-8",
  "/js/dashboard-glyphs.js": "application/javascript; charset=utf-8",
  "/js/dashboard-filters.js": "application/javascript; charset=utf-8",
  "/js/dashboard-ioc.js": "application/javascript; charset=utf-8",
  "/js/dashboard-values.js": "application/javascript; charset=utf-8",
  "/js/dashboard-fragments.js": "application/javascript; charset=utf-8",
  "/js/dashboard-attack-path.js": "application/javascript; charset=utf-8",
  // Tier 2's first owner: the investigation scope window, its projection, and its controls (#415).
  // Unlike the helpers above this one holds state, so a 404 here is not a missing helper — every
  // scope read would throw and the dashboard would not render at all.
  "/js/dashboard-scope.js": "application/javascript; charset=utf-8",
  // Tier 2's selection owners: what the analyst has ticked (DfirSelection) and starred
  // (DfirStarred). Same failure mode as the scope module — these hold state, so a 404 is not a
  // missing helper, it is every selection read throwing.
  "/js/dashboard-selection.js": "application/javascript; charset=utf-8",
  // The facet filters (source / origin / host / IOC type). Splitting these from the timeline view's
  // other filters is deliberate: four renderers used to MUTATE them mid-render, and that had to
  // stop before any "one commit per user action" API could be built.
  "/js/dashboard-facets.js": "application/javascript; charset=utf-8",
  // The timeline view's composite actions — the last tier-2 owner (#415). Unlike the others this
  // one takes injected painters, so a 404 leaves every filter gesture committing to nothing.
  "/js/dashboard-timeline-view.js": "application/javascript; charset=utf-8",
  // TIER 3 (#415): whole features, each owning its state behind a closure.
  //
  // AS CRITICAL AS EVERYTHING ABOVE, and an earlier version of this comment claimed otherwise —
  // that a 404 would cost one panel rather than the page. It does not: the inline script calls
  // initCustodyButtons() and verifyCustodyOnOpen() unguarded, and registers loadCaseBackups as a
  // listener by name, so a missing file is a ReferenceError that takes out the rest of that
  // initialisation or case-connect flow with it. Treat these exactly like the helpers.
  "/js/dashboard-anomalies.js": "application/javascript; charset=utf-8",
  "/js/dashboard-sessions.js": "application/javascript; charset=utf-8",
  "/js/dashboard-compliance.js": "application/javascript; charset=utf-8",
  "/js/dashboard-d3fend.js": "application/javascript; charset=utf-8",
  "/js/dashboard-geo.js": "application/javascript; charset=utf-8",
  "/js/dashboard-custody.js": "application/javascript; charset=utf-8",
  "/js/dashboard-evidence-trail.js": "application/javascript; charset=utf-8",
  "/js/dashboard-action-text.js": "application/javascript; charset=utf-8",
  "/js/dashboard-intel-retirement.js": "application/javascript; charset=utf-8",
  "/js/dashboard-remediation.js": "application/javascript; charset=utf-8",
  "/js/dashboard-campaign-scope.js": "application/javascript; charset=utf-8",
  "/js/dashboard-served-exposure.js": "application/javascript; charset=utf-8",
  "/js/dashboard-kerberoast-chain.js": "application/javascript; charset=utf-8",
  "/js/dashboard-tls-graph.js": "application/javascript; charset=utf-8",
  "/js/dashboard-handoff.js": "application/javascript; charset=utf-8",
  "/js/dashboard-sensitive-access.js": "application/javascript; charset=utf-8",
  "/js/dashboard-data-leaving.js": "application/javascript; charset=utf-8",
  "/js/dashboard-indicator-check.js": "application/javascript; charset=utf-8", // #4385
  "/js/dashboard-collect-requests.js": "application/javascript; charset=utf-8",
  "/js/dashboard-jev-review-format.js": "application/javascript; charset=utf-8",
  "/js/dashboard-jev-review.js": "application/javascript; charset=utf-8",
  "/js/dashboard-second-look.js": "application/javascript; charset=utf-8",
  "/js/dashboard-second-look-leads.js": "application/javascript; charset=utf-8",
  "/js/dashboard-case-gone.js": "application/javascript; charset=utf-8",
  "/js/dashboard-backup.js": "application/javascript; charset=utf-8",
  "/js/dashboard-collection-plan.js": "application/javascript; charset=utf-8",
  "/js/dashboard-host-scope.js": "application/javascript; charset=utf-8",
  "/js/dashboard-containment.js": "application/javascript; charset=utf-8", // #3230
  "/js/dashboard-collection-generation-diff.js": "application/javascript; charset=utf-8",
  "/js/dashboard-evidence-attestation.js": "application/javascript; charset=utf-8",
  "/js/dashboard-tickets.js": "application/javascript; charset=utf-8",
  // The first whole FEATURE module of #415 tier 3, as opposed to the pure-helper modules above.
  "/js/dashboard-tagger.js": "application/javascript; charset=utf-8",
  "/js/dashboard-tagger-updates.js": "application/javascript; charset=utf-8",
  "/js/dashboard-rule-pack.js": "application/javascript; charset=utf-8",
  "/js/dashboard-detection-rules.js": "application/javascript; charset=utf-8",
  "/js/dashboard-kev.js": "application/javascript; charset=utf-8",
  "/js/dashboard-kev-entry-points.js": "application/javascript; charset=utf-8",
  "/js/dashboard-sigma-rules.js": "application/javascript; charset=utf-8",
  "/js/dashboard-sigma-coverage.js": "application/javascript; charset=utf-8",
  // The Timeline Swimlane canvas chart (#415 tier 3). A 404 here costs the chart and nothing else,
  // but the guarded ENTRY POINT is only half the reason: this module also publishes four names that
  // the page calls bare from the middle of its load-time refresh chains, where a ReferenceError
  // used to take every later refresh in the same statement with it. js/dashboard-facade.js below is
  // what makes the rest of that sentence true.
  "/js/dashboard-swimlane.js": "application/javascript; charset=utf-8",
  // MCP Analysis (#296) — the agent-driven tool runner. Guarded entry point, and every name it
  // calls out to (esc, fileToBase64, mcpJobDuration) is published by a tier-1 helper above, so a
  // 404 here costs this panel and nothing else.
  "/js/dashboard-mcp.js": "application/javascript; charset=utf-8",
  // Hunting Profile (#157) — read-only per-case hunt feedback. No initializer and no state.
  "/js/dashboard-hunt-profile.js": "application/javascript; charset=utf-8",
  // Beacon candidates, evidence gaps, playbook match and ATT&CK mitigations — four read-only
  // panels with identical lifecycles, kept in one file because each is 12-89 lines.
  "/js/dashboard-derived-panels.js": "application/javascript; charset=utf-8",
  // Deep pass (#282) — the lower-confidence re-analysis sweep, run as a background job.
  "/js/dashboard-deep-pass.js": "application/javascript; charset=utf-8",
  // Super timeline (#188) — the paginated, faceted view over every event in the case.
  "/js/dashboard-super-timeline.js": "application/javascript; charset=utf-8",
  "/js/dashboard-timeline-search.js": "application/javascript; charset=utf-8",
  // Playbook (#230) — the case task list, its dependency graph and its hunt suggestions.
  "/js/dashboard-playbook.js": "application/javascript; charset=utf-8",
  "/js/dashboard-playbook-load-error.js": "application/javascript; charset=utf-8", // #3494
  "/js/dashboard-load-error.js": "application/javascript; charset=utf-8", // #3502: shared panel load-error line
  "/js/dashboard-velo-bundles-read.js": "application/javascript; charset=utf-8", // #3512: Velociraptor bundle read
  // Health / Diagnostics (#118) — operator system state under Settings → Diagnostics.
  "/js/dashboard-diagnostics.js": "application/javascript; charset=utf-8",
  // Report versions (#77) — the version list, its review workflow and the side-by-side diff.
  "/js/dashboard-report-versions.js": "application/javascript; charset=utf-8",
  // Settings → Tools, the MCP server registry, and the update check (#127).
  "/js/dashboard-settings-tools.js": "application/javascript; charset=utf-8",
  // Sigma draft export (#89) and the ES|QL / YARA / Suricata hunt modal built from the same context.
  "/js/dashboard-sigma-hunt.js": "application/javascript; charset=utf-8",
  "/js/dashboard-sigma-dryrun.js": "application/javascript; charset=utf-8",
  // CrowdStrike Falcon CQL card for the hunt modal (#2558).
  "/js/dashboard-hunt-cql.js": "application/javascript; charset=utf-8",
  // Per-language string quoting for the KQL / SPL / ES|QL / VQL / Sigma / YARA hunt builders (#2572).
  "/js/dashboard-hunt-quote.js": "application/javascript; charset=utf-8",
  // Push ingest token (#84) — the per-case token an external collector posts evidence with.
  "/js/dashboard-push-token.js": "application/javascript; charset=utf-8",
  // Reproducible analysis runs (#377) — the run history for a case and the diff between two runs.
  "/js/dashboard-analysis-runs.js": "application/javascript; charset=utf-8",
  // Report Templates (#60) — the global branded report layouts and their section lists.
  "/js/dashboard-report-templates.js": "application/javascript; charset=utf-8",
  // Adversary Hints (#46) — whose tradecraft the case resembles, and the hunt for a technique.
  "/js/dashboard-adversary-hints.js": "application/javascript; charset=utf-8",
  // Gap Hypotheses (#96) — what the evidence does not show, and what would settle it.
  "/js/dashboard-gap-hypotheses.js": "application/javascript; charset=utf-8",
  // Narrative Timeline — the AI-written case narrative, its editor and the synthesis metadata.
  "/js/dashboard-narrative.js": "application/javascript; charset=utf-8",
  // Analyst edits (#3215) — edit the Attack Path and key-question answers; AI-version notes.
  "/js/dashboard-analyst-edits.js": "application/javascript; charset=utf-8",
  // Host & Account Ranking (#202) — which hosts and accounts the evidence touches most.
  "/js/dashboard-host-ranking.js": "application/javascript; charset=utf-8",
  // NSRL known-good hashes (#63) — the vendor-shipped allow-list and applying it to a case.
  "/js/dashboard-nsrl.js": "application/javascript; charset=utf-8",
  // Dashboard Views editor (#142) — the panel-layout presets and which sections each shows.
  "/js/dashboard-views-editor.js": "application/javascript; charset=utf-8",
  // Import undo / redo (#76) — roll the whole case back to before the latest import, and forward.
  "/js/dashboard-import-undo.js": "application/javascript; charset=utf-8",
  // Case lifecycle (#119) — open / on hold / closed / archived, and the buttons that move it.
  "/js/dashboard-case-lifecycle.js": "application/javascript; charset=utf-8",
  "/js/dashboard-case-close.js": "application/javascript; charset=utf-8",
  // Threat-intel enrichment — which providers are on for this case, and the toggle modal.
  "/js/dashboard-enrichment.js": "application/javascript; charset=utf-8",
  // Unified import — one button, the server decides what the file is. Listener wiring only.
  "/js/dashboard-unified-import.js": "application/javascript; charset=utf-8",
  // Velociraptor offline collection zips: upload questions + drop/_encrypted/ banner (#3336).
  "/js/dashboard-offline-collection.js": "application/javascript; charset=utf-8",
  // Asset overrides — rename / add / suppress / link. Listener wiring only.
  "/js/dashboard-asset-overrides.js": "application/javascript; charset=utf-8",
  // Encrypted case archive export — the password-protected archive of a whole case.
  "/js/dashboard-encrypted-export.js": "application/javascript; charset=utf-8",
  // Redacted case export (#54) — the same case with names, hosts and accounts masked.
  "/js/dashboard-redacted-export.js": "application/javascript; charset=utf-8",
  // Explain Event (#141) — the plain-language explanation of one timeline event.
  "/js/dashboard-explain-event.js": "application/javascript; charset=utf-8",
  // Preview what the AI will see (#2491) — the first request an AI action would send.
  "/js/dashboard-ai-preview.js": "application/javascript; charset=utf-8",
  "/js/dashboard-ai-preview-diff.js": "application/javascript; charset=utf-8",
  // Timeline Gaps (#83) — the stretches of time the evidence says nothing about.
  "/js/dashboard-timeline-gaps.js": "application/javascript; charset=utf-8",
  // Unified export menu — one button offering every export the case supports.
  "/js/dashboard-unified-export.js": "application/javascript; charset=utf-8",
  // Manual add — event / IOC / finding typed in by hand.
  "/js/dashboard-manual-add.js": "application/javascript; charset=utf-8",
  // Correlation profile — how tightly the correlator joins events into one activity.
  "/js/dashboard-correlation-profile.js": "application/javascript; charset=utf-8",
  // Settings modal — the Essential / All view toggle and opening on a named tab.
  "/js/dashboard-settings-modal.js": "application/javascript; charset=utf-8",
  // Responsive toolbar — collapse the button row into an overflow menu when it will not fit.
  "/js/dashboard-toolbar-responsive.js": "application/javascript; charset=utf-8",
  "/js/dashboard-section-reserve.js": "application/javascript; charset=utf-8", // #3917
  // Save as Template — turn the current case's report layout into a reusable template.
  "/js/dashboard-save-template.js": "application/javascript; charset=utf-8",
  // ZIP case archive (unencrypted) — the plain archive of a whole case.
  "/js/dashboard-zip-archive.js": "application/javascript; charset=utf-8",
  // Timeline row display toggles — which columns and badges each timeline row shows.
  "/js/dashboard-timeline-display.js": "application/javascript; charset=utf-8",
  "/js/dashboard-columns.js": "application/javascript; charset=utf-8",
  // Setup wizard AI step (#181) — choosing and testing the AI provider during first-run setup.
  "/js/dashboard-wizard-ai-step.js": "application/javascript; charset=utf-8",
  // Disk-space warning (#1) — the banner when the case volume is running out of room.
  "/js/dashboard-disk-warning.js": "application/javascript; charset=utf-8",
  // IOC block-list export — the case's indicators as a firewall or proxy block list.
  "/js/dashboard-ioc-blocklist.js": "application/javascript; charset=utf-8",
  "/js/dashboard-ioc-attribution.js": "application/javascript; charset=utf-8",
  "/js/dashboard-trusted-activity.js": "application/javascript; charset=utf-8",
  // Hide out-of-scope (#3344) — the forensic timeline toggle for hosts marked out of scope.
  "/js/dashboard-oos-filter.js": "application/javascript; charset=utf-8",
  // Per-case report-template picker — which global template this case renders with.
  "/js/dashboard-case-template-picker.js": "application/javascript; charset=utf-8",
  // IOC Whitelist (Phase 2 of #66) — patterns marked never-interesting.
  "/js/dashboard-ioc-whitelist.js": "application/javascript; charset=utf-8",
  // Search bar, time-range filter and scope controls — the largest wiring-only block in the page.
  "/js/dashboard-search-scope.js": "application/javascript; charset=utf-8",
  // Import case — a snapshot archive (#56), an encrypted archive, or a case from DFIR-IRIS.
  "/js/dashboard-import-case.js": "application/javascript; charset=utf-8",
  // Executive summary generator — the short non-technical write-up of a case.
  "/js/dashboard-exec-summary.js": "application/javascript; charset=utf-8",
  // Import minimum-severity preference — the floor below which imported findings are dropped.
  "/js/dashboard-import-severity.js": "application/javascript; charset=utf-8",
  // Generic merge-target picker — which case to merge the current one into.
  "/js/dashboard-merge-picker.js": "application/javascript; charset=utf-8",
  // Velociraptor settings "Browse…" file picker + "Download latest release" button.
  "/js/dashboard-velo-fs-browse.js": "application/javascript; charset=utf-8",
  // Startup pre-flight banner — the warning strip when the server's own checks fail.
  "/js/dashboard-preflight-banner.js": "application/javascript; charset=utf-8",
  // data-act dispatch — the delegated handler that lets the server send script-src 'self'.
  "/js/dashboard-data-act.js": "application/javascript; charset=utf-8",
  // Custom tooltip — the hover card shown instead of the browser's own title text.
  "/js/dashboard-tooltip.js": "application/javascript; charset=utf-8",
  // Presentation mode (#17) — the stripped-down view for a projector.
  "/js/dashboard-presentation-mode.js": "application/javascript; charset=utf-8",
  // Finding assignment + workflow status (#87) — per-finding owner and triage state.
  "/js/dashboard-finding-workflow.js": "application/javascript; charset=utf-8",
  "/js/dashboard-finding-outcome.js": "application/javascript; charset=utf-8",
  "/js/dashboard-containment-check.js": "application/javascript; charset=utf-8",
  // Pinned findings (#220) — the reorderable strip of pinned findings.
  "/js/dashboard-pinned-findings.js": "application/javascript; charset=utf-8",
  // Command palette registry (#238) — the actions the palette offers.
  "/js/dashboard-palette-registry.js": "application/javascript; charset=utf-8",
  // Section order and visibility (#238) — which panels are shown and in what order.
  "/js/dashboard-section-order.js": "application/javascript; charset=utf-8",
  "/js/dashboard-panel-defer.js": "application/javascript; charset=utf-8",
  // Query Translator — natural language into hunt queries for each platform.
  "/js/dashboard-query-translator.js": "application/javascript; charset=utf-8",
  // Applying the analyst's scope filter to the loaded case.
  "/js/dashboard-scope-apply.js": "application/javascript; charset=utf-8",
  // Reading the case's scope window, ordered against the live scope push (#2915).
  "/js/dashboard-scope-load.js": "application/javascript; charset=utf-8",
  // The per-case AI on/off toggle.
  "/js/dashboard-ai-toggle.js": "application/javascript; charset=utf-8",
  // Live CLIENT_EVENT monitoring (#84) — the Velociraptor event monitors on the fleet.
  "/js/dashboard-velo-monitors.js": "application/javascript; charset=utf-8",
  // Velociraptor triage bundles — named bundles of CLIENT artifacts, runnable as a hunt.
  "/js/dashboard-velo-bundles.js": "application/javascript; charset=utf-8",
  // Import progress bar helpers — the strip an import drives, and its permission check.
  "/js/dashboard-import-progress.js": "application/javascript; charset=utf-8",
  // The AI status banner — what the provider is doing right now.
  "/js/dashboard-ai-status.js": "application/javascript; charset=utf-8",
  // Custom importers — the declarative external plugin layer.
  "/js/dashboard-custom-importers.js": "application/javascript; charset=utf-8",
  // Dashboard view presets (#142) — the saved panel layouts, and applying one to the page.
  "/js/dashboard-view-presets.js": "application/javascript; charset=utf-8",
  // Settings → AI model pickers: which typed key and base URL a model-list request sends (#3132).
  "/js/dashboard-ai-picker-resolve.js": "application/javascript; charset=utf-8",
  // The .env settings form — read, test Presidio, and save only the groups that changed.
  "/js/dashboard-env-settings.js": "application/javascript; charset=utf-8",
  // Settings → the Clear control beside a set secret (#2465).
  "/js/dashboard-env-secret-clear.js": "application/javascript; charset=utf-8",
  // Settings → remove empty KEY= lines an older save left in .env (#2496).
  "/js/dashboard-env-empty-lines.js": "application/javascript; charset=utf-8",
  // Settings → Built-in HTTPS: certificate fingerprints and the local-CA download link (#2285).
  "/js/dashboard-tls-info.js": "application/javascript; charset=utf-8",
  "/js/dashboard-decision-model-picker.js": "application/javascript; charset=utf-8",
  // Memory Next Steps (#101) — what to look at next in a memory image.
  "/js/dashboard-memory-next-steps.js": "application/javascript; charset=utf-8",
  // Delete case, optionally archiving first.
  "/js/dashboard-delete-case.js": "application/javascript; charset=utf-8",
  // Case password protection — set, change and remove the password guarding a case.
  "/js/dashboard-case-password.js": "application/javascript; charset=utf-8",
  // Comprehensive setup wizard (#181) — the first-run configuration walkthrough.
  "/js/dashboard-setup-wizard.js": "application/javascript; charset=utf-8",
  // Multi-select and its bulk actions — the selection bars for events and IOCs.
  "/js/dashboard-bulk-select.js": "application/javascript; charset=utf-8",
  // Bulk IOC operations — enrich, tag or mark false-positive across a selection.
  "/js/dashboard-bulk-ioc.js": "application/javascript; charset=utf-8",
  // Case unlock prompt — the password a protected case is guarded by.
  "/js/dashboard-case-unlock.js": "application/javascript; charset=utf-8",
  "/js/dashboard-case-picker.js": "application/javascript; charset=utf-8",
  // New case creation — name a case, pick a template, seed the demo case.
  "/js/dashboard-new-case.js": "application/javascript; charset=utf-8",
  "/js/dashboard-server-sets.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-temp-artifacts.js": "application/javascript; charset=utf-8",
  "/js/dashboard-case-servers.js": "application/javascript; charset=utf-8",
  // Settings → Cloud accounts (#2307): the vault-backed AWS / Microsoft / GCP account list.
  "/js/dashboard-cloud-accounts.js": "application/javascript; charset=utf-8",
  "/js/dashboard-cloud-collect.js": "application/javascript; charset=utf-8",
  // Velociraptor client lists' "list was cut" notice + the AI Agent picker's rows (#2887).
  "/js/dashboard-velo-clients.js": "application/javascript; charset=utf-8",
  "/js/dashboard-ai-agent-hits.js": "application/javascript; charset=utf-8",
  // AI Agent Forensics panel + sweep view (#2690).
  "/js/dashboard-ai-agent.js": "application/javascript; charset=utf-8",
  "/js/dashboard-hunt-case.js": "application/javascript; charset=utf-8",
  "/js/dashboard-client-admin.js": "application/javascript; charset=utf-8",
  "/js/dashboard-client-baseline-table.js": "application/javascript; charset=utf-8",
  "/js/dashboard-client-baseline.js": "application/javascript; charset=utf-8",
  "/js/dashboard-wizard-server-set.js": "application/javascript; charset=utf-8",
  // Case templates and incident types — the new-case template picker and its caches.
  "/js/dashboard-case-templates.js": "application/javascript; charset=utf-8",
  // Velociraptor triage — bundles, clients, hunt jobs and the collection they drive.
  "/js/dashboard-velo-case.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-coverage.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-labels.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-hunt-cancel.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-collect.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-collector.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-manual.js": "application/javascript; charset=utf-8",
  // One bundle = one OS (#3336): the OS label and the artifact-name OS rule.
  "/js/dashboard-velo-os.js": "application/javascript; charset=utf-8",
  "/js/dashboard-velo-triage.js": "application/javascript; charset=utf-8",
  // Vim-style keyboard navigation for the Forensic Timeline.
  "/js/dashboard-busy-retry.js": "application/javascript; charset=utf-8",
  "/js/dashboard-background-load.js": "application/javascript; charset=utf-8",
  "/js/dashboard-background-reads.js": "application/javascript; charset=utf-8",
  "/js/dashboard-live-socket.js": "application/javascript; charset=utf-8",
  "/js/dashboard-busy-button.js": "application/javascript; charset=utf-8",
  "/js/dashboard-case-drafts.js": "application/javascript; charset=utf-8",
  "/js/dashboard-case-connect.js": "application/javascript; charset=utf-8",
  "/js/dashboard-mitre-matrix.js": "application/javascript; charset=utf-8",
  "/js/dashboard-render.js": "application/javascript; charset=utf-8",
  "/js/dashboard-facet-filters.js": "application/javascript; charset=utf-8",
  "/js/dashboard-hunts-jumps.js": "application/javascript; charset=utf-8",
  "/js/dashboard-main-source.js": "application/javascript; charset=utf-8", // #2559 main-source line + language hunt cards
  "/js/dashboard-siem-search.js": "application/javascript; charset=utf-8", // #2666 Run a CQL hunt on NG-SIEM
  "/js/dashboard-timeline-controls.js": "application/javascript; charset=utf-8",
  "/js/dashboard-cockpit-story.js": "application/javascript; charset=utf-8",
  "/js/dashboard-cockpit.js": "application/javascript; charset=utf-8",
  "/js/dashboard-exposure-fp.js": "application/javascript; charset=utf-8",
  "/js/dashboard-kill-chain.js": "application/javascript; charset=utf-8",
  "/js/dashboard-jobs.js": "application/javascript; charset=utf-8",
  "/js/dashboard-tags.js": "application/javascript; charset=utf-8",
  "/js/dashboard-comments.js": "application/javascript; charset=utf-8",
  "/js/dashboard-confidence-control.js": "application/javascript; charset=utf-8",
  "/js/dashboard-report-meta.js": "application/javascript; charset=utf-8",
  "/js/dashboard-activity-log.js": "application/javascript; charset=utf-8",
  "/js/dashboard-theme.js": "application/javascript; charset=utf-8",
  "/js/dashboard-wizard-steps.js": "application/javascript; charset=utf-8",
  "/js/dashboard-asset-graph.js": "application/javascript; charset=utf-8",
  "/js/dashboard-login-graph.js": "application/javascript; charset=utf-8",
  "/js/dashboard-signin-leads.js": "application/javascript; charset=utf-8",
  "/js/dashboard-notifications.js": "application/javascript; charset=utf-8",
  "/js/dashboard-audit-export.js": "application/javascript; charset=utf-8",
  "/js/dashboard-starred.js": "application/javascript; charset=utf-8",
  "/js/dashboard-heatmap.js": "application/javascript; charset=utf-8",
  "/js/dashboard-false-positive.js": "application/javascript; charset=utf-8",
  "/js/dashboard-fp-preview.js": "application/javascript; charset=utf-8", // #3233
  "/js/dashboard-bulk-findings.js": "application/javascript; charset=utf-8",
  "/js/dashboard-notebook.js": "application/javascript; charset=utf-8",
  "/js/dashboard-collapsible.js": "application/javascript; charset=utf-8",
  "/js/dashboard-ioc-provenance.js": "application/javascript; charset=utf-8",
  "/js/dashboard-attack-phases.js": "application/javascript; charset=utf-8",
  "/js/dashboard-second-opinion.js": "application/javascript; charset=utf-8",
  "/js/dashboard-ocr-search.js": "application/javascript; charset=utf-8",
  "/js/dashboard-evidence-graph-load.js": "application/javascript; charset=utf-8", // #3642: Evidence Chain reads
  "/js/dashboard-evidence-graph.js": "application/javascript; charset=utf-8",
  "/js/dashboard-import-changes.js": "application/javascript; charset=utf-8",
  "/js/dashboard-drop-held.js": "application/javascript; charset=utf-8", // #3486
  "/js/dashboard-drop-review.js": "application/javascript; charset=utf-8", // #4334
  "/js/dashboard-anon-patterns.js": "application/javascript; charset=utf-8",
  "/js/dashboard-presidio.js": "application/javascript; charset=utf-8",
  "/js/dashboard-presidio-badge.js": "application/javascript; charset=utf-8", // #3513: header badge painter
  "/js/dashboard-anon-rebase.js": "application/javascript; charset=utf-8", // #3526: stale-save rebase
  "/js/dashboard-hypotheses.js": "application/javascript; charset=utf-8",
  "/js/dashboard-ioc-quick-actions.js": "application/javascript; charset=utf-8",
  "/js/dashboard-keyboard-nav.js": "application/javascript; charset=utf-8",
  "/js/dashboard-host-duplicates.js": "application/javascript; charset=utf-8",
  "/js/dashboard-related-cases.js": "application/javascript; charset=utf-8",
  "/js/dashboard-hunt-snapshot.js": "application/javascript; charset=utf-8",
  "/js/dashboard-hunt-report.js": "application/javascript; charset=utf-8", // #3222 the "Ran it" control
  // The no-op facade for every feature name dashboard.html calls bare at load. Registered here like
  // any other module, but note the asymmetry: a 404 on THIS file is not survivable the way a 404 on
  // a feature is, because it is the thing that makes those survivable. Tier-1, same as /js/safe-dom.js.
  "/js/dashboard-facade.js": "application/javascript; charset=utf-8",
  // Accessibility primitives (#386). modal-autowire is the only one dashboard.html loads directly;
  // the other two are its static imports, and the browser fetches those by URL too — so all three
  // need an entry here or the import chain 404s exactly as described above.
  "/js/a11y/modal-autowire.js": "application/javascript; charset=utf-8",
  "/js/a11y/modal.js": "application/javascript; charset=utf-8",
  "/js/a11y/focus-trap.js": "application/javascript; charset=utf-8",
  "/js/a11y/announcer.js": "application/javascript; charset=utf-8",
  "/js/a11y/landmarks.js": "application/javascript; charset=utf-8",
  "/js/a11y/tooltips.js": "application/javascript; charset=utf-8",
  // The accessibility stylesheet. A missing entry here is worse than a missing script: the page
  // still renders, so the only symptom is that focus rings, the skip link and reduced-motion
  // support are silently gone.
  "/css/a11y.css": "text/css; charset=utf-8",
  // The dashboard's own stylesheet, cut into eight parts (#415) from the single file that had held
  // everything the fourteen inline <style> blocks used to. Unlike a11y.css these fail loudly: the
  // page hides <body> until safe-dom.js is ready, so a 404 is a blank dashboard, not an unstyled
  // one — with one exception worth knowing, because it is the quiet failure this split introduced.
  //
  // THE ORDER OF THESE KEYS IS THE CASCADE ORDER, and it must match the <link> order in
  // public/dashboard.html: the parts are a pure byte split of one file, so a tie that used to be
  // resolved by one rule sitting later in the file is now resolved by it sitting in a later PART.
  //
  // THE EXCEPTION: an @keyframes resolves by NAME across the whole document, not by document order.
  // Drop one of these keys and the eight-way cascade is still perfectly ordered for everything that
  // did load — but any animation whose keyframe lived in the missing part just stops, with no
  // unstyled region to show for it. tests/reports/dashboardCss.test.ts holds that line; the case it
  // was written for is `spin`, defined in dashboard-timeline.css and used only from a
  // data-safe-style attribute in the markup, which no grep over the CSS will ever show you.
  "/css/dashboard-tokens.css": "text/css; charset=utf-8",
  "/css/dashboard-themes-a.css": "text/css; charset=utf-8",
  "/css/dashboard-themes-b.css": "text/css; charset=utf-8",
  "/css/dashboard-layout.css": "text/css; charset=utf-8",
  "/css/dashboard-panels.css": "text/css; charset=utf-8",
  "/css/dashboard-timeline.css": "text/css; charset=utf-8",
  "/css/dashboard-toolbar.css": "text/css; charset=utf-8",
  "/css/dashboard-sections.css": "text/css; charset=utf-8",
  "/css/dashboard-watson.css": "text/css; charset=utf-8",
  // The MITRE panel's Matrix view (#1764). A feature sheet, not a ninth byte-split part.
  "/css/mitre-matrix.css": "text/css; charset=utf-8",
};

/** Every whitelisted asset path, for the dashboard document's versioned URLs (assetVersions.ts). */
export const STATIC_ASSET_ROUTES: ReadonlySet<string> = new Set(Object.keys(STATIC_ASSETS));

/** One year: the longest age browsers honour. Only ever sent for a URL that names its own content. */
const IMMUTABLE_CACHE_CONTROL = "private, max-age=31536000, immutable";

/**
 * Register one GET route per whitelisted asset.
 *
 * Called from inside createApp so the routes exist in tests too (startServer calls createApp).
 */
export function registerStaticAssets(app: Express): void {
  for (const [route, type] of Object.entries(STATIC_ASSETS)) {
    app.get(route, async (req, res) => {
      try {
        const asset = await loadVersionedAsset(route);
        // "no-cache" means STORE IT, BUT ASK FIRST — not "do not cache". Express already computes
        // an ETag over this buffer, so an unchanged asset costs one conditional request and a
        // bodiless 304; nothing is re-downloaded.
        //
        // It replaced `max-age=86400`, which had no version in any URL to go with it. The dashboard
        // HTML is generated per request and these files are not, so for a day after any change the
        // browser paired TODAY'S markup with YESTERDAY'S script and stylesheet — new controls that
        // no module wires and no rule styles. That is indistinguishable from a broken feature, it
        // survives an ordinary reload, and it lands on every analyst who upgrades the companion,
        // not only on whoever edited the file.
        // Compressed when the client allows it (#882): these are ~140 first-party JS files plus
        // the stylesheet, and they were all going out as identity bytes.
        //
        // The one exception names its own bytes: `?v=<hash>` equal to the file's current hash can
        // never go stale, because a changed file gets a new URL (assetVersions.ts). An old or made-up
        // hash falls back to no-cache, so a page opened during an upgrade never pins the wrong file.
        const pinned = req.query.v === asset.version;
        res.set("Cache-Control", pinned ? IMMUTABLE_CACHE_CONTROL : "no-cache");
        await sendMaybeGzipped(req, res, type, asset.body, asset.gzipped);
      } catch {
        res.status(404).end();
      }
    });
  }
}
