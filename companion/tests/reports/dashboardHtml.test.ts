import { runInNewContext } from "node:vm";
import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { mainInlineScript } from "../helpers/dashboardAst.js";
import { dashboardClientSource } from "../helpers/dashboardModule.js";
import { STATIC_ASSETS } from "../../src/http/staticAssets.js";

// Reads the whole CLIENT SOURCE, not dashboard.html alone: #415 moved this behaviour into
// public/js/dashboard-*.js, and the question these assertions ask is "does the dashboard do
// this", not "is this string in that file". Markup assertions still hold — the HTML is the
// first thing dashboardClientSource() concatenates.
describe("dashboard.html", () => {
  it("shows the stored full path and escaped evidence in the existing event details panel", async () => {
    const helpers = await Promise.all(
      ["dashboard-escape.js", "dashboard-text.js"].map((file) =>
        readFile(new URL(`../../../public/js/${file}`, import.meta.url), "utf8"),
      ),
    );
    const { source } = mainInlineScript();
    const start = source.indexOf("    function eventDetailsBlock(");
    const end = source.indexOf("\n    }", start);
    const path = String.raw`\\.\C:\Example & Test\sample_fixture.json`;
    const panel = runInNewContext(
      `${helpers.join("\n")}\n${source.slice(start, end + "\n    }".length)}\neventDetailsBlock(event, "e1", desc, "")`,
      {
        DESC_TITLE_LIMIT: 200,
        window: {},
        prevalenceChip: () => "",
        lowSignalChip: () => "",
        event: { path, message: "Matched text: <synthetic>" },
        desc: "MFT detection - Path: sample_fixture.json",
      },
    ) as { title: string; toggle: string; panel: string };
    expect(panel.title).toBe("MFT detection");
    expect(panel.toggle).toContain("[details");
    expect(panel.panel).toContain(String.raw`Path: \\.\C:\Example &amp; Test\sample_fixture.json`);
    expect(panel.panel).toContain("Matched text: &lt;synthetic&gt;");
  });

  it("shows the stored command of a merged process row in the event details panel (#4153)", async () => {
    const helpers = await Promise.all(
      ["dashboard-escape.js", "dashboard-text.js", "dashboard-action-text.js"].map((file) =>
        readFile(new URL(`../../../public/js/${file}`, import.meta.url), "utf8"),
      ),
    );
    const { source } = mainInlineScript();
    const start = source.indexOf("    function eventDetailsBlock(");
    const end = source.indexOf("\n    }", start);
    const sandbox: Record<string, unknown> = {
      DESC_TITLE_LIMIT: 200,
      prevalenceChip: () => "",
      lowSignalChip: () => "",
      event: { commandLine: "cmd.exe /c copy <synthetic> D:\\out" },
      desc: "A service started a command shell",
    };
    sandbox.window = sandbox;
    const panel = runInNewContext(
      `${helpers.join("\n")}\n${source.slice(start, end + "\n    }".length)}\neventDetailsBlock(event, "e1", desc, "")`,
      sandbox,
    ) as { title: string; toggle: string; panel: string };
    expect(panel.title).toBe("A service started a command shell");
    expect(panel.toggle).toContain("[details");
    expect(panel.panel).toContain("Command: cmd.exe /c copy &lt;synthetic&gt; D:\\out");
  });

  it("does not promise an inherited Jev key in static markup (#1547)", async () => {
    // The hint is server-told now, because only the server knows whether any AI role holds a key.
    // A static sentence here would be a promise the page cannot keep — which is the bug: a setup
    // running claude-code for vision and synthesis has no OpenRouter key to inherit at all.
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    expect(html).not.toMatch(/key you already configured for the other AI roles/i);
    expect(html).not.toMatch(/blank = inherit the OpenRouter key/i);
    expect(html).toContain('id="jevKeyHint"');
  });

  it("draws a separator between every pair of toolbar clusters, and none before the first", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const row = html.slice(html.indexOf('id="toolbarMain"'), html.indexOf('<span id="status"'));
    const marks = [...row.matchAll(/<span class="tb-(group|sep)"/g)].map((m) => m[1]);
    const groups = marks.filter((m) => m === "group").length;
    expect(groups).toBeGreaterThanOrEqual(6);
    // One fewer separator than groups, and the row never opens with one.
    expect(marks.filter((m) => m === "sep")).toHaveLength(groups - 1);
    expect(marks[0]).toBe("group");
    // No two separators in a row — that is what a stranded group would look like.
    expect(marks.join(",")).not.toContain("sep,sep");
    // Decorative, like the labels: never announced, never focusable.
    expect(row).not.toMatch(/<span class="tb-sep"(?![^>]*aria-hidden="true")/);
  });

  it("never pairs a data-tip with a native title — the browser bubble covers the custom card", async () => {
    // Found from a screenshot, not a test: the one toolbar button that carried BOTH rendered the
    // OS title bubble on top of the dashboard's own tooltip card, leaving the text unreadable. The
    // e2e tooltip spec cannot catch this — browsers do not expose native title bubbles to the DOM,
    // as that spec's own comment says — so the guard has to be static, on the markup.
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const offenders = (html.match(/<[a-z]+\b[^>]*>/gi) ?? []).filter(
      (tag) => /\sdata-tip\s*=/.test(tag) && /\stitle\s*=/.test(tag),
    );
    expect(
      offenders.map((t) => (t.match(/\bid="([^"]+)"/) ?? [])[1] ?? t.slice(0, 80)),
      "these carry both data-tip and title; drop the title and keep data-tip",
    ).toEqual([]);
  });

  it("lets the analyst dismiss a lateral chain, and review/restore dismissed ones", async () => {
    const html = dashboardClientSource();
    // Per-row Dismiss, with Restore taking its place once a chain has been dismissed.
    expect(html).toContain("ev-path-dismiss");
    expect(html).toContain("ev-path-restore");
    // The button must say what dismissing does NOT do — the evidence is kept.
    expect(html).toMatch(/ev-path-dismiss[\s\S]{0,300}underlying evidence stays in the case/);
    // Dismissed chains are hidden by default; the toggle re-fetches with includeDismissed=1.
    expect(html).toContain("let evPathsShowDismissed = false");
    expect(html).toContain("evPathsShowDismissed");
    expect(html).toMatch(/function loadLateralPaths\(caseId\)[\s\S]{0,400}includeDismissed=1/);
    // Dismissing POSTs the route's hostIds (the durable anchor), not the positional path id.
    expect(html).toMatch(/lateral-path-dismissals`[\s\S]{0,300}hostIds: path\.hostIds/);
    // Restoring DELETEs by the normalized host-sequence key. Whitespace-tolerant on purpose: the
    // literal `, { method: "DELETE" }` only held while this lived in dashboard.html, which prettier
    // does not format. In a module prettier wraps the call, and an exact-spacing regex would fail
    // for a reformat rather than for a behaviour change.
    expect(html).toMatch(
      /lateral-path-dismissals\/\$\{encodeURIComponent\(key\)\}`,\s*\{\s*method: "DELETE"\s*\}/,
    );
    // A dismissed row is visibly struck through and carries the analyst's reason.
    expect(html).toContain("line-through");
    expect(html).toContain("dismissalNote");
  });

  it("names who/what carried each lateral chain, not just the hosts", async () => {
    const html = dashboardClientSource();
    // Read from the hop's STRUCTURED actor field — never parsed back out of the `basis` prose.
    expect(html).toMatch(/p\.hops \|\| \[\]\)\.map\(\(h\) => h\.actor\)/);
    expect(html).toContain("via <b>");
    // De-duplicated: one account carrying every hop, or every ordering in a grouped row, is listed once.
    expect(html).toMatch(
      /new Set\(paths\.flatMap\(\(p\) => \(p\.hops \|\| \[\]\)\.map\(\(h\) => h\.actor\)\)/,
    );
  });

  it("expands Host & Account Ranking rows to show contributing events + IOCs (#237)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("data-hr-key=");
    expect(html).toContain("hostRankingExpanded");
    expect(html).toContain("renderHostRankingDetail");
    expect(html).toContain("hr-detail");
    expect(html).toContain("let lastIocs");
  });

  it("offers a kill-chain colour overlay on the evidence graph with a phase legend (#93)", async () => {
    const html = dashboardClientSource();
    // The Node colour mode radios (severity default + kill-chain phase) drive evColorMode.
    expect(html).toContain('name="evColorMode"');
    expect(html).toContain('value="killchain"');
    expect(html).toContain("let evColorMode");
    // Nodes recolour by their server-derived tactic; the legend + no-tactic fallback are present.
    expect(html).toContain("evTacticColor");
    expect(html).toContain("EV_KC_ORDER");
    expect(html).toContain("renderEvKcLegend");
    expect(html).toContain('id="evKcLegend"');
    expect(html).toContain("EV_KC_NO_TACTIC"); // nodes with no tactic degrade cleanly
  });

  it("contains websocket wiring and the consolidated import/export controls", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("/ws?caseId=");
    expect(html).toContain('id="findings"');
    expect(html).toContain('id="timeline"');
    expect(html).toContain('id="openThreads"');
    // One Import button (server auto-detects the type) + one Export menu (incl. report generation).
    expect(html).toContain('id="importBtn"');
    expect(html).toContain('id="exportSelect"');
    expect(html).toContain("/import"); // unified import endpoint
    expect(html).toContain("/report"); // report generation via the Export menu
  });

  it("keeps restart-interrupted resumable jobs reachable from the toolbar", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('j.status === "interrupted"');
    expect(html).toContain("attention.length");
    expect(html).toContain("need attention");
    expect(html).toContain("throughputPerSecond");
    expect(html).toContain("lastCheckpoint");
    expect(html).toContain("↻ Resume");
    expect(html).toContain("Resume from the last durable checkpoint");
    expect(html).toContain(".toolbar-main.icons-only .jobs-menu button");
    // Progress arrives about once a second. Preserve the open popover's DOM (and therefore its
    // scroll/focus) while only the numbers change; rebuild it only when its row/action shape does.
    expect(html).toContain("let _jobsMenuShape");
    expect(html).toContain("updateJobRow");
    expect(html).toContain("shape !== _jobsMenuShape");
    expect(html).toContain('closest("#jobsMenu")');
    expect(html).toContain("scheduleJobUiRefresh");
    expect(html).toContain("JOB_UI_REFRESH_MS");
    expect(html).toContain("lastCockpitRenderSignature");
    expect(html).not.toContain(
      'else if (msg.type === "job_changed") { loadJobs(caseId); loadCockpit(caseId); }',
    );
  });

  it("lets the analyst browse for an MCP evidence file and uses the upload run path", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="mcpRunBrowseBtn"');
    expect(html).toMatch(/id="mcpRunFile"[^>]*type="file"/);
    expect(html).toContain("/run-upload");
    expect(html).toMatch(/fileToBase64\(browserFile\)/);
    expect(html).toMatch(/mcpRunBrowseBtn[\s\S]{0,300}\.click\(\)/);
  });

  it("makes the case-ID field a combo box (datalist of existing cases + free text)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('list="caseList"'); // the input is bound to the datalist
    expect(html).toContain('<datalist id="caseList">'); // the dropdown of available cases
    expect(html).toContain("loadCaseList"); // populated from GET /cases
  });

  it("wires the Case Details form (people fields + save) to /report-meta", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="saveReportMeta"');
    expect(html).toContain('id="rm-investigators"');
    expect(html).toContain('id="rm-reviewer"');
    expect(html).toContain('id="rm-incidentManager"');
    expect(html).toContain("/report-meta");
    expect(html).not.toContain('id="rm-investigator"'); // replaced by the plural field
  });

  it("wires the optional company name + logo upload (with preview) for report branding", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="rm-companyName"');
    expect(html).toContain('id="rm-companyLogoFile"');
    expect(html).toContain('id="rm-logoPreview"');
    expect(html).toContain('id="rm-removeLogo"');
    expect(html).toContain("companyLogo:"); // sent in the report-meta PUT body
    // Read from the MARKUP, not the aggregate: dashboard-values.js also calls readAsDataURL, so
    // this would pass against that occurrence even if the logo's own encoder were deleted.
    const markup = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    expect(markup).toContain("readAsDataURL"); // logo is base64-encoded client-side
  });

  it("offers Markdown and HTML export links after generating the report", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="reportLinks"');
    expect(html).toContain("/report/report.html");
    expect(html).toContain("/report/report.md?download=1");
  });

  it("controls review, approval, immutable release, supersession and frozen report packs", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("Self-review &amp; approve");
    expect(html).toContain("Submit");
    expect(html).toContain("Request changes");
    expect(html).toContain("Release frozen snapshot");
    expect(html).toContain("Released-report chain intact");
    expect(html).toContain("explicitly supersedes");
    for (const pack of ["technical", "executive", "legal", "ioc"]) {
      expect(html).toContain(`/packs/${pack}`);
    }
    expect(html).toContain('id="rtRequireIndependentReview"');
    expect(html).toContain('id="rtRequireEvidenceLinks"');
    expect(html).toContain("requiredSections: [...rtRequiredSections]");
  });

  it("offers a PDF export (print-to-PDF) via the Export menu", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('value="report-pdf"');
    expect(html).toContain("/report/report.html?print=1"); // opens the print-styled view
    expect(html).toContain("Save as PDF"); // the link/label the user sees
  });

  it("offers an incident-timeline CSV export via the Export menu", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="exportSelect"');
    expect(html).toContain('value="timeline-csv"');
    expect(html).toContain("/incident-timeline.csv");
  });

  it("offers Timesketch export (Forensic Timeline / Super Timeline) via the Export and Push menus", async () => {
    const html = dashboardClientSource();
    // Export… dropdown: JSONL download links, one per timeline.
    expect(html).toContain('value="timesketch-jsonl"');
    expect(html).toContain('value="timesketch-jsonl-super"');
    expect(html).toContain("/super-timeline.jsonl");
    // Push to… dropdown: both options appear once /timesketch/status reports configured.
    expect(html).toContain('addPushOption("timesketch",');
    expect(html).toContain('addPushOption("timesketch-super",');
    expect(html).toContain("Timesketch export (Forensic Timeline)");
    expect(html).toContain("Timesketch export (Super Timeline)");
  });

  it("wires the compromised-assets section + asset↔IoC graph with type toggles", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="assetGraph"');
    expect(html).toContain('id="assetList"');
    expect(html).toContain('class="asset-type-toggle"');
    expect(html).toContain('value="account"');
    expect(html).toContain("/asset-graph");
  });

  it("offers fullscreen and layout controls for the asset graph (shared cytoscape toolbar)", async () => {
    const html = dashboardClientSource();
    const mod = await readFile(new URL("../../../public/js/graph-view.js", import.meta.url), "utf8");
    // The asset graph now uses the shared graph-view module: the fullscreen button lives in the
    // toolbar; requestFullscreen is handled once in the module. Layout is chosen via the generic
    // layout radios (spread/dagre/circle/concentric/breadthfirst) — the old bespoke
    // horizontal/vertical/radial SVG layouts were replaced by the shared set.
    expect(html).toContain('id="assetFullscreenBtn"');
    expect(html).toContain('name="assetLayoutRadio"');
    expect(html).toContain('value="dagre"');
    expect(html).toContain('value="circle"');
    expect(mod).toContain("requestFullscreen");
    // Fullscreen must actually grow the cytoscape canvas: the asset/evidence wraps are
    // .asset-graph-wrap and their canvas div is .login-graph, so the sizing rule must target that
    // (a regression guard — the old rule targeted the now-removed .asset-graph class).
    expect(html).toContain(".asset-graph-wrap:fullscreen .login-graph");
    // The absolutely-positioned View/side panels must anchor to their own graph wrap — otherwise
    // they escape to the page and stay floating over other sections when you scroll away.
    expect(html).toMatch(/\.asset-graph-wrap\s*\{[^}]*position:\s*relative/);
  });

  it("toggles the graph View panel closed on a second click (no re-open regression)", async () => {
    const mod = await readFile(new URL("../../../public/js/graph-view.js", import.meta.url), "utf8");
    // The options-panel toggle must read purely off display==="none"; an `|| !p.style.display`
    // fallback misread the open ("") state as hidden and re-opened instead of closing.
    expect(mod).toContain('const show = p.style.display === "none";');
  });

  it("has no Ask-the-LLM panel: Watson takes free-form case questions", async () => {
    const html = dashboardClientSource();
    expect(html).not.toContain('id="sec-ask"');
    expect(html).not.toContain('id="askInput"');
    expect(html).not.toContain('id="askBtn"');
    expect(html).not.toContain("/ask`");
    expect(html).not.toContain('id="sec-watson"');
    expect(html).toContain('"/message"');
  });

  it("renders numbered, clickable citation footnotes for a finding's supporting events (#222)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("function citeEvents(");
    // Citations reuse the EXISTING jump-to-event mechanism (ev-jump + data-evid), not a new one.
    expect(html).toMatch(/function citeEvents[\s\S]{0,400}class="ev-jump/);
    expect(html).toContain("Cited events");
    // Findings prefer their own relatedEventIds, falling back to the events that back-link to them
    // (older findings persisted before this field existed).
    expect(html).toMatch(/f\.relatedEventIds[\s\S]{0,200}suppEventsByFinding\[f\.id\]/);
  });

  it("offers per-source enrichment selection (local/external) via a modal", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="enrichOverlay"');
    expect(html).toContain("openEnrichModal");
    expect(html).toContain('class="enrich-cb"');
    expect(html).toContain("OPSEC-safe");
    expect(html).toContain("anyConfigured");
  });

  it("wires investigator comments (chip + modal + author name) to /comments", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("commentChip");
    expect(html).toContain('id="commentOverlay"');
    expect(html).toContain('id="settingsInvestigator"'); // moved to Settings modal
    expect(html).toContain("/comments");
    expect(html).toContain("comments_changed"); // live-sync over the WS
  });

  it("makes sections drag-reorderable (grip + persisted order), inserting a missing section at its canonical slot", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("setupReorder");
    expect(html).toContain("drag-grip");
    expect(html).toContain('"dfir.sectionsOrder"'); // unified section-order store (#6 — drag + Settings agree)
    // A section missing from a saved order is inserted at its CANONICAL slot (right after its nearest
    // already-placed sibling) rather than dumped at the end — so a panel keeps its place even against
    // an older saved order that predates it.
    expect(html).toContain("getEffectiveOrder");
    expect(html).not.toContain("new/unknown sections go to the end");
  });

  it("marks the layout Custom on a manual drag reorder, so a page refresh doesn't re-apply the active dashboard-view preset over it", async () => {
    // The two drag-reorder sites live in DIFFERENT files — the section grip, now in
    // js/dashboard-collapsible.js, and the Settings section-list in js/dashboard-section-order.js —
    // so an offset measured across the concatenation is meaningless. Each is checked inside its own
    // source, whitespace-collapsed because prettier wrapped the guard across two lines.
    const flat = (t: string) => t.replace(/\s+/g, " ");
    const page = flat(
      await readFile(new URL("../../../public/js/dashboard-collapsible.js", import.meta.url), "utf8"),
    );
    const order = flat(
      await readFile(new URL("../../../public/js/dashboard-section-order.js", import.meta.url), "utf8"),
    );
    // keepReveals is part of the call, not noise: a reorder is not a layout change, so it must NOT
    // clear the palette's in-memory reveal set (js/dashboard-section-order.js) — the analyst may be
    // dragging the very panel they revealed, and it would vanish under the cursor.
    const markCustom =
      'if (typeof applyDashboardView === "function") applyDashboardView(null, { persist: true, rerender: false, keepReveals: true, });';
    // Exactly one site in each file, and nowhere else.
    expect(page.split(markCustom).length - 1, "the section-grip site").toBe(1);
    expect(order.split(markCustom).length - 1, "the Settings section-list site").toBe(1);

    const near = (hay: string, dropNeedle: string, limit: number, what: string) => {
      const drop = hay.indexOf(dropNeedle);
      expect(drop, `${what}: the reorder call itself is missing`).toBeGreaterThan(-1);
      const mark = hay.indexOf(markCustom, drop);
      expect(mark, `${what}: nothing marks the layout Custom after the reorder`).toBeGreaterThan(drop);
      expect(mark - drop, `${what}: not the very next thing the handler does`).toBeLessThan(limit);
    };
    // Whitespace-collapsed needle: prettier wraps this call across three lines in the module, and
    // the previous exact-spacing form only held while it lived in dashboard.html, the one file
    // prettier does not format.
    near(page, 'saveSectionsOrder( [...main.querySelectorAll(":scope > section[id]")]', 600, "grip");
    near(order, 'saveSectionsOrder( [...container.querySelectorAll(".sec-check")]', 400, "settings");
  });

  it("offers a unified multi-file import (images → /captures, data → /import)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="importBtn"');
    expect(html).toContain('id="importFile"');
    expect(html).toContain("multiple"); // multi-select enabled
    expect(html).toContain('fetch("/captures"'); // images go through the capture ingest path
    const markup2 = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    expect(markup2).toContain("readAsDataURL"); // base64-encodes each image
    expect(html).toContain("/import"); // data files are auto-detected + routed
    // Restored minimum-severity floor: the import prompts once and forwards the chosen floor.
    expect(html).toContain("Minimum severity to import");
    expect(html).toContain("minSeverity");
  });

  it("wires the report-template editor (Settings) and the per-case template picker (#60)", async () => {
    const html = dashboardClientSource();
    // Settings → Report Templates tab + editor controls
    expect(html).toContain('data-stab="reports"');
    expect(html).toContain('id="stab-reports"');
    expect(html).toContain('id="rtPicker"');
    expect(html).toContain('id="rtSections"');
    expect(html).toContain('id="rtSaveBtn"');
    expect(html).toContain("/report-templates"); // CRUD endpoint
    expect(html).toContain("loadReportTemplates");
    // Per-case picker in Case Details, wired to the per-case selection endpoint
    expect(html).toContain('id="rm-reportTemplate"');
    expect(html).toContain("/report-template");
    expect(html).toContain("saveCaseTemplate");
  });

  it("wires the hunting-profile panel + records suggested-hunt deploys via deploy-hunt (#157)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="sec-huntprofile"');
    expect(html).toContain('id="huntProfile"');
    expect(html).toContain("loadHuntProfile");
    expect(html).toContain("/hunt-outcomes"); // GET the per-case profile
    expect(html).toContain("/velociraptor/deploy-hunt"); // suggested-hunt deploys are recorded
    expect(html).toContain("hp-collect"); // pending hunts offer a "Collect now" affordance
    expect(html).toContain("hp-toggle"); // profile rows expand to show the hunt's result rows
    expect(html).toContain("/velociraptor/hunt-rows"); // on-demand results fetch for the profile
    expect(html).toContain("hp-collect-inline"); // live-preview banner offers Collect when not yet imported
    expect(html).toContain("not imported into the case yet");
    expect(html).toContain("vhs-regen"); // fleet hunts offer a per-card Regenerate (like playbook)
    expect(html).toContain("regenVeloHunt");
  });

  it("offers fit and mouse-wheel zoom for the asset graph (shared cytoscape toolbar)", async () => {
    const html = dashboardClientSource();
    const mod = await readFile(new URL("../../../public/js/graph-view.js", import.meta.url), "utf8");
    // The bespoke zoom in/out/reset buttons were replaced by the toolbar's Fit button plus
    // cytoscape's built-in mouse-wheel zoom (configured via wheelSensitivity in the module).
    expect(html).toContain('id="assetFit"');
    expect(mod).toContain("wheelSensitivity");
  });

  it("pre-places Cytoscape's stylesheet id so the CSP never blocks an injected style (#1961)", async () => {
    // Cytoscape injects an un-nonced style element unless an element with this id already exists.
    // The dashboard CSP blocks that injection, so the id sits on the served panels stylesheet.
    const ID = "__________cytoscape_stylesheet";
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const tags = [...html.matchAll(new RegExp(`<[^>]*id="${ID}"[^>]*>`, "g"))];
    expect(tags).toHaveLength(1);
    const tag = tags[0];
    expect(tag.index).toBeLessThan(html.indexOf("/vendor/cytoscape/cytoscape.min.js"));
    expect(tag[0]).toMatch(/^<link\b/);
    expect(tag[0]).toContain('rel="stylesheet"');
    const href = /href="([^"]+)"/.exec(tag[0])?.[1];
    expect(href).toBeDefined();
    expect(STATIC_ASSETS[href!]).toMatch(/^text\/css/);
    const css = await readFile(new URL(`../../../public${href}`, import.meta.url), "utf8");
    expect(css).toMatch(/\.__________cytoscape_container\s*\{\s*position:\s*relative;?\s*\}/);
    // Vendor contract pin: an upgrade that changes the skip check must fail here.
    const vendor = await readFile(
      new URL("../../../public/vendor/cytoscape/cytoscape.min.js", import.meta.url),
      "utf8",
    );
    expect(vendor).toContain(`getElementById("${ID}")`);
  });

  it("keeps the slow wheel zoom and documents the accepted Cytoscape warning (#1961)", async () => {
    const mod = await readFile(new URL("../../../public/js/graph-view.js", import.meta.url), "utf8");
    expect(mod).toContain("wheelSensitivity: 0.2");
    expect(mod).toMatch(/custom wheel sensitivity[^\n]*\n(?:[^\n]*\n){0,4}[^\n]*wheelSensitivity: 0\.2/i);
  });

  it("has the hypotheses panel (#140) with CRUD wiring and the notebook→hypothesis bridge", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="sec-hypotheses"');
    expect(html).toContain('id="hypList"');
    expect(html).toContain('id="hypAddBtn"');
    expect(html).toContain("loadHypotheses");
    expect(html).toContain("/hypotheses"); // CRUD endpoint
    expect(html).toContain("hypPatch"); // inline status/assignee/notes PATCH
    expect(html).toContain("hypDelete");
    expect(html).toContain("hypotheses_changed"); // WS refresh
    expect(html).toContain("promoteToHypothesis"); // notebook → hypothesis bridge
    // The promote bridge must surface success/failure, never swallow it silently (a stale-server
    // 404 would otherwise look like a dead button).
    expect(html).toContain("promote failed:");
  });

  it("includes the geo panel, loader, leaflet include, and focus hook (#133)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="sec-geomap"');
    expect(html).toContain("function loadGeoMap");
    expect(html).toContain("/vendor/leaflet/leaflet.js");
    expect(html).toContain("function geoFocusIp");
    expect(html).toContain("/geo-map");
  });

  // The panel rendered its markers over an empty gray canvas for as long as it named a tile host
  // directly: Leaflet loads tiles as <img>, and the server sends `img-src 'self' data:`. The tile
  // template has to stay same-origin, and the operator's DFIR_GEOMAP_TILE_URL is resolved by the
  // proxy (routes/geoTiles.ts) rather than shipped to the browser.
  it("loads basemap tiles from this origin, never from a tile host directly (#133)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('GEO_TILE_URL = "/geo-tiles/{z}/{x}/{y}.png"');
    expect(html).toContain("L.tileLayer(GEO_TILE_URL");
    // The one remaining mention is the placeholder on the Settings field naming the default; the
    // client must not fetch from it.
    expect(html).not.toContain('L.tileLayer("https://');
    expect(html).not.toContain("geoMapTileUrl");
    // A dead tile server has to say so. A blank basemap and an empty world look identical.
    expect(html).toContain('tiles.on("tileerror"');
  });

  // A 440px strip cannot show a continent. Both fullscreen paths are asserted: the native API and
  // the class fallback for a browser that refuses it.
  it("can expand the geographic map to fullscreen (#133)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="geoFullscreenBtn"');
    expect(html).toContain('data-act="geoToggleFullscreen"');
    expect(html).toContain("function geoToggleFullscreen");
    expect(html).toContain("requestFullscreen");
    expect(html).toContain("geo-fullscreen");
    // Leaflet caches the container size, so a resized map draws the old size and leaves the rest
    // gray until it is told to re-measure.
    expect(html).toContain("invalidateSize()");
  });

  it("has the Playbook Match panel with per-step status and a jump to the evidencing event (#230)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="sec-playbook-match"');
    expect(html).toContain("function loadPlaybookMatch");
    expect(html).toContain("function renderPlaybookMatch");
    expect(html).toContain("/playbook-match");
    // Registered in the section list + both reload chains, or the panel silently goes stale.
    expect(html).toContain('{ id: "sec-playbook-match", label: "Playbook Match" }');
    expect(html).toContain("schedulePlaybookMatchReload");
    // Three per-step states, each visually distinct (#230 asks for matched/missing/out-of-order).
    expect(html).toContain("pm-matched");
    expect(html).toContain("pm-ooo");
    expect(html).toContain("pm-missing");
    // Click a matched step → the event that evidences it; an unobserved step → Evidence Gaps.
    expect(html).toContain('data-act="playbookJumpToEvent"');
    // The ACTIONS entry is in js/dashboard-data-act.js now, and prettier collapsed the column
    // alignment the inline block used. Whitespace-collapsed so the assertion stays about WHERE the
    // action routes rather than how it was aligned.
    const dispatchSrc = await readFile(
      new URL("../../../public/js/dashboard-data-act.js", import.meta.url),
      "utf8",
    );
    expect(dispatchSrc.replace(/\s+/g, " ")).toContain(
      "playbookJumpToEvent: (el) => jumpToEvent(el.dataset.id)",
    );
    expect(html).toContain('data-act="playbookJumpToGaps"');
    // The non-attribution caveat renders WITH the match, not as a tooltip.
    expect(html).toContain("not attribution");
  });

  it("renders an unobserved playbook step as its own Evidence Gaps item (#230)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('it.kind === "playbook_step"');
    expect(html).toContain("eg-playbook");
    expect(html).toContain("unobserved playbook step");
  });

  it("wires the mark-false-positive modal (reason/note/candidates/whitelist) (#227)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="fpOverlay"');
    expect(html).toContain('id="fpConfirmBtn"');
    expect(html).toContain('id="fpAskAiBtn"');
    expect(html).toContain("openFalsePositiveModal");
    expect(html).toContain("/false-positive/suggest");
    expect(html).toContain('id="sec-false-positive"');
  });

  it("renders each false-positive marker's reason in the False Positives panel (#227)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("function renderFalsePositives");
    // The reason field must actually be read and rendered, not just captured by the mark-FP modal.
    expect(html).toMatch(/m\.reason[\s\S]{0,200}esc\(m\.reason\)/);
  });

  it("visually distinguishes an already-marked-false-positive IOC in the main IOC list, independent of the Hide FP/no-intel toggle (#227)", async () => {
    const html = dashboardClientSource();
    // fpVals must be computed unconditionally (not just when the hideFpNoIntel lens is on), so a
    // marked-but-visible IOC (toggle off, or it also has enrichment data) can still show its state.
    // Since #876 the lenses live in DfirIoc.applyIocNoiseFilters and fpVals is handed to it as a
    // predicate — computed once, outside, and reused by the row rendering below.
    expect(html).toMatch(
      /const fpVals = fpIocValueSet\(\);[\s\S]{0,1200}isFalsePositive: i => fpVals\.has\(/,
    );
    expect(html).toContain("const isFp = fpVals.has(");
    // Struck-through value + an inline un-mark affordance, instead of an unmarked-looking row.
    expect(html).toMatch(/isFp[\s\S]{0,200}text-decoration:line-through/);
    expect(html).toMatch(/isFp[\s\S]{0,300}unfp-btn/);
  });

  it("renders an event-density heatmap above the timeline that buckets the full filtered set and zooms on click (#219)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain('id="timelineHeatmap"');
    expect(html).toContain('class="tl-heatmap"');
    expect(html).toContain("function computeTimelineHeatmapBuckets");
    expect(html).toContain("function renderTimelineHeatmap");
    expect(html).toContain("function zoomToTimeWindow");
    // Bucketed from the SAME `visible` array renderTimelineEvents computes (post-filter, pre-pagination
    // slice), not the paginated page or the raw unfiltered `ft` — so density reflects every active filter
    // and the full dataset across all pages, not just the current page.
    expect(html).toMatch(/visible = sortTimelineEvents\(visible\);\s*\n\s*renderTimelineHeatmap\(visible\)/);
    // Click-to-zoom reuses the same time-window path as the search-bar date filters. This used to
    // be asserted as `filterFrom = fromIso` inside zoomToTimeWindow; both now commit through the
    // owner (#415 tier 2), so BOTH sides of "the same path" are named rather than implied.
    expect(html).toMatch(/zoomToTimeWindow[\s\S]{0,600}DfirTimelineView\.setTimeWindow\(fromIso, toIso\)/);
    expect(html).toMatch(/function applyTimeRange[\s\S]{0,200}DfirTimelineView\.setTimeWindow\(/);
    // Each bar carries its own bucket window for the zoom. This used to be an inline
    // onclick="zoomToTimeWindow('${from}','${to}')"; inline handlers are now blocked by the CSP
    // (script-src), so the window rides in data-* and the click is dispatched from the ACTIONS table.
    expect(html).toMatch(/data-act="zoomToTimeWindow" data-from="\$\{from\}" data-to="\$\{to\}"/);
    // Bars colored by the bucket's worst severity, reusing the existing severity color palette.
    expect(html).toContain("KC_SEV_COLOR[b.maxSeverity]");
    // Mobile: collapses to a thin sparkline instead of the full-height bars.
    expect(html).toMatch(/@media \(max-width: 768px\)[\s\S]{0,80}\.tl-heatmap \{ height: 16px/);
    // A click must open the (possibly collapsed) filter panel — otherwise the Clear button and the
    // populated from/to fields it reveals stay invisible inside that hidden panel, leaving no
    // apparent way to undo the zoom.
    expect(html).toMatch(/function zoomToTimeWindow[\s\S]{0,700}setSearchBarOpen\(true, false\)/);
    // A persistent caption explains what the bars mean (not just a hover-only tooltip), and toggles
    // with the heatmap itself.
    expect(html).toContain('id="timelineHeatmapCaption"');
    // Window widened from 60 to 200: prettier wraps this guard across five lines now that it lives
    // in js/dashboard-heatmap.js, and the tight window only held while it was in dashboard.html —
    // the one file prettier does not format. Still asserts the caption hides in the SAME branch
    // that hides the heatmap, which is the behaviour that matters.
    expect(html).toMatch(/buckets\.length < 2\)[\s\S]{0,200}caption\.hidden = true/);
    expect(html).toMatch(/caption\.hidden = false/);
  });

  it("renders Watson-answer and Explain-Event citations as clickable jump-to-event footnotes, not plain text (#222)", async () => {
    const html = dashboardClientSource();
    expect(html).toMatch(/const cited = typeof citeEvents === "function" \? citeEvents\(ids\)/);
    expect(html).toMatch(/const cited = citeEvents\(result\.relatedEventIds\)/);
    // The old plain esc-and-join rendering must be gone, not just supplemented.
    expect(html).not.toContain('(a.relatedEventIds || []).map(esc).join(", ")');
    expect(html).not.toContain('(result.relatedEventIds || []).map(esc).join(", ")');
  });

  it("makes citation footnotes inside the Explain Event modal clickable, even though #explainOverlay lives outside <main> (#222)", async () => {
    const html = dashboardClientSource();
    // #explainOverlay must be OUTSIDE <main> (a sibling, not a descendant) — this is what makes the
    // <main>-scoped delegated .ev-jump handler blind to clicks inside it, and is the precondition
    // for needing a dedicated listener here.
    expect(html.indexOf('id="explainOverlay"')).toBeLessThan(html.indexOf("<main>"));
    // A dedicated click listener scoped to #explainOverlay must handle .ev-jump clicks by calling
    // jumpToEvent — mirroring the existing #explainOverlay backdrop-close listener right above it.
    expect(html).toMatch(
      /document\.getElementById\("explainOverlay"\)\.addEventListener\("click", \(e\) => \{\s*\n\s*const ejump = e\.target\.closest[\s\S]{0,200}jumpToEvent\(ejump\.getAttribute\("data-evid"\)\)/,
    );
  });

  it("cites the triggering finding(s) on each AI-suggested playbook hunt card, clickable (#222)", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("function citeFindings(");
    expect(html).toMatch(/function citeFindings[\s\S]{0,400}class="finding-jump/);
    // PlaybookHuntSuggestion (playbookHunt.ts) has NO relatedFindingIds field of its own — unlike
    // huntSuggest.ts's HuntSuggestion. `citeFindings(s.relatedFindingIds)` would always be "" (dead
    // code that only type-checks because JS has no runtime field check). The real citation must be
    // derived from the enclosing task's own (singular) relatedFindingId via playbookTasks.find(...).
    // Scoped to renderTaskHunts specifically — the sibling fleet-hunt panel legitimately DOES call
    // citeFindings(s.relatedFindingIds) (see the next test), so a file-wide assertion would be wrong.
    // The arrow's parens are optional here because prettier formats extracted modules and does not
    // format the inline block: the same code reads `t =>` in dashboard.html and `(t) =>` once it
    // moves to public/js. The assertion is about which collection the task is looked up in, so it
    // must not also pin whichever side of that move the code currently sits on.
    expect(html).toMatch(
      /function renderTaskHunts[\s\S]{0,3000}playbookTasks\.find\(\(?t\)? => t\.id === taskId\)/,
    );
    expect(html).toMatch(/function renderTaskHunts[\s\S]{0,3000}_pbhTask\.relatedFindingId/);
    expect(html).toMatch(/function renderTaskHunts[\s\S]{0,3000}citeFindings\(_pbhFindingIds\)/);
    expect(html).not.toMatch(/function renderTaskHunts[\s\S]{0,3000}citeFindings\(s\.relatedFindingIds\)/);
  });

  it("cites the triggering finding(s) on each AI-suggested fleet-hunt card (#222)", async () => {
    const html = dashboardClientSource();
    // Unlike the playbook-hunt suggestions above, HuntSuggestion (huntSuggest.ts) DOES carry a real,
    // AI-populated relatedFindingIds array — so the fleet-hunt panel can cite it directly.
    expect(html).toMatch(/function renderVeloHuntSuggest[\s\S]{0,2000}citeFindings\(s\.relatedFindingIds\)/);
    expect(html).toMatch(/citeFindings\(s\.relatedFindingIds\)[\s\S]{0,1200}class="vhs-card"/);
  });

  it("shows a per-case AI cost breakdown card in Settings → Diagnostics, fetched alongside /diagnostics", async () => {
    const html = dashboardClientSource();
    // The renderers moved to public/js/diagnostics-panel.js (#384) and are covered directly by
    // tests/reports/diagnosticsPanel.test.ts, which asserts far more than their presence. What
    // still belongs HERE is the wiring: the page must load that module and call into it.
    const panel = await readFile(new URL("../../../public/js/diagnostics-panel.js", import.meta.url), "utf8");
    expect(panel).toContain("function diagFmtCost(");
    expect(panel).toContain("function diagAiCostBucketRow(");
    expect(panel).toContain("function renderAiCostCard(");
    expect(panel).toContain('diagCard("AI cost — this case", rows)');
    expect(html).toContain('<script type="module" src="/js/diagnostics-panel.js">');
    // loadDiagnostics fetches /cases/:id/ai-cost in parallel with /diagnostics, scoped to the
    // currently-connected case, and passes it into renderDiagnostics for placement.
    expect(html).toMatch(
      /function loadDiagnostics\(\)[\s\S]{0,600}\/cases\/\$\{encodeURIComponent\(caseId\)\}\/ai-cost/,
    );
    expect(html).toMatch(/function loadDiagnostics\(\)[\s\S]{0,900}Promise\.all\(\[diagFetch, costFetch\]\)/);
    expect(html).toMatch(/renderDiagnostics\(j\.report, cost\)/);
    // Empty caseId must not attempt a fetch to a malformed URL — costFetch resolves to null instead.
    expect(html).toMatch(/const costFetch = caseId\s*\n\s*\? fetch/);
    // The card renders directly after "AI connectivity & config", not at the end of the panel.
    // Whitespace-tolerant around the `+`: this concatenation lived on one line while it was in the
    // inline block and prettier broke it across seven once the block moved to public/js. What the
    // assertion is about is ORDER — the cost card between aiCard and importers — and that survived
    // the move untouched, so pinning the one-line spelling would have failed for no reason.
    expect(html).toMatch(
      /function renderDiagnostics\(report, cost\)[\s\S]*aiCard\s*\+\s*window\.DfirDiagnostics\.renderAiCostCard\(cost\)\s*\+\s*importers/,
    );
  });

  it("keeps the support preview and download actions the same width", async () => {
    const html = dashboardClientSource();
    expect(html.match(/class="diag-support-action"/g)).toHaveLength(2);
    expect(html).toMatch(/\.diag-support-action\s*\{\s*min-width:\s*220px;/);
  });

  it("the bundle run form offers a time scope and a mapping preview", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("velo-timescope");
    expect(html).toContain("time-scope-preview");
    // Every preset the server understands must be offered, and "all time" must be the default.
    for (const p of ["24h", "7d", "30d", "90d"]) expect(html).toContain(`value="${p}"`);
    expect(html).toContain("All time");
  });

  it("the time-scope preview lets a wrong mapping be corrected and saved", async () => {
    const html = dashboardClientSource();
    expect(html).toContain("velo-ts-save");
    expect(html).toContain("time-scope-param-names");
    expect(html).toMatch(/velo-ts-p-start[\s\S]{0,400}velo-ts-p-end/);
  });

  it("the inline correction save seeds its body from the bundle's stored mapping, not from the rendered rows alone", async () => {
    const html = dashboardClientSource();
    // The route does a full REPLACE (see its doc comment), and only artifacts with a rendered row in
    // the CURRENT preview get a ".velo-ts-row" — an artifact whose saved correction has no rendered row
    // (e.g. an end-only correction under a relative preset) would silently lose its correction if the
    // save body were built from rows alone. Pin that the function starts from the cached bundle's
    // timeScopeParamNames before it ever touches ".velo-ts-row".
    expect(html).toMatch(
      /function veloSaveTimeScopeParamNames\(bundleId, out\)[\s\S]{0,300}_veloBundles[\s\S]{0,150}timeScopeParamNames[\s\S]{0,150}velo-ts-row/,
    );
  });

  it("anchors a custom time-scope's datetime-local inputs to UTC, not local wall-clock", async () => {
    const html = dashboardClientSource();
    // The datetime-local value has no timezone of its own; the server expects a full ISO instant, so
    // the client must append seconds + the Z offset rather than let Date parsing assume local time.
    expect(html).toMatch(
      /function veloTimeScopeBody\(form\)[\s\S]{0,600}return \{ start: start \+ ":00Z", \.\.\.\(end \? \{ end: end \+ ":00Z" \} : \{\}\) \};/,
    );
    // The UTC anchoring must not be hover-tooltip-only — an always-visible badge sits beside each input.
    expect(html).toMatch(/class="velo-ts-start"[\s\S]{0,250}>UTC</);
    expect(html).toMatch(/class="velo-ts-end"[\s\S]{0,250}>UTC</);
  });

  it("refuses to launch (and warns) when 'custom range…' is selected with no start date, instead of silently running unscoped", async () => {
    const html = dashboardClientSource();
    // veloTimeScopeBody alone can't distinguish "All time" from "custom but unfilled" — both return
    // undefined — so a dedicated check must gate both the preview and the actual launch.
    expect(html).toMatch(
      /function veloTimeScopeIncomplete\(form\)[\s\S]{0,200}=== "custom" && !form\.querySelector\("\.velo-ts-start"\)\.value/,
    );
    expect(html).toMatch(
      /function veloTimeScopePreview\(bundleId, form\)[\s\S]{0,200}veloTimeScopeIncomplete\(form\)\)[\s\S]{0,120}enter a start date to apply a custom time scope/,
    );
    expect(html).toMatch(
      /function veloRunBundle\(bundleId, form\)[\s\S]{0,400}veloTimeScopeIncomplete\(form\)\)[\s\S]{0,120}enter a start date to apply a custom time scope[\s\S]{0,20}return;/,
    );
  });

  it("guards the time-scope preview against out-of-order responses from rapid scope changes", async () => {
    // Whitespace-collapsed: this code moved to js/dashboard-velo-triage.js (#415 tier 3) and
    // prettier rewrapped both branches. The invariant is that BOTH the success and the error path
    // bail out when a newer request has superseded them — a stale response must not overwrite a
    // fresh preview — and that is independent of how the arrows are laid out.
    const html = dashboardClientSource().replace(/\s+/g, " ");
    expect(html).toContain("let veloTsPreviewSeq = 0;");
    // #2937: the same guards also drop an answer from before a case switch or a cancel (veloLive).
    expect(html).toMatch(
      /function veloTimeScopePreview[\s\S]{0,900}const mySeq = \+\+veloTsPreviewSeq, live = veloLive\(\);/,
    );
    expect(html).toMatch(
      /\.then\(\(\{ ok, j \}\) => \{ if \(mySeq !== veloTsPreviewSeq \|\| !live\(\)\) return;/,
    );
    expect(html).toMatch(/\.catch\(\(?e\)? => mySeq === veloTsPreviewSeq && live\(\) && /);
  });

  it("filters a bundle run by PICKING fleet labels, never by typing one", async () => {
    // A typed label that no client carries does not fail — Velociraptor matches nobody, so the hunt
    // launches, reports success and collects from nowhere. The run form must therefore offer the
    // labels the cached inventory really holds, and read the run's filter back off those checkboxes.
    //
    // Booleans, not toContain: a failure on the raw string prints the whole client source.
    const html = dashboardClientSource();
    expect(html.includes('placeholder="include labels (comma-sep)"'), "the free-text label box is gone").toBe(
      false,
    );
    expect(
      // The run form lives in js/dashboard-velo-collect.js and reads the fleet through the triage
      // module's accessor rather than its private binding — same snapshot, one owner.
      /const fleetLabels = veloFleetLabels\(veloClientsList\(\)\);/.test(html),
      "the run form's choices come from the cached fleet",
    ).toBe(true);
    expect(
      /\$\{veloLabelPickersHtml\(fleetLabels\)\}/.test(html) &&
        /veloLabelPickerHtml\("inc", labels, inc\) \+ veloLabelPickerHtml\("exc", labels, exc\)/.test(html),
      "both filters render as pickers over that set",
    ).toBe(true);
    expect(
      /const includeLabels = veloPickedLabels\(form, "inc"\);[\s\S]{0,120}const excludeLabels = veloPickedLabels\(form, "exc"\);/.test(
        html,
      ),
      "the launch reads the checked labels, so several can be sent at once",
    ).toBe(true);
  });

  it("renders the hunt job card's degraded time-scope coverage as explicitly unverified, not as zero", async () => {
    const html = dashboardClientSource();
    // A 0-of-N scoped count with degraded:true must read as "we couldn't check", never as "nothing
    // was scoped" — those are forensically different claims about the same collection.
    expect(html).toMatch(
      /const tsLine = job\.timeScope[\s\S]{0,700}job\.timeScope\.degraded[\s\S]{0,120}coverage unverified \(server reported no parameter metadata\)/,
    );
  });
});

// ── Deep pass (#204) ─────────────────────────────────────────────────────────
// The batched deep pass was API-only. Its floor is case-dependent (prompt rows scale with HOSTS,
// so no default is correct), the run costs many minutes and hundreds of thousands of tokens, and a
// run with failed batches read LESS of the case than its event count suggests. All three are why
// this needs a surface with a pre-flight table, a cancel affordance, and honest result reporting.
//
// NOTE: assert on a BOOLEAN, never `expect(html).toContain(...)` — a failure there prints the whole
// 1.4 MB file into the diff and crashes the vitest reporter before any result is shown.
describe("dashboard.html — deep pass", () => {
  const load = async () => dashboardClientSource();
  const has = (html: string, needle: string) => html.includes(needle);
  const matches = (html: string, re: RegExp) => re.test(html);

  it("puts the run behind a pre-flight table of what each floor would cost", async () => {
    const html = await load();
    expect(has(html, '<section id="sec-deep-pass"'), "section exists").toBe(true);
    expect(has(html, "/deep-pass/preview"), "calls the preview endpoint").toBe(true);
    // One row per floor showing the four numbers the analyst decides on.
    expect(matches(html, /function renderDeepPassFloors[\s\S]{0,600}f\.events/), "row shows events").toBe(
      true,
    );
    expect(matches(html, /function renderDeepPassFloors[\s\S]{0,800}f\.rows/), "row shows prompt rows").toBe(
      true,
    );
    expect(matches(html, /function renderDeepPassFloors[\s\S]{0,800}f\.batches/), "row shows batches").toBe(
      true,
    );
    expect(
      matches(html, /function renderDeepPassFloors[\s\S]{0,900}estimatedInputTokens/),
      "row shows estimated input",
    ).toBe(true);
  });

  it("tells the analyst when the last synthesis already read everything a deep pass could (#1457)", async () => {
    const html = await load();
    // The preview carries what the last synthesis read. When it dropped nothing for the size limit,
    // a deep pass re-reads the same rows or fewer: the panel says so and Run is off unless the
    // analyst ticks the override. A stale audit (timeline changed since) says so instead of guessing.
    expect(
      matches(html, /function renderDeepPassWorth[\s\S]{0,1200}nothing-new/),
      "handles nothing-new",
    ).toBe(true);
    expect(matches(html, /function renderDeepPassWorth[\s\S]{0,1600}stale/), "handles stale").toBe(true);
    expect(matches(html, /function renderDeepPassWorth[\s\S]{0,1600}gains/), "handles gains").toBe(true);
    expect(has(html, 'id="deepPassRunAnyway"'), "has a run-anyway override").toBe(true);
    // The verdict leads, in the analyst's words — the numbers only justify it.
    expect(has(html, "Deep pass will not help."), "states the no-benefit verdict outright").toBe(true);
    expect(has(html, "Deep pass will help."), "states the benefit verdict outright").toBe(true);
    expect(has(html, "Deep pass: benefit unknown."), "states the stale verdict outright").toBe(true);
  });

  it("keeps 'should I run one?' and 'what did the last one do?' together, each labelled", async () => {
    const html = await load();
    // The result card sits under the verdict line, above Run, so the two questions read as a pair.
    expect(
      matches(html, /id="deepPassWorth"[\s\S]{0,200}id="deepPassResult"[\s\S]{0,800}id="deepPassRun"/),
      "verdict, then result card, then Run",
    ).toBe(true);
    expect(has(html, "What did my last deep pass do?"), "the card names its question").toBe(true);
    // A synthesis that ran after the deep pass replaced its conclusions; the card must say so
    // instead of letting "N observations folded in" read as the current state.
    expect(
      matches(html, /function renderDeepPassResult[\s\S]{0,900}A synthesis ran after this deep pass/),
      "flags a superseded run",
    ).toBe(true);
    expect(
      matches(html, /function applyDeepPassGate[\s\S]{0,900}deepPassRunAnyway/),
      "the gate reads the override",
    ).toBe(true);
  });

  it("loads the preview lazily rather than on every state push", async () => {
    const html = await load();
    // AI-free but NOT CPU-free — it groups the whole graded timeline four times, so it is fetched
    // when the analyst opens the section (or asks for a refresh), never on each WS state broadcast.
    expect(matches(html, /#sec-deep-pass h2"\)[\s\S]{0,400}loadDeepPassPreview/), "loads on expand").toBe(
      true,
    );
    expect(has(html, 'id="deepPassRefresh"'), "has a refresh control").toBe(true);
  });

  it("never runs without an explicit floor", async () => {
    const html = await load();
    // The server refuses an unrecognised floor rather than reading everything; the UI must not
    // paper over that with a default of its own.
    // The jobs menu's Re-run passes the held run's floor as the one argument; no floor is still refused.
    expect(
      matches(html, /function runDeepPass\(floorOverride\)[\s\S]{0,1000}minSeverity/),
      "posts the floor",
    ).toBe(true);
    expect(
      matches(
        html,
        /function runDeepPass\(floorOverride\)[\s\S]{0,600}if \(!cid \|\| !floor\)[\s\S]{0,200}return;/,
      ),
      "no floor → no request",
    ).toBe(true);
  });

  it("shows failed batches as partial coverage instead of a clean run", async () => {
    const html = await load();
    expect(
      matches(html, /function renderDeepPassResult[\s\S]{0,2000}batchesFailed/),
      "reports batchesFailed",
    ).toBe(true);
    expect(
      matches(html, /function renderDeepPassResult[\s\S]{0,2000}partial coverage/i),
      "names it partial coverage",
    ).toBe(true);
    // A cancelled run wrote nothing — it must not read as a completed pass either.
    expect(
      matches(html, /function renderDeepPassResult[\s\S]{0,2000}r\.aborted/),
      "distinguishes a cancelled run",
    ).toBe(true);
  });

  it("keeps the last result across a reload, so batchesFailed can't vanish with the response body", async () => {
    const html = await load();
    expect(has(html, "dfir.deepPassResult"), "per-case storage key").toBe(true);
    expect(matches(html, /localStorage\.setItem\(deepPassResultKey\(/), "persists the result").toBe(true);
  });

  it("renders a refusal as guidance, not as a failure", async () => {
    const html = await load();
    // 400 = over the batch ceiling; its message already names a floor that would fit. 423 = the
    // case is closed/archived. Both are analyst-correctable, so neither is an error banner.
    expect(
      matches(html, /function runDeepPass[\s\S]{0,2000}r\.status === 400 \|\| r\.status === 423/),
      "handles both refusals",
    ).toBe(true);
    expect(
      matches(html, /function runDeepPass[\s\S]{0,2000}deepPassGuidance/),
      "routes them to guidance",
    ).toBe(true);
  });

  it("disables the run on the SYNTHESIS gate, not the vision one", async () => {
    const html = await load();
    // /health.aiEnabled is hasAiProvider() — the vision gate. The deep-pass route enforces
    // hasSynthesisProvider(), so gating the button on aiEnabled would offer a guaranteed 501.
    expect(has(html, "h.synthesisEnabled"), "reads the synthesis flag from /health").toBe(true);
    expect(has(html, "deepPassSynthesisEnabled"), "gates the run on it").toBe(true);
  });

  it("won't let a deep pass and a re-synthesis overwrite each other", async () => {
    const html = await load();
    // The job registry's `exclusive` flag only cancels jobs of the SAME kind, and the deep pass's
    // own final synthesize() is not registered as a "synthesis" job — so nothing on the server
    // stops a Re-synthesize started mid-run from racing the deep pass's write.
    expect(
      matches(html, /function applyHeavyAiJobLock[\s\S]{0,200}deepPassBusy\(\)/),
      "knows a deep pass is running",
    ).toBe(true);
    expect(
      matches(html, /function applyHeavyAiJobLock[\s\S]{0,400}"synthesize"/),
      "locks the synthesize button",
    ).toBe(true);
    expect(
      matches(html, /function deepPassJob\(\)[\s\S]{0,200}"deep-pass"/),
      "finds the deep-pass job in the registry",
    ).toBe(true);
  });

  it("cancels through the job registry rather than inventing its own control", async () => {
    const html = await load();
    expect(matches(html, /function cancelDeepPass[\s\S]{0,500}cancelJob\(/), "reuses cancelJob").toBe(true);
    expect(has(html, 'id="deepPassCancel"'), "has a cancel button").toBe(true);
  });

  it("carries a toolbar button with a ::before icon so it survives the icons-only collapse", async () => {
    const html = await load();
    expect(has(html, 'id="deepPassBtn"'), "toolbar button").toBe(true);
    expect(has(html, "#deepPassBtn::before"), "icon rule").toBe(true);
    // The icon must be in the shared sizing rule too, or ::before has no box to paint into.
    expect(
      matches(html, /#deepPassBtn::before[,\s][\s\S]{0,500}background: no-repeat center \/ contain;/),
      "sized by the shared rule",
    ).toBe(true);
  });

  it("registers the section for visibility settings", async () => {
    const html = await load();
    expect(
      matches(html, /SECTION_DEFS = \[[\s\S]{0,3000}id: "sec-deep-pass"/),
      "listed in SECTION_DEFS",
    ).toBe(true);
  });

  it("says so on the AI pill while it runs, instead of leaving it on 'ready'", async () => {
    const html = await load();
    // The route emits phase "deep-pass"; the pill must render that detail verbatim — and the branch
    // has to sit BEFORE the isIngest fallback, which would otherwise label the longest AI run in the
    // product "deterministic import — not AI" whenever live analysis is paused.
    expect(
      matches(html, /evt\.phase === "deep-pass"[\s\S]{0,120}setAi\("analyzing"/),
      "renders the deep-pass phase",
    ).toBe(true);
    expect(
      matches(
        html,
        /if \(evt\.phase === "deep-pass"\)[\s\S]{0,400}else if \(evt\.phase === "synthesizing"\)/,
      ),
      "checked before the ingest fallback",
    ).toBe(true);
  });
});

// Regression: every dashboard section must be switchable from Settings → section visibility.
// Found by /qa on 2026-07-23: sec-mem-nextsteps rendered on the dashboard but had no entry in
// SECTION_DEFS, so it was the one section an analyst could not hide. This guards the whole class
// rather than that single id — a newly-added <section id="sec-*"> now fails here until it is
// registered. Report: .gstack/qa-reports/qa-report-localhost-4773-2026-07-23.md
describe("dashboard.html — section visibility coverage", () => {
  const load = () => Promise.resolve(dashboardClientSource());

  it("registers every rendered section in SECTION_DEFS", async () => {
    const html = await load();
    const rendered = [...html.matchAll(/<section id="(sec-[a-z0-9-]+)"/g)].map((m) => m[1]);
    expect(rendered.length).toBeGreaterThan(30); // sanity: the scrape actually found the sections

    const defsBlock = html.match(/const SECTION_DEFS = \[([\s\S]*?)\n {4}\];/);
    expect(defsBlock, "SECTION_DEFS block").toBeTruthy();
    const registered = new Set([...defsBlock![1].matchAll(/id: "(sec-[a-z0-9-]+)"/g)].map((m) => m[1]));

    const missing = [...new Set(rendered)].filter((id) => !registered.has(id));
    expect(missing, `sections with no visibility toggle: ${missing.join(", ")}`).toEqual([]);
  });

  it("keeps a data-gated section hidden until its evidence exists, independent of the toggle", async () => {
    const html = await load();
    // The gate is declared closed in markup so the section can't flash before render() runs.
    expect(html).toMatch(/<section id="sec-mem-nextsteps" data-gate-open=""/);
    // Visibility is the AND of "the analyst can see this" and the data gate — not either one alone.
    // The left side gained the palette's in-memory reveal set (a jump must reach a panel the active
    // view hides), so it is now an OR; the gate stays ANDed OUTSIDE it, which is what this pins. A
    // reveal cannot open a closed gate.
    expect(html).toMatch(
      /\(isSectionVisible\(id, vis\) \|\| sessionRevealed\.has\(id\)\) &&\s*isSectionDataOpen\(el\)/,
    );
    // The memory-evidence check drives the gate and defers the actual display to applySectionsVis().
    expect(html).toMatch(/sec\.dataset\.gateOpen = hasMem \? "1" : "";[\s\S]{0,80}applySectionsVis\(\)/);
  });
});

describe("dashboard.html — Now investigator cockpit (#375)", () => {
  const load = async () => dashboardClientSource();

  it("is the default focused view and exposes actionable loading, error, review, and lead controls", async () => {
    const html = await load();
    expect(html).toContain('id="sec-now"');
    expect(html).toContain('const DEFAULT_DASHBOARD_VIEW_ID = "now"');
    expect(html).toContain("loadCockpit");
    expect(html).toContain("renderCockpit");
    expect(html).toContain("markCockpitReviewed");
    expect(html).toMatch(/function cockpitOpenTarget[\s\S]*applyDashboardView/);
    expect(html).toContain('data-question-id="${escAttr(q.id)}"');
    expect(html).toMatch(/function cockpitOpenTarget[\s\S]*jumpToHypothesis/);
    expect(html).toMatch(/function cockpitOpenTarget[\s\S]*jumpToQuestion/);
    for (const workspace of ["Timeline", "Hunt", "Evidence", "Intelligence", "Report"]) {
      expect(html).toContain(`>${workspace}</button>`);
    }
    for (const action of ["pin", "dismiss", "defer", "assign", "restore"]) {
      expect(html).toContain(`data-cockpit-action="${action}"`);
    }
    expect(html).toContain("Cockpit could not load");
    expect(html).toContain("Import evidence");
  });
});

describe("dashboard.html — help icon", () => {
  const load = async () => dashboardClientSource();

  it("links to the online user manual from the toolbar", async () => {
    const html = await load();
    expect(html).toMatch(/id="helpBtn"[^>]*href="https:\/\/hasamba\.github\.io\/DFIR-Companion\/manual\/"/);
    // Opens in a new tab without handing the manual a live window.opener reference.
    expect(html).toMatch(/id="helpBtn"[^>]*target="_blank"[^>]*rel="noopener noreferrer"/);
    // Icon-only control, so it needs an accessible name.
    expect(html).toMatch(/id="helpBtn"[^>]*aria-label="User manual"/);
  });

  it("sits immediately left of the settings gear and is styled to match it", async () => {
    const html = await load();
    expect(html).toMatch(/id="helpBtn"[\s\S]{0,1200}?<button id="settingsBtn"/);
    expect(html).toContain("#helpBtn { background: none;");
    expect(html).toContain("#helpBtn:hover");
  });
});

describe("dashboard.html — Compliance Impact panel (#336)", () => {
  const load = async () => dashboardClientSource();

  it("renders the disclaimer and the framework editions with the mapping, not beside it", async () => {
    const html = await load();
    // The caveat is built from the API's own `disclaimer` and prepended to every render path —
    // including the "nothing mapped" one, which is exactly where a reader might infer "no
    // obligations". Losing this turns a technical mapping into an apparent compliance verdict.
    expect(html).toMatch(/const caveat = d\.disclaimer \? `<div class="cmp-caveat">/);
    expect(html).toMatch(/el\.innerHTML = caveat \+ `<div class="cmp-empty">/);
    expect(html).toMatch(/Control identifiers drawn from: \$\{Object\.entries\(d\.frameworkVersions\)/);
  });

  it("shows a countdown only where the API returned a real deadline", async () => {
    const html = await load();
    // No deadline object -> no badge at all. Control cadences (back up, train) never carry one,
    // and nothing is computed until the analyst sets a discovery date.
    expect(html).toMatch(/function complianceDueBadge\(deadline\) \{\s*if \(!deadline\) return "";/);
    expect(html).toMatch(/row\.notification\s*\?[\s\S]{0,200}complianceDueBadge\(row\.deadline\)/);
    expect(html).toContain("no deadlines computed — no discovery date set");
  });

  it("distinguishes business-day clocks from calendar ones in the label", async () => {
    const html = await load();
    expect(html).toMatch(/row\.notification\.unit === "business" \? "business days" : "calendar time"/);
    // And states the legal trigger, so nobody reads the date as starting at a forensic timestamp.
    expect(html).toMatch(/from \$\{esc\(row\.notification\.from\)\}/);
  });

  it("sends the discovery date as an explicit UTC instant", async () => {
    const html = await load();
    // <input type="date"> yields YYYY-MM-DD; sending it bare would shift by a day per timezone.
    expect(html).toMatch(/discoveredAt: v \? `\$\{v\}T00:00:00\.000Z` : null/);
  });

  it("treats every framework ticked as no filter at all", async () => {
    const html = await load();
    // Storing an explicit full list would silently hide any framework added to the dataset later.
    expect(html).toMatch(/frameworks: checked\.length === boxes\.length \? null : checked/);
  });

  it("is registered as a section and reloads when case state changes", async () => {
    const html = await load();
    expect(html).toContain('{ id: "sec-compliance",   label: "Compliance Impact" }');
    // Loaded from the case-load panel table (it was a bare call before the progress bar landed).
    expect(html).toContain('["compliance", () => loadCompliance(caseId)]');
    // Confirming a finding is what makes an obligation appear, so a state push must refresh it.
    expect(html).toContain("scheduleComplianceReload()");
  });
});

// The Content-Security-Policy sends `script-src 'self' 'nonce-…'` with no 'unsafe-inline'. Under
// that policy an inline handler ATTRIBUTE is dead markup — the browser refuses to run it, and unlike
// a <script> block a nonce cannot rescue it. Reintroducing one therefore does not fail loudly; the
// control just silently stops working. These assertions are the guard against that.
describe("dashboard.html — CSP: no inline event handlers", () => {
  const load = () => Promise.resolve(dashboardClientSource());

  it("carries no inline on*= handler attributes at all", async () => {
    const html = await load();
    const found = [...html.matchAll(/\son[a-z]+\s*=\s*"/g)].map((m) => m[0].trim());
    expect(found).toEqual([]);
  });

  // TWO SOURCES ON PURPOSE. The controls are now emitted from two places — static markup in
  // dashboard.html and rendered markup in the helper modules #415 extracted (cockpitCardControls
  // is the first of those) — while the ACTIONS table that dispatches them stays inline. Scanning
  // only the HTML made three live cockpit controls read as dead entries. The invariant the test is
  // really about is that the two sides match, so the "used" side has to see everything that emits
  // a control, wherever it now lives.
  it("routes every control through data-act, with a matching ACTIONS entry for each", async () => {
    const used = new Set(
      [...dashboardClientSource().matchAll(/data-act="([A-Za-z0-9_]+)"/g)].map((m) => m[1]),
    );
    // ACTIONS moved to js/dashboard-data-act.js (#415 tier 3). The "used" side already reads
    // dashboardClientSource(), which spans the page and every dashboard-*.js it tags, so only the
    // "defined" side needed re-pointing. Indentation is not pinned: six spaces in the inline block,
    // four inside the module's IIFE.
    const dispatch = await readFile(
      new URL("../../../public/js/dashboard-data-act.js", import.meta.url),
      "utf8",
    );
    const block = dispatch.split("const ACTIONS = {")[1].split(/\n\s*\};/)[0];
    const defined = new Set([...block.matchAll(/^\s+([A-Za-z0-9_]+):/gm)].map((m) => m[1]));
    expect(
      defined.size,
      "the ACTIONS table did not parse — every comparison below is vacuous",
    ).toBeGreaterThan(50);

    expect(used.size).toBeGreaterThan(50); // the conversion really happened
    expect([...used].filter((a) => !defined.has(a))).toEqual([]); // no control routes nowhere
    expect([...defined].filter((a) => !used.has(a))).toEqual([]); // no dead entries left behind
  });

  it("shows the attacker-session story view above the Forensic Timeline", async () => {
    const html = await load();
    // The section must sit ABOVE the timeline — the whole point is a layer you read first.
    expect(html.indexOf('id="sec-sessions"')).toBeGreaterThan(0);
    expect(html.indexOf('id="sec-sessions"')).toBeLessThan(html.indexOf('id="sec-timeline"'));
    expect(html).toContain('{ id: "sec-sessions",     label: "Attacker Sessions" }');
    // Clicking a card reuses the existing id-filter so the timeline shows exactly that session.
    expect(html).toMatch(/ses-card[\s\S]{0,400}filterTimelineToEventIds/);
    // Cards are re-derived on state change, like the sibling derived panels.
    expect(html).toContain("function scheduleSessionsReload()");
    expect(html).toMatch(/scheduleAnomaliesReload\(\); scheduleSessionsReload\(\)/);
  });

  it("never renders the unknown-host bucket as if it were a real machine", async () => {
    const html = await load();
    // A blank or literal "(unknown host)" in the host column reads as a hostname. It must render as
    // a stated absence, and must carry the caveat that the row can span more than one machine.
    expect(html).toMatch(/host not recorded/);
    expect(html).toMatch(/ses-unknown[\s\S]{0,400}may span more than one machine/);
  });

  it("states session size in ROWS, since that is what clicking the card filters to", async () => {
    const html = await load();
    // eventCount sums aggregated `count`, so a 1-row session can report 14 events. The card must
    // not promise 14 and then filter the timeline to 1.
    expect(html).toMatch(/const rows = \(s\.eventIds \|\| \[\]\)\.length;/);
    expect(html).toMatch(/s\.eventCount > rows \?[\s\S]{0,80}occurrences/);
  });

  it("drops a cached session summary when re-segmentation changes what that id means", async () => {
    const html = await load();
    // Session ids are positional, so "session-3" can become a different sitting after a re-derive.
    // A stale summary left on the card would caption the wrong session.
    expect(html).toMatch(/still\.label !== cached\.label[\s\S]{0,60}sessionSummaries\.delete/);
  });

  // MARKUP, not behaviour — so this one reads dashboard.html ALONE. Scanning the whole client
  // source finds `<script` inside the extracted modules' own comments and fails on prose, which is
  // the trap dashboardClientSource()'s own docstring warns about.
  it("gives every inline <script> block a nonce placeholder for the server to stamp", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    // Every <script> that is not a src= include must be nonced, or the CSP drops it.
    const inlineOpeners = [...html.matchAll(/<script(?![^>]*\ssrc=)[^>]*>/g)].map((m) => m[0]);
    expect(inlineOpeners.length).toBeGreaterThan(0);
    for (const tag of inlineOpeners) expect(tag).toContain('nonce="__CSP_NONCE__"');
  });
});

describe("dashboard.html — plain-English MCP investigations", () => {
  const load = () => Promise.resolve(dashboardClientSource());

  it("makes instruction and evidence the primary workflow", async () => {
    const html = await load();
    expect(html).toMatch(/id="mcpAgentPrompt"[\s\S]{0,300}Investigate this RAM dump/);
    expect(html).toContain('id="mcpAgentBtn"');
    expect(html).toContain("/mcp/agent-upload");
    expect(html).toContain("/mcp/agent");
  });

  it("keeps tool names and JSON arguments in an advanced manual fallback", async () => {
    const html = await load();
    expect(html).toMatch(
      /<details[^>]*>[\s\S]{0,300}<summary>Advanced: call one MCP tool manually<\/summary>/,
    );
    expect(html).toContain('id="mcpRunTool"');
    expect(html).toContain('id="mcpRunArgs"');
  });

  it("keeps long jobs visible and offers inline cancel and retry controls", async () => {
    const html = await load();
    expect(html).toContain('id="mcpRunCancelBtn"');
    expect(html).toContain('id="mcpRunRetryBtn"');
    expect(html).toContain("/cancel");
    expect(html).toContain("function resumeMcpJob()");
    expect(html).toContain("it may be stalled");
    expect(html).not.toMatch(/tries\s*<\s*600/);
  });

  it("keeps imported analysis visible in a case history", async () => {
    const html = await load();
    expect(html).toContain('id="mcpReportHistory"');
    expect(html).toContain("function loadMcpReports(");
    expect(html).toContain("/mcp/reports");
    expect(html).toContain("Imported and preserved in analysis history.");
  });

  it("exposes the configurable long-investigation timeout in Settings", async () => {
    const html = await load();
    expect(html).toContain('id="env-DFIR_MCP_AGENT_TIMEOUT_MS"');
    expect(html).toContain("default 3600000 (1 hour)");
    expect(html).toContain('fetch("/mcp/reconnect"');
  });
  it("drives the case-load overlay from real milestones, not a spinner (progress bar)", async () => {
    const html = await load();
    // The arithmetic lives in a testable module, not in this 24k-line file.
    expect(html).toContain('<script type="module" src="/js/case-load-progress.js"></script>');
    expect(html).toContain('id="caseLoadingBar"');
    expect(html).toContain('id="caseLoadingPct"');
    // Every stage the overlay claims is reported from the point that thing actually happened.
    expect(html).toMatch(/stage\("query"\)/);
    expect(html).toMatch(/stage\("download"\)/);
    expect(html).toMatch(/stage\("parse"\)/);
    expect(html).toMatch(/stage\("render"\)/);
    expect(html).toMatch(/stage\("lifecycle"\)/);
    // The body is read by hand rather than via r.json(): that is what yields a true download %.
    expect(html).toContain("readBodyWithProgress");
    // Arrow parens optional: this is the assertion that the r.json() shortcut has NOT come back, and
    // a negative pinned to one spelling stops catching it the moment the block moves to public/js
    // and prettier writes `(r) =>`.
    expect(html).not.toMatch(/\/state`, \{ signal: loadSignal \}\)\.then\(\(?r\)? => r\.json\(\)\)/);
  });

  it("paints the stage label before the phases that block the main thread", async () => {
    const html = await load();
    // JSON.parse and render() freeze repaint for as long as they run. Without a forced paint
    // first, their labels never appear until after the work finishes and the bar reads as hung.
    expect(html).toMatch(/await clpAfterPaint\(\);\s*\n\s*const state = JSON\.parse\(body\)/);
    // render() moved to a module (#415), so the call is guarded. The ORDER is what this pins.
    expect(html).toMatch(
      /await clpAfterPaint\(\);\s*\n\s*(?:typeof render === "function" && )?render\(state\)/,
    );
  });

  it("fires the loading failsafe on a stall rather than on a fixed deadline", async () => {
    const html = await load();
    // Re-armed on every stage transition, so a large case moving steadily through five stages is
    // no longer told it is stuck — and the message names the stage that actually stalled.
    expect(html).toContain("function armCaseLoadingStall()");
    expect(html).toMatch(/function clpStage\(stageId\)[\s\S]{0,300}armCaseLoadingStall\(\)/);
    expect(html).toMatch(/\$\{stuck\} — click to dismiss/);
    expect(html).not.toContain("Still loading — click to dismiss");
    // Dismissing still ABANDONS the in-flight load (#174), not merely hides the overlay.
    expect(html).toMatch(
      /function abandonCaseLoad\(statusText\)[\s\S]{0,200}connectAbortController\.abort\(\)/,
    );
    // And the overlay is escapable from the first frame, not only after the 15s stall timer has
    // turned the backdrop into a click target.
    expect(html).toContain('id="caseLoadingCancel"');
    expect(html).toMatch(/getElementById\("caseLoadingCancel"\)[\s\S]{0,120}onclick = dismissCaseLoading/);
    // Cancelling takes the case back out of the URL too. Leaving ?caseId= behind would send a
    // refresh straight back into the load the analyst just walked out of. Asserted by its
    // distinctive argument rather than by distance from `function dismissCaseLoading()` — the
    // other replaceState on this path writes ?caseId=, so pathname+hash names this one uniquely.
    expect(html).toMatch(
      /history\.replaceState\(\s*null,\s*"",\s*location\.pathname \+ location\.hash,?\s*\)/,
    );
  });

  it("retires the live case when a load is cancelled, not just its fetches", async () => {
    const html = await load();
    // The abort controller covers FETCHES ONLY. proceedConnect also opens a WebSocket and starts a
    // 5s capture-count poll, and both used to outlive cancellation — the socket kept pushing
    // `state` (which rendered, because activeCaseId still named the cancelled case) and ~25 other
    // message types that each re-fetch a panel.
    //
    // Asserted on the statements themselves rather than by distance from the function name: the
    // reasoning above lives in the code as comments, so a character budget here measures how much
    // was explained, not what was done.
    expect(html).toMatch(/if \(typeof retireCount === "function"\) retireCount\(\);\s*activeCaseId = null;/);
    // ...and the poller it calls really does forget the case, rather than only pausing. stopCount
    // leaves countUpdate closed over the old id, which visibilitychange would resurrect.
    expect(html).toMatch(/function retireCount\(\)\s*\{\s*stopCount\(\);\s*countUpdate = null;\s*\}/);
    // Handlers come off BEFORE close(): onclose writes "disconnected" into the same status line
    // the cancel message claims, and close() fires it asynchronously — so an attached handler
    // overwrites the explanation a beat later.
    // Since #1675 that detach lives in js/dashboard-live-socket.js, which cancel reaches through
    // closeCaseSocket() — so a retry already scheduled is dropped with it.
    expect(html).toMatch(/sock\.onclose = null;[\s\S]{0,160}sock\.close\(\)/);
    expect(html).toMatch(/closeCaseSocket\(\);\s*if \(typeof retireCount === "function"\) retireCount\(\);/);
  });

  it("drops a case-scoped state push when no case is active", async () => {
    const html = await load();
    // The guard must reject on a NULL activeCaseId, not fall through it. Cancelling clears the
    // active case, so `activeCaseId &&` in front of the comparison would have made the guard
    // permissive at exactly the moment it matters — every case-scoped state would paint onto a
    // dashboard the analyst had just emptied.
    expect(html).toMatch(/if \(rawState && rawState\.caseId && rawState\.caseId !== activeCaseId\) return;/);
    expect(html).not.toMatch(/rawState\.caseId &&\s*activeCaseId &&/);
  });

  it("tracks the secondary panels to completion after the overlay hides", async () => {
    const html = await load();
    expect(html).toContain('id="panelProgressBar"');
    expect(html).toContain("const CASE_PANEL_LOADERS = [");
    // Whitespace-tolerant for the same reason as the DELETE call above: prettier wraps this call
    // now that it carries options, and an exact-spacing assertion would fail for a reformat
    // rather than for a behaviour change. #2854: hidden sections' heavy panels are filtered out first.
    expect(html).toMatch(/runPanelLoaders\(\s*(?:[^\n]*\.eagerOnly\()?CASE_PANEL_LOADERS/);
    // Generation-guarded like the state load (#174): an abandoned case must not paint the strip
    // for the case now on screen.
    expect(html).toMatch(/panelGen === _panelLoadGen/);
    // Still works with the module absent — the load must never depend on the bar.
    expect(html).toMatch(/for \(const \[, run\] of CASE_PANEL_LOADERS\)/);
  });

  it("lets the analyst abandon a big case's panel fan-out and act during it", async () => {
    const html = await load();
    // The panels run on the SAME abort generation as state/lifecycle, so dismissing the overlay
    // or switching cases cancels them too. Without this the ~60 requests outlived the case they
    // belonged to and went on occupying the browser's connection pool.
    expect(html).toMatch(
      /runPanelLoaders\(\s*(?:[^\n]*\.eagerOnly\()?CASE_PANEL_LOADERS[\s\S]{0,600}signal: loadSignal/,
    );
    // And they are capped below the six-connection HTTP/1.1 limit, so lanes stay free for
    // whatever the analyst does next while a big case loads.
    expect(html).toMatch(
      /runPanelLoaders\(\s*(?:[^\n]*\.eagerOnly\()?CASE_PANEL_LOADERS[\s\S]{0,600}concurrency: PANEL_LOAD_CONCURRENCY/,
    );
    expect(html).toMatch(/const PANEL_LOAD_CONCURRENCY = [1-5];/);
  });

  it("opens a case on load only when the URL asked for one", async () => {
    const html = await load();
    // Anchored on the code rather than on `function restore()`, so the assertion measures the
    // branch and not the length of the comment explaining it.
    //
    // An explicit ?caseId= still opens — deep links, bookmarks, and refreshing a session that is
    // already in a case all depend on it.
    expect(html).toMatch(/if \(fromUrl\)\s*\{[\s\S]{0,120}connect\(\)/);
    // The REMEMBERED case is pre-filled into the picker and nothing more. Landing on a bare
    // /dashboard must not drag the analyst into the last case's load before they can choose.
    // Since #2399 that pre-fill is a pick (setCasePick via choose()), not a write to #caseId, so
    // nothing reads the remembered case as loaded either.
    expect(html).toMatch(/else if \(remembered\)\s*\{\s*choose\(remembered\);\s*\}/);
    // The two reads are separate: the one that can auto-open comes from the URL, never from
    // storage. This is the regression that must not come back. Whitespace-tolerant for the same
    // reason as the DELETE call at the top of this file — prettier wraps these declarations now
    // that they live in a module, and an exact-spacing regex would fail for a reformat.
    expect(html).toMatch(/const fromUrl = \(\s*new URLSearchParams\(location\.search\)\.get\("caseId"\)/);
    expect(html).toMatch(/const remembered = \(\s*localStorage\.getItem\("dfir\.caseId"\)/);
  });
});

// Four defects from one end-to-end UI QA pass of 0.36.0, all in the page shell rather than in any
// panel's logic: #880 (no viewport), #882 (no visible loading state), #879 (view picker is
// mouse-only) and #884 (toolbar reflow shifts main).
describe("dashboard page shell", () => {
  it("declares a viewport so the responsive CSS actually runs — #880", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    // Without this every phone lays the page out at 980px and scales the result down to ~0.38,
    // which also means no narrow breakpoint in the stylesheet has ever executed in a browser.
    expect(html).toMatch(/<meta\s+name="viewport"\s+content="width=device-width,\s*initial-scale=1"/);
  });

  it("paints a loading state before the app is ready — #882", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    // The blank window is deliberate: safe-dom hides <body> until it has hydrated styles, to avoid
    // a flash of unstyled content. That is right, but on a slow link it means nothing at all is on
    // screen for the best part of a minute. The splash has to survive that same rule, so it needs
    // its own visibility, and it must be plain markup — no JS runs this early.
    expect(html).toContain('id="bootSplash"');
    expect(html).toMatch(/html\[data-safe-dom\][^{]*#bootSplash[^{]*\{[^}]*visibility:\s*visible/);
    expect(html).toMatch(/dfir-styles-ready[^{]*#bootSplash[^{]*\{[^}]*display:\s*none/);
  });

  it("gives the dashboard-view menu keyboard-operable entries — #879", () => {
    const src = dashboardClientSource();
    // Entries were bare <div>s with a click listener: no role, no tab stop, nothing operable for a
    // keyboard or a screen reader, under a trigger that announces itself as a menu.
    expect(src).toMatch(/<button[^>]+class="dv-item/);
    expect(src).toMatch(/role="menuitem"/);
    expect(src).toContain('role="menu"');
    // Arrow keys move between entries and Escape closes, as a menu is expected to behave.
    expect(src).toMatch(/ArrowDown/);
    expect(src).toMatch(/ArrowUp/);
    expect(src).toMatch(/dashViewMenuKeydown|Escape/);
  });
});

// Follow-ups from review of the page-shell batch.
describe("dashboard page shell — review follow-ups", () => {
  it("paints the splash before the parser-blocking module scripts", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    // 144 <script src> tags, none deferred. Markup placed after them is not parsed until every one
    // has downloaded and executed — which on a slow link is DOMContentLoaded, the exact moment the
    // splash is hidden again. Sitting after only safe-dom.js is what makes it visible at all.
    const splash = html.indexOf('id="bootSplash"');
    const firstModuleScript = html.indexOf('<script src="/js/dashboard-');
    expect(splash).toBeGreaterThan(-1);
    expect(firstModuleScript).toBeGreaterThan(-1);
    expect(splash).toBeLessThan(firstModuleScript);
  });

  it("moves focus into the view menu when it opens", () => {
    const src = dashboardClientSource();
    // The keydown handler is on the menu, so with focus left on the trigger the arrow keys never
    // reach it until the user presses Tab — the menu announces behaviour it does not have.
    expect(src).toMatch(/menu\.style\.display = "block"[\s\S]{0,400}focusFirstDashViewItem\(\)/);
  });
});

// Toolbar grouping (#1540). The six clusters are the only structure the analyst has for a row of
// ~25 controls, and every one of these assertions guards a way the structure can rot while the
// page still renders: a control drifting between clusters, a label duplicated or renamed away from
// its group, a label promoted into something focusable, or a cluster left with nothing but its own
// label to draw.
describe("the toolbar row is grouped and each group is named", () => {
  const TOOLBAR_GROUPS: ReadonlyArray<readonly [string, readonly string[]]> = [
    ["Case", ["connect", "newCaseBtn", "seedDemoBtn", "importCaseBtn", "lifecycleBtn"]],
    ["Modes", ["enrichToggle", "anonToggle", "aiToggle"]],
    ["AI", ["synthesize", "jevReviewBtn", "secondOpinion", "deepPassBtn", "deepReasoningLabel"]],
    ["Evidence", ["importBtn", "importUndoBtn", "importRedoBtn"]],
    ["Report", ["exportSelect", "pushSelect", "presentBtn"]],
    ["View", ["dashViewWrap", "toggleAll", "toggleSearchBar"]],
  ];
  // Controls that must stay OUTSIDE every group: the case identity fields, the hidden file inputs
  // and the trailing status/badge cluster. Grouping one of these would put a label over it.
  const UNGROUPED = [
    "casePicker",
    "caseId",
    "showArchivedToggle",
    "encryptedImportFile",
    "importFile",
    "reportLinks",
    "status",
    "aiStatus",
    "captureCount",
    "jobsMenu",
  ];

  const dashboardHtml = () => readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");

  /** The #toolbarMain row only — the scope row and the trailing gear/help cluster are not it. */
  function toolbarRow(html: string): string {
    const start = html.indexOf('<div id="toolbarMain"');
    const end = html.indexOf('<div id="themeMenu"', start);
    expect(start, "#toolbarMain not found").toBeGreaterThan(-1);
    expect(end, "the end of the toolbar row not found").toBeGreaterThan(start);
    return html.slice(start, end);
  }

  /** Each .tb-group's label and its inner markup, in document order, span nesting respected. */
  function groupsOf(row: string): { label: string; inner: string }[] {
    const found: { label: string; inner: string }[] = [];
    const open = /<span class="tb-group" data-tb-group="([^"]+)">/g;
    for (let m = open.exec(row); m; m = open.exec(row)) {
      const from = open.lastIndex;
      const token = /<span\b|<\/span>/g;
      token.lastIndex = from;
      let depth = 1;
      let t = token.exec(row);
      while (t && depth > 0) {
        depth += t[0] === "</span>" ? -1 : 1;
        if (depth === 0) break;
        t = token.exec(row);
      }
      expect(t, `the .tb-group for ${m[1]} is never closed`).not.toBeNull();
      found.push({ label: m[1], inner: row.slice(from, t!.index) });
    }
    return found;
  }

  it("wraps the row in the six named groups, in order", async () => {
    const groups = groupsOf(toolbarRow(await dashboardHtml()));
    expect(groups.map((g) => g.label)).toEqual(TOOLBAR_GROUPS.map(([label]) => label));
  });

  it("puts every listed control inside its own group and no other", async () => {
    const groups = groupsOf(toolbarRow(await dashboardHtml()));
    for (const [label, ids] of TOOLBAR_GROUPS) {
      const mine = groups.find((g) => g.label === label);
      expect(mine, `no group named ${label}`).toBeDefined();
      for (const id of ids) {
        const holders = groups.filter((g) => g.inner.includes(`id="${id}"`)).map((g) => g.label);
        expect(holders, `#${id} must sit in exactly the ${label} group`).toEqual([label]);
      }
    }
  });

  it("leaves the case fields, hidden inputs and status cluster ungrouped", async () => {
    const groups = groupsOf(toolbarRow(await dashboardHtml()));
    for (const id of UNGROUPED) {
      const holders = groups.filter((g) => g.inner.includes(`id="${id}"`)).map((g) => g.label);
      expect(holders, `#${id} must not be inside a group — a label would sit under it`).toEqual([]);
    }
  });

  it("draws each group's name exactly once, and only names groups that exist", async () => {
    const row = toolbarRow(await dashboardHtml());
    const labels = [...row.matchAll(/<span class="tb-group-label"[^>]*>([^<]+)<\/span>/g)].map((m) => m[1]);
    expect(labels.length, "one label per group, no more").toBe(TOOLBAR_GROUPS.length);
    expect([...labels].sort()).toEqual(TOOLBAR_GROUPS.map(([l]) => l).sort());
    // And each label sits in the group it names, rather than merely somewhere in the row.
    for (const group of groupsOf(row)) {
      expect(group.inner).toContain(`<span class="tb-group-label" aria-hidden="true">${group.label}</span>`);
    }
  });

  it("hides the labels from assistive tech — the buttons carry their own names", async () => {
    const row = toolbarRow(await dashboardHtml());
    const tags = [...row.matchAll(/<[a-z]+\b[^>]*class="tb-group-label"[^>]*>/g)].map((m) => m[0]);
    expect(tags).toHaveLength(6);
    for (const tag of tags) expect(tag, `${tag} must be aria-hidden`).toContain('aria-hidden="true"');
  });

  it("never makes a group label interactive", async () => {
    const row = toolbarRow(await dashboardHtml());
    const tags = [...row.matchAll(/<([a-z]+)\b[^>]*class="tb-group-label"[^>]*>/g)];
    expect(tags).toHaveLength(6);
    for (const [tag, name] of tags) {
      // A <button>/<a>/<input> label would land in the tab order between two real controls, and
      // aria-hidden on a focusable element is its own violation.
      expect(["button", "a", "input", "select", "textarea"]).not.toContain(name);
      expect(tag).not.toMatch(/\b(?:tabindex|href|onclick|role)=/);
    }
  });

  it("gives every group a control that nothing can hide, so no label is left stranded", () => {
    // A .tb-group-label is centred on its group with left:0/right:0, so a group whose controls
    // are ALL hidden collapses to zero width and the label's text spills out over its neighbour.
    // No CSS can see that: js/safe-dom.js turns `el.style.display = "none"` into a generated
    // class and strips the data-safe-style attribute, so :has() has nothing left to match on.
    //
    // The invariant is enforced here instead: every group keeps a member that neither ships
    // hidden nor has a runtime hide path, so the group is never empty and the case cannot arise.
    // Add a hide path to the last such member of a group and this test is what says so.
    const html = dashboardClientSource();
    /** Controls some module shows and hides. Each is toggled by `style.display` in public/js. */
    const HIDEABLE = new Set([
      "seedDemoBtn",
      "lifecycleBtn",
      "secondOpinion",
      "importUndoBtn",
      "importRedoBtn",
      "pushSelect",
    ]);
    // Guards the guard: a renamed control must not quietly drop out of the set above.
    for (const id of HIDEABLE) {
      expect(html, `#${id} is listed as hideable but no longer exists`).toContain(`id="${id}"`);
    }
    for (const [label, ids] of TOOLBAR_GROUPS) {
      expect(
        ids.filter((id) => !HIDEABLE.has(id)),
        `every control in the ${label} group can be hidden — its label would strand`,
      ).not.toEqual([]);
    }
  });
});
