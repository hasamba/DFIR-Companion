// GUARDRAIL: a new way into a case cannot be added without being driven or excused.
//
// importDoorwaySites.ts finds every call that hands a file to an importer, writes rows past it, or
// crosses the settle seam. Each must be listed here: driven by a doorway of importDoorways.ts, or
// excluded with the reason. A file that writes rows must also cross the seam, or name the file that
// does it for it; and every file that settles an import must hold the case's import section.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { caseRoutes } from "./routeInputHarness.js";
import { DOORWAYS, type Doorway } from "./importDoorways.js";
import { doorwaySites, NOT_EVIDENCE, routeHandlers, SRC } from "./importDoorwaySites.js";

type Cover = { via: readonly Doorway[] } | { excluded: string };

const via = (...doorways: Doorway[]): Cover => ({ via: doorways });
const excluded = (reason: string): Cover => ({ excluded: reason });

const VELO = "needs a Velociraptor server; tests/server/veloImportExternal*.test.ts drive it";
const HUNT = "needs a Velociraptor server; tests/server/huntCollect*.test.ts drive it";
const CLOUD = "needs a cloud provider; tests/server/cloudCollect*.test.ts drive it";
const FORMAT = "one format's own step inside a doorway; importPaths*.test.ts brings every format in";

/** Every "file callee" the source walk finds that hands on evidence or writes rows. */
const SITES: Record<string, Cover> = {
  "analysis/ingest/platformImports.ts superTimeline.append": excluded(FORMAT),
  "composition/importIngest.ts ingestMacLoginItemAdmitted": excluded("the binary login-item file"),
  "composition/importIngest.ts ingestStreamedAdmitted": via("push"),
  "composition/offlineCollectionRows.ts ingestVeloArtifactFile": excluded(
    "a large result file of an offline collection: tests/server/importOfflineCollection*.test.ts",
  ),
  "composition/offlineCollectionRows.ts ingestVeloArtifactMap": via("upload", "drop"),
  "composition/veloExternalIngest.ts ingestVeloArtifactFile": excluded(VELO),
  "composition/veloExternalIngest.ts ingestVeloArtifactMap": via("upload", "drop"),
  "composition/veloExternalIngest.ts ingestVeloUploads": excluded(VELO),
  "composition/veloMonitors.ts ingestMonitorRows": excluded("needs a Velociraptor server"),
  "composition/watsonVeloResultsWiring.ts ingestFlowRows": excluded("rows of a query Watson ran"),
  "integrations/velociraptor/aiAgentRuns.ts ingestVeloArtifactMap": excluded(VELO),
  "routes/aiAgentForensics.ts ingestVeloArtifactMap": excluded(VELO),
  "routes/importCloudStream.ts runDiskImportOf": excluded("importStreams*.test.ts drive it"),
  "routes/mcp.ts ingestMcpOutput": excluded("needs an MCP server"),
  "routes/velociraptor.ts importArtifactsUnderJob": excluded(VELO),
  "routes/velociraptor.ts importExternalUploads": excluded(VELO),
  "routes/velociraptor.ts ingestVeloArtifactMap": excluded(VELO),
  "routes/veloExternalHolds.ts ingestVeloUploads": excluded(VELO),
  "server.ts ingestVeloArtifactFile": excluded("wiring: hands the offline collection its ingest"),
  "server.ts ingestVeloArtifactMap": excluded("wiring, as above"),
  "composition/bulkImportSink.ts superTimeline.append": excluded(
    "the streamed Velociraptor batch sink; importStreams*.test.ts drives the streamed reader",
  ),
  "composition/dropFolder.ts ingestDropBinary": excluded(
    "the binary macOS login-item file; tests/server/dropFolderMacLoginItem.test.ts",
  ),
  "composition/dropFolder.ts ingestDropText": via("drop"),
  "composition/dropFolder.ts runDropToolAndIngest": excluded(
    "the drop folder's auto-run of a tool: the same runToolAndIngest that toolRun drives",
  ),
  "composition/dropHuntMember.ts ingestDropText": excluded(
    "one member of a dropped hunt export, through the same ingestDropText as `drop`",
  ),
  "composition/dropRetryCopy.ts ingestBinary": excluded("ingestDropBinary's own call"),
  "composition/dropRetryCopy.ts ingestStreamed": via("drop"),
  "composition/dropStreamed.ts ingestDiskFile": excluded(
    "the drop folder's streamed reader; importStreams*.test.ts compares it with the whole read",
  ),
  "composition/externalTools.ts ingestStreamed": via("toolRun", "toolUpload"),
  "composition/externalTools.ts runToolAndIngest": via("toolRun"),
  "composition/importDemote.ts superTimeline.append": excluded("the seam's own write"),
  "composition/importIngest.ts dispatchImport": via("push", "toolRun"),
  "composition/importIngest.ts pipeline.import*": via("upload", "push"),
  "composition/importIngestBatch.ts runDiskImport": via("drop"),
  "composition/importIngestDisk.ts runDiskImport": excluded("importStreams*.test.ts drives it"),
  "composition/importIngestTextBatch.ts dispatchImport": via("drop"),
  "composition/ruleUpdateRescan.ts ingestStreamed": excluded(
    "re-runs a local tool after a rule update and imports the delta through ingestStreamed, as `push`",
  ),
  "composition/socratesJobRunner.ts ingestStreamed": excluded(
    "needs a SO-CRATES server; ingestStreamed as `push`",
  ),
  "composition/veloExternalIngest.ts dispatchImport": excluded(VELO),
  "composition/veloExternalIngest.ts pipeline.import*": excluded(VELO),
  "composition/veloExternalIngest.ts superTimeline.append": excluded(VELO),
  "composition/veloHunts.ts dispatchImport": excluded(HUNT),
  "composition/veloHunts.ts pipeline.import*": excluded(HUNT),
  "composition/veloMonitors.ts ingestStreamed": excluded(
    "needs a Velociraptor server; ingestStreamed as `push`",
  ),
  "composition/veloSuperShare.ts superTimeline.append": excluded(VELO),
  "composition/watsonVeloResults.ts ingest": excluded("rows of a Velociraptor query Watson ran"),
  "composition/watsonVeloResultsWiring.ts ingestWatsonPaste": excluded(
    "Velociraptor rows brought in as a paste",
  ),
  "integrations/socrates/socratesPoller.ts ingest": excluded("needs a SO-CRATES server"),
  "integrations/velociraptor/monitorPoller.ts ingest": excluded("needs a Velociraptor server"),
  "routes/analysisRuns.ts dispatchImport": via("replay"),
  "routes/cloudCollectImporter.ts pipeline.import*": excluded(CLOUD),
  "routes/cloudCollectImporter.ts runDiskImport": excluded(CLOUD),
  "routes/crowdstrikeSiemImport.ts pipeline.import*": excluded(
    "needs the CrowdStrike API; tests/server/crowdstrike*.test.ts drive it",
  ),
  "routes/import.ts commitDedicatedImport": via("dedicated"),
  "routes/import.ts importFromHandle": via("path"),
  "routes/import.ts pipeline.import*": via("dedicated"),
  "routes/import.ts runDropToolAndIngest": excluded(
    "run-pending: the analyst's button for the drop folder's tool auto-run, same runToolAndIngest",
  ),
  "routes/import.ts runStored": via("text"),
  "routes/importCloudStream.ts pipeline.import*": excluded("importStreams*.test.ts drives it"),
  "routes/importCloudStream.ts runDiskImport": excluded("importStreams*.test.ts drives it"),
  "routes/importFromHandle.ts dispatchImport": via("upload", "path"),
  "routes/importFromHandle.ts runStoredFile": excluded("importStreams*.test.ts drives it"),
  "routes/importIris.ts commitDedicatedImport": excluded(FORMAT),
  "routes/importIris.ts pipeline.import*": excluded(FORMAT),
  "routes/importLeapp.ts commitDedicatedImport": excluded(FORMAT),
  "routes/importLeapp.ts pipeline.import*": excluded(FORMAT),
  "routes/importMacLoginItem.ts commitDedicatedImport": excluded(FORMAT),
  "routes/importMacLoginItem.ts pipeline.import*": excluded(FORMAT),
  "routes/importPlasoStream.ts pipeline.import*": excluded("importStreams*.test.ts drives it"),
  "routes/importRecovery.ts dispatchImport": excluded(
    "resume after a crash: no request reaches it; tests/server/importRecovery*.test.ts drive it",
  ),
  "routes/importRecovery.ts runDiskImport": excluded("resume after a crash, as above"),
  "routes/importRecovery.ts superTimeline.append": excluded("resume after a crash, as above"),
  "routes/importUpload.ts importFromHandle": via("upload"),
  "routes/importVeloStream.ts pipeline.import*": excluded("importStreams*.test.ts drives it"),
  "routes/importWazuh.ts commitDedicatedImport": excluded(FORMAT),
  "routes/importWazuh.ts pipeline.import*": excluded(FORMAT),
  "routes/importWindowsLogStream.ts pipeline.import*": excluded("importStreams*.test.ts drives it"),
  "routes/mcp.ts ingestStreamed": excluded("needs an MCP server; ingestStreamed as `push`"),
  "routes/pushNotify.ts ingestStreamed": via("push"),
  "routes/tools.ts runToolAndIngest": via("toolRun", "toolUpload"),
  "routes/watson.ts ingestWatsonPaste": via("paste"),
  "routes/watsonPasteIngest.ts dispatchImport": via("paste"),
};

/** Files that write rows and leave the settle to their caller. */
const SETTLED_BY: Record<string, string> = {
  "analysis/ingest/platformImports.ts": "routes/importCommit.ts",
  "composition/bulkImportSink.ts": "composition/importIngestDisk.ts",
  "composition/importDemote.ts": "routes/importSettle.ts",
  "composition/importIngestBatch.ts": "composition/importIngestBatchTail.ts",
  "composition/importIngestTextBatch.ts": "composition/importIngestBatchTail.ts",
  "composition/veloSuperShare.ts": "composition/veloExternalIngest.ts",
  "routes/importCloudStream.ts": "routes/importFromHandle.ts",
  "routes/importIris.ts": "routes/importCommit.ts",
  "routes/importLeapp.ts": "routes/importCommit.ts",
  "routes/importMacLoginItem.ts": "routes/importCommit.ts",
  "routes/importPlasoStream.ts": "routes/importFromHandle.ts",
  "routes/importRecovery.ts": "routes/importRowRecovery.ts",
  "routes/importVeloStream.ts": "routes/importFromHandle.ts",
  "routes/importWazuh.ts": "routes/importCommit.ts",
  "routes/importWindowsLogStream.ts": "routes/importFromHandle.ts",
};

/** Code that takes the case's import section: a call, so a comment or an unused field does not count. */
const HELD = /^(?!\s*(\/\/|\*)).*(importLock\??\.\w+\(|beginImportSection\()/m;

/** The seam and its wrappers, which are handed a section their caller holds. */
const SECTION_HELD_BY_CALLER = [
  "composition/importIngestBatchTail.ts",
  "composition/importIngestSettle.ts",
  "composition/veloHuntSettle.ts",
  "routes/importRowRecovery.ts",
];

/** POST routes whose path reads like an intake but brings no evidence in, or is not drivable. */
const ROUTES: Record<string, Cover> = {
  "/cases/:id/analysis-runs/:runId/replay": via("replay"),
  "/cases/:id/cloud-collect": excluded(CLOUD),
  "/cases/:id/drop/review/later/import": excluded("lets held drop files into the drop sweep, as `drop`"),
  "/cases/:id/iris-import": excluded("needs a DFIR-IRIS server; commits through commitDedicatedImport"),
  "/cases/:id/tagger/run": excluded("re-grades rows the case already holds"),
  "/cases/:id/drop/run-pending": excluded("runs the drop folder's tools: runToolAndIngest, as `toolRun`"),
  "/cases/:id/import": via("text"),
  "/cases/:id/import-binary": excluded("byte-native macOS login items only"),
  "/cases/:id/import-file": via("path"),
  "/cases/:id/import-upload": via("upload"),
  "/cases/:id/import/redo": excluded("steps back through what an import already brought in"),
  "/cases/:id/import/undo": excluded("steps back through what an import already brought in"),
  "/cases/:id/mcp/agent-upload": excluded("needs an MCP server"),
  "/cases/:id/mcp/preview/:jobId/import": excluded("needs an MCP server"),
  "/cases/:id/mcp/:serverId/run": excluded("needs an MCP server"),
  "/cases/:id/mcp/:serverId/run-upload": excluded("needs an MCP server"),
  "/cases/:id/push": via("push"),
  "/cases/:id/tools/:toolId/rescan": excluded("rule-update re-scan: needs a tool that has run"),
  "/cases/:id/tools/:toolId/run": via("toolRun"),
  "/cases/:id/tools/:toolId/run-upload": via("toolUpload"),
  "/cases/:id/velociraptor/collect": excluded(HUNT),
  "/cases/:id/velociraptor/import-external": excluded(VELO),
  "/cases/:id/watson/paste": via("paste"),
};
const INTAKE = /import|ingest|replay|rescan|upload|paste|collect$|\/run$|run-pending|\/push$/;
const DEDICATED = /^\/cases\/:id\/import-(?!file$|upload$|binary$)[a-z0-9-]+$/;

/** A call that puts rows into a case, by itself or through an importer. */
const writes = (c: { role: string; callee: string }): boolean =>
  c.role === "writer" || /dispatchImport|runDiskImport/.test(c.callee);

const read = (file: string): string => readFileSync(join(SRC, file), "utf8");
const readAll = (): string =>
  (readdirSync(SRC, { recursive: true }) as string[])
    .filter((f) => f.endsWith(".ts"))
    .map(read)
    .join("\n");

describe("no doorway goes undriven", () => {
  const sites = doorwaySites();
  const handing = sites.filter((s) => s.role !== "settle");
  const settling = new Set(sites.filter((s) => s.role === "settle").map((s) => s.file));

  it("lists every call that brings evidence in, and no call that is gone", () => {
    const found = handing.map((s) => `${s.file} ${s.callee}`);
    expect(
      found.filter((k) => !SITES[k]),
      "new doorway: add it to SITES, driven (add it to importDoorways.ts) or excluded with a reason",
    ).toEqual([]);
    expect(
      Object.keys(SITES).filter((k) => !found.includes(k)),
      "no longer in the code",
    ).toEqual([]);
  });

  it("lists every intake route", () => {
    const routes = caseRoutes()
      .filter((r) => r.method === "post" && INTAKE.test(r.path) && !DEDICATED.test(r.path))
      .map((r) => r.path);
    expect(routes.length).toBeGreaterThan(10);
    expect(routes.filter((r) => !ROUTES[r])).toEqual([]);
    expect(Object.keys(ROUTES).filter((r) => !routes.includes(r))).toEqual([]);
  });

  it("drives every doorway it names", () => {
    const named = new Set(
      [...Object.values(SITES), ...Object.values(ROUTES)].flatMap((c) => ("via" in c ? c.via : [])),
    );
    expect(DOORWAYS.filter((d) => !named.has(d))).toEqual([]);
  });

  it("sends every file that brings evidence in across the settle seam", () => {
    // An entry that only calls into another listed doorway writes nothing itself.
    const writers = new Set(handing.filter(writes).map((s) => s.file));
    const unsettled = [...writers].filter((f) => !settling.has(f) && !SETTLED_BY[f]);
    expect(unsettled, "rows written without settleForensicImport (routes/importSettle.ts)").toEqual([]);
    const stale = Object.keys(SETTLED_BY).filter((f) => !writers.has(f) || settling.has(f));
    expect(stale, "no longer needed in SETTLED_BY").toEqual([]);
    const seam = "routes/importSettle.ts";
    expect(Object.values(SETTLED_BY).filter((f) => f !== seam && !settling.has(f))).toEqual([]);
  });

  // A route added to a file that already has a doorway passes the file-wide checks, so each handler
  // is judged on its own.
  it("commits every dedicated route and every handler that writes rows through the seam", () => {
    const shared = (calls: readonly { callee: string; role: string }[]): boolean =>
      calls.some((c) => c.role === "settle" || c.callee === "commitDedicatedImport");
    const handlers = routeHandlers();
    const writing = handlers.filter((h) => h.calls.some(writes));
    expect(writing.length).toBeGreaterThan(20);
    expect(
      writing.filter((h) => !shared(h.calls)).map((h) => h.path),
      "writes rows without commitDedicatedImport or the settle seam",
    ).toEqual([]);
    const bare = handlers.filter((h) => DEDICATED.test(h.path) && !shared(h.calls)).map((h) => h.path);
    // The two login-item routes share one named handler, which commits.
    expect(bare.filter((p) => p !== "/cases/:id/import-mac-login-item")).toEqual([]);
  });

  it("skips no name that the code no longer calls", () => {
    const code = readAll();
    expect(Object.keys(NOT_EVIDENCE).filter((n) => !new RegExp(`\\b${n}\\(`).test(code))).toEqual([]);
  });

  it("holds the case's import section wherever an import is settled", () => {
    const open = [...settling].filter((f) => !HELD.test(read(f)) && !SECTION_HELD_BY_CALLER.includes(f));
    expect(open, "settles outside the per-case import lock (analysis/importLock.ts)").toEqual([]);
    const stale = SECTION_HELD_BY_CALLER.filter((f) => !settling.has(f) || HELD.test(read(f)));
    expect(stale).toEqual([]);
  });
});
