// #3872: a per-case state file that is not valid JSON must reach the analyst as a named
// StateFileCorruptError (the case, `state/<file>`, a fixed reason), never as the bare SyntaxError text.
// `readStateJson` (src/storage/stateFileCorrupt.ts) does that in one call. The stores below still parse
// their file by hand — `JSON.parse(await readFile(...))` inside a load that answers a missing file and
// rethrows everything else — so a damaged copy still surfaces as raw parser text.
//
// This list may only SHRINK. A new store must read through readStateJson (or readSideRows for a row
// list); converting a listed store means deleting its line here. caseStore.ts is not a per-case side
// store and stays listed on purpose.
import { readdir, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const SRC_DIR = fileURLToPath(new URL("../../src/", import.meta.url));

const STILL_RAW_PARSE = new Set([
  "analysis/aiAgentRunStore.ts",
  "analysis/aiAuthoredText.ts",
  "analysis/aiCost.ts",
  "analysis/ai/watson/chatStore.ts",
  "analysis/analysisRunStore.ts",
  "analysis/anonControl.ts",
  "analysis/anonDiscovered.ts",
  "analysis/anonEntities.ts",
  "analysis/cloudCoverage.ts",
  "analysis/cloudWeaknessStore.ts",
  "analysis/cockpitStore.ts",
  "analysis/collectorBuildStore.ts",
  "analysis/complianceControl.ts",
  "analysis/confidenceControl.ts",
  "analysis/customerExposure.ts",
  "analysis/customerStore.ts",
  "analysis/dropStatus.ts",
  "analysis/dwellWindowStore.ts",
  "analysis/falsePositive.ts",
  "analysis/findingSeverityRestore.ts",
  "analysis/huntClientLink.ts",
  "analysis/huntHeldStore.ts",
  "analysis/huntInventoryStore.ts",
  "analysis/huntOutcomeStore.ts",
  "analysis/huntRunSnapshotStore.ts",
  "analysis/importUndo.ts",
  "analysis/incidentTypeStore.ts",
  "analysis/iocAlias.ts",
  "analysis/iocAttributionStore.ts",
  "analysis/lateralPathDismiss.ts",
  "analysis/learnedPatternStore.ts",
  "analysis/pinnedFindings.ts",
  "analysis/playbookControl.ts",
  "analysis/playbookHuntStore.ts",
  "analysis/presidioPending.ts",
  "analysis/pushTokenStore.ts",
  "analysis/remediationBoundary.ts",
  "analysis/scope.ts",
  "analysis/secondOpinionStore.ts",
  "analysis/sensitiveLocation.ts",
  "analysis/servedLocation.ts",
  "analysis/sourceTrustStore.ts",
  "analysis/veloHuntStore.ts",
  "analysis/veloMonitorStore.ts",
  "enrichment/enrichControl.ts",
  "integrations/clickup/clickupExportStore.ts",
  "integrations/iris/irisExportStore.ts",
  "integrations/jira/jiraExportStore.ts",
  "integrations/notion/notionExportStore.ts",
  "integrations/servicenow/servicenowExportStore.ts",
  "integrations/socrates/socratesJobStore.ts",
  "integrations/tools/toolRunLedger.ts",
  "reports/aiAgentFiledRuns.ts",
  "reports/reportMeta.ts",
  "reports/reportReleaseStore.ts",
  "reports/reportTemplateControl.ts",
  "reports/reportVersionStore.ts",
  "reports/reportWorkflowStore.ts",
  "storage/caseStore.ts",
]);

/** Every *.ts under src/, as paths relative to src/. */
async function sourceFiles(dir = SRC_DIR, prefix = ""): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) found.push(...(await sourceFiles(join(dir, entry.name), rel)));
    else if (entry.name.endsWith(".ts")) found.push(rel);
  }
  return found;
}

/** A per-case store that parses its state file by hand and rethrows whatever is not a missing file. */
function parsesStateFileByHand(text: string): boolean {
  return (
    text.includes("stateDir(") &&
    /JSON\.parse\(\s*await readFile\(/.test(text) &&
    text.includes('"ENOENT"') &&
    /throw err;/.test(text)
  );
}

describe("per-case state stores read through readStateJson (#3872)", () => {
  it("no store outside the shrinking list parses its state file by hand", async () => {
    const offenders: string[] = [];
    for (const rel of await sourceFiles()) {
      if (parsesStateFileByHand(await readFile(join(SRC_DIR, rel), "utf8"))) offenders.push(rel);
    }
    const added = offenders.filter((f) => !STILL_RAW_PARSE.has(f));
    expect(added, "read these state files with readStateJson (src/storage/stateFileCorrupt.ts)").toEqual([]);
    const converted = [...STILL_RAW_PARSE].filter((f) => !offenders.includes(f));
    expect(converted, "these stores no longer parse by hand — delete their lines from the list").toEqual([]);
  });
});
