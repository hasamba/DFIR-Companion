import { describe, it, expect } from "vitest";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runDropSweep, type DropOutcome } from "../../src/composition/dropBatch.js";
import { createSweepRecorder } from "../../src/composition/dropIncremental.js";
import { buildSweepLogEntries, DROP_LOG_FILE } from "../../src/analysis/dropLog.js";
import {
  dropMoveFolder,
  stuckMoveNote,
  type DropFileStat,
  type DropMoveTo,
} from "../../src/analysis/dropScan.js";

// #3731: a file set aside on purpose (an Azure configuration snapshot) moves to _skipped/ and logs
// SKIPPED — never _failed/, never a failure record. Synthetic names only.

const REASON = "Skipped: Azure configuration snapshot (diagnostic settings), not an activity log.";
const stat = (relpath: string): DropFileStat => ({ relpath, size: 10, mtimeMs: 1 });

function deps(outcomes: Record<string, DropOutcome>, move: (rel: string, to: DropMoveTo) => Promise<void>) {
  const failures: string[] = [];
  return {
    failures,
    d: {
      caseId: "c1",
      dropDir: "/nonexistent-drop",
      processFile: async (f: DropFileStat) => outcomes[f.relpath],
      moveDropFile: async (_d: string, rel: string, to: DropMoveTo) => move(rel, to),
      forget: () => undefined,
      progress: () => undefined,
      resolveImportKind: () => "unknown",
      recordImportFailure: (name: string) => void failures.push(name),
    },
  };
}

describe("a skipped drop file (#3731)", () => {
  it("moves to _skipped/, is tallied as skipped — not failed, not imported — and records no failure", async () => {
    const moves: [string, DropMoveTo][] = [];
    const { d, failures } = deps(
      { "diag.json": { ok: false, skipped: REASON }, "a.json": { ok: true } },
      async (rel, to) => void moves.push([rel, to]),
    );
    const tally = await runDropSweep([stat("diag.json"), stat("a.json")], d);
    expect(moves).toContainEqual(["diag.json", "skipped"]);
    expect(tally.skipped).toEqual([{ relpath: "diag.json", reason: REASON }]);
    expect(tally.failed).toEqual([]);
    expect(tally.imported).toEqual(["a.json"]);
    expect(failures).toEqual([]);
  });

  it("a skip whose move fails says it stays in drop/ and still names _skipped/ as its place", async () => {
    const { d } = deps({ "diag.json": { ok: false, skipped: REASON } }, async () => {
      throw new Error("locked");
    });
    const tally = await runDropSweep([stat("diag.json")], d);
    expect(tally.failed).toEqual([]);
    expect(tally.skipped?.[0].reason).toBe(`${REASON}; ${stuckMoveNote("skipped", "locked")}`);
    expect(stuckMoveNote("skipped", "locked")).toContain("_skipped/");
    expect(dropMoveFolder("skipped")).toBe("_skipped");
    expect(dropMoveFolder(true)).toBe("_processed");
    expect(dropMoveFolder(false)).toBe("_failed");
  });

  it("logs one SKIPPED line per skipped file, once across flushes", async () => {
    const { entries } = buildSweepLogEntries(
      { imported: [], failed: [], pendingRawInputs: [], skipped: [{ relpath: "diag.json", reason: REASON }] },
      new Set(),
    );
    expect(entries).toEqual([{ status: "SKIPPED", relpath: "diag.json", reason: REASON }]);

    const dropDir = await mkdtemp(join(tmpdir(), "dfir-drop-skip-"));
    const rec = createSweepRecorder({
      caseId: "c1",
      dropDir,
      loggedPending: new Set(),
      setLoggedPending: () => undefined,
      log: () => undefined,
    });
    const tally = {
      imported: [],
      submitted: [],
      failed: [],
      warned: [],
      pendingRawInputs: [],
      skipped: [{ relpath: "diag.json", reason: REASON }],
    };
    await rec.flush(tally);
    await rec.flush(tally);
    const lines = (await readFile(join(dropDir, DROP_LOG_FILE), "utf8")).trim().split("\n");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/SKIPPED\s+diag\.json\s+— Skipped: Azure configuration snapshot/);
  });
});
