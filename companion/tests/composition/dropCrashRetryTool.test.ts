import { describe, expect, it, vi } from "vitest";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createExternalTools, type ExternalToolsDeps } from "../../src/composition/externalTools.js";
import type { AppOptions } from "../../src/composition/appOptions.js";
import { loadToolConfig, type ToolConfig, type ToolId } from "../../src/integrations/tools/toolConfig.js";
import type { ToolRunner } from "../../src/integrations/tools/toolRunner.js";
import { DIE_HERE, dropCrashWorld, dropIncarnation, type DropCrashWorld } from "../helpers/dropCrashWorld.js";

// #3901: a raw file the drop folder hands to an auto-run tool. The tool ran, its output was stored
// and merged, then the server stopped before the file left drop/. The retry runs the tool again; when
// the output is the same it reuses the stored output — one `.out` copy, one custody record, one
// imports-index line. A tool whose output differs stores a new copy: that is different evidence.

const NAME = "sample.bin";
const OUT = `${NAME}.yara.out`;
const CFG = loadToolConfig("yara", {
  DFIR_TOOL_YARA_BINARY: "yara",
  DFIR_TOOL_YARA_RULES: "/r.yar",
  DFIR_TOOL_YARA_AUTO_RUN: "on",
})!;

function runnerOf(output: () => string): ToolRunner {
  return async (_bin, args) =>
    args.includes("--version")
      ? { stdout: "4.5.0", stderr: "", code: 0 }
      : { stdout: output(), stderr: "", code: 0 };
}

/** One server incarnation whose drop folder auto-runs the (fake) yara tool. */
function toolIncarnation(
  w: DropCrashWorld,
  runner: ToolRunner,
  ingestStreamed: ExternalToolsDeps["ingestStreamed"],
) {
  const options = {
    toolRunner: runner,
    stateStore: w.stateStore,
    loadToolConfigs: () => new Map<ToolId, ToolConfig>([["yara", CFG]]),
  } as unknown as AppOptions;
  const tools = createExternalTools({
    store: w.store,
    options,
    resolveImportKind: (n, t) => w.ingest.resolveImportKind(n, t),
    ingestStreamed,
    persistRawEvidence: w.ingest.persistRawEvidence,
  });
  return dropIncarnation(
    w,
    {
      liveToolConfigs: () => new Map([["yara", CFG]]),
      resolveToolForExt: () => "yara",
      rawExtClaimed: (ext) => ext === ".bin",
      runDropToolAndIngest: tools.runDropToolAndIngest,
    },
    { toolRunner: runner },
  );
}

async function crashAfterMerge(w: DropCrashWorld, runner: ToolRunner): Promise<void> {
  let merged = 0;
  const dying: ExternalToolsDeps["ingestStreamed"] = async (...args) => {
    await w.ingest.ingestStreamed(...args);
    merged++;
    return DIE_HERE();
  };
  const drops = toolIncarnation(w, runner, dying);
  await drops.scanCaseDrops("c1"); // settle pass
  void drops.scanCaseDrops("c1");
  await vi.waitFor(() => expect(merged).toBe(1), { timeout: 15_000 });
}

async function restartAndSweep(w: DropCrashWorld, runner: ToolRunner): Promise<void> {
  const drops = toolIncarnation(w, runner, w.ingest.ingestStreamed);
  await drops.scanCaseDrops("c1");
  await drops.scanCaseDrops("c1");
}

const outCopies = (w: DropCrashWorld) =>
  readdir(w.store.importsDir("c1")).then((n) => n.filter((f) => f.endsWith(OUT)).sort());
const indexLines = async (w: DropCrashWorld) =>
  (await readFile(w.store.importsLogPath("c1"), "utf8")).split("\n").filter((l) => l.includes(OUT));

describe("a drop auto-run tool the server stopped after its output merged (#3901)", () => {
  it("reuses the stored output when the tool's output is the same", async () => {
    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, NAME), Buffer.from([0, 1, 2, 3, 0, 0, 255, 254]));
    const runner = runnerOf(() => "Example_Rule C:\\Temp\\sample.bin\n");
    await crashAfterMerge(w, runner);
    expect(await outCopies(w)).toEqual([`0001_${OUT}`]);

    await restartAndSweep(w, runner);

    expect(await outCopies(w)).toEqual([`0001_${OUT}`]);
    expect(await indexLines(w)).toHaveLength(1);
    expect(w.announced).toHaveLength(1); // one custody "collected" record
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(NAME);
  }, 30_000);

  it("stores a new copy when the tool's output differs on the retry", async () => {
    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, NAME), Buffer.from([0, 1, 2, 3, 0, 0, 255, 254]));
    let run = 0;
    const runner = runnerOf(() => `Example_Rule_${++run} C:\\Temp\\sample.bin\n`);
    await crashAfterMerge(w, runner);

    await restartAndSweep(w, runner);

    expect(await outCopies(w)).toEqual([`0001_${OUT}`, `0002_${OUT}`]);
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(NAME);
  }, 30_000);
});
