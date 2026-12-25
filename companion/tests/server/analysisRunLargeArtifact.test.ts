import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { importedArtifact } from "../../src/analysis/analysisRunSnapshot.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #4137: Node refuses to load a file over 2 GiB whole. Every stored import counts as that large here.
vi.mock("node:fs/promises", async (original) => {
  const real = await original<typeof import("node:fs/promises")>();
  const readFile = (async (path: string, ...rest: []) => {
    if (/[\\/]imports[\\/]\d{4}_/.test(String(path)))
      throw Object.assign(new RangeError("File size is greater than 2 GiB"), {
        code: "ERR_FS_FILE_TOO_LARGE",
      });
    return real.readFile(path, ...rest);
  }) as unknown as typeof real.readFile;
  return { ...real, readFile, default: { ...real, readFile } };
});

const NAME = "0001_export.jsonl";
const TEXT = '{"a":1}\n';
const SHA256 = createHash("sha256").update(TEXT).digest("hex");

let root: string;
let cases: CaseStore;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-large-artifact-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await mkdir(cases.importsDir("c1"), { recursive: true });
  await writeFile(join(cases.importsDir("c1"), NAME), TEXT);
});
afterEach(() => rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

describe("the run record of a stored file too large to load whole (#4137)", () => {
  it("fingerprints the file", async () => {
    expect(await importedArtifact(cases, "c1", NAME)).toEqual({ path: `imports/${NAME}`, sha256: SHA256 });
  });

  it("the replay check finds the file, and still reports one that is gone", async () => {
    const analysisRunStore = new AnalysisRunStore(cases, { appVersion: "0.33.0" });
    const app = createApp(cases, { stateStore: new StateStore(cases), analysisRunStore });
    await analysisRunStore.record("c1", {
      id: "large-import",
      kind: "import",
      startedAt: "2026-07-31T10:00:00.000Z",
      finishedAt: "2026-07-31T10:00:01.000Z",
      versions: { importer: "no-such-importer/builtin-v1", schema: "investigation-state/v1" },
      input: {
        artifacts: [
          { path: `imports/${NAME}`, sha256: SHA256 },
          { path: "imports/0002_gone.jsonl", sha256: SHA256 },
        ],
        eventIds: [],
        entityIds: [],
      },
      output: { entityIds: [], hashes: [], claims: [] },
    });
    const replay = await request(app).post("/cases/c1/analysis-runs/large-import/replay");
    expect(replay.status).toBe(409);
    const blockers = (replay.body.blockers as string[]).join("\n");
    expect(blockers).not.toContain(NAME);
    expect(blockers).toContain("0002_gone.jsonl");
  });
});
