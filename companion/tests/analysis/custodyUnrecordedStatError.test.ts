import { describe, it, expect, vi, beforeEach } from "vitest";
import { mkdir, mkdtemp, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CustodyRecord } from "../../src/analysis/custody.js";

// Review of #3182: once the folder listing found an unrecorded file, the judge treated EVERY stat
// error as "the file disappeared" and skipped it, so a permission or I/O error hid the file and
// Verify could report a clean case after an incomplete check. Only ENOENT means gone.

const statFailures = new Map<string, string>();

vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...real,
    stat: (async (path: string, ...rest: unknown[]) => {
      const code = statFailures.get(String(path));
      if (code) throw Object.assign(new Error(`${code}: stat failed`), { code });
      return (real.stat as (...a: unknown[]) => unknown)(path, ...rest);
    }) as typeof real.stat,
  };
});

const { findUnrecordedEvidence } = await import("../../src/analysis/custodyUnrecorded.js");

const HOUR = 60 * 60 * 1000;
let caseDir: string;

beforeEach(async () => {
  statFailures.clear();
  caseDir = await mkdtemp(join(tmpdir(), "dfir-custody-stat-"));
  await mkdir(join(caseDir, "imports"));
});

async function storedFile(): Promise<string> {
  const path = join(caseDir, "imports", "0002_alerts.csv");
  await writeFile(path, "a,b\n", "utf8");
  const when = new Date(Date.now() - HOUR);
  await utimes(path, when, when);
  return path;
}

function run() {
  const records: CustodyRecord[] = [
    {
      artifactPath: join(caseDir, "imports", "0001_other.csv"),
      sha256: "0".repeat(64),
      collectedBy: "alice",
      collectedAt: new Date(Date.now() - 3 * HOUR).toISOString(),
      source: "WS-A",
      trigger: "import",
      caseId: "c1",
      event: "collected",
      seq: 1,
      prevHash: "",
    },
  ];
  return findUnrecordedEvidence({ caseDir, records, isVirtualPath: () => false }, async () => ({
    sha256: "f".repeat(64),
  }));
}

describe("an unrecorded file whose metadata cannot be read (review of #3182)", () => {
  it("is listed with the error code, not skipped as gone", async () => {
    const path = await storedFile();
    statFailures.set(path, "EACCES");

    expect(await run()).toEqual([
      { artifactPath: path, recordedSha256: "", actualSha256: null, reason: "unrecorded", detail: "EACCES" },
    ]);
  });

  it("is still skipped when it disappeared since the listing (ENOENT)", async () => {
    const path = await storedFile();
    statFailures.set(path, "ENOENT");

    expect(await run()).toEqual([]);
  });
});
