import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, utimes, access } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { CaseStore } from "../../src/storage/caseStore.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { UNRECORDED_GRACE_MS } from "../../src/analysis/custodyUnrecorded.js";

// #3182: a file stored in imports/ or screenshots/ whose custody entry never landed (the append
// failed after the bytes were written). The user's decision: keep the bytes, never delete them, and
// have Verify list the file. Cases and files from before custody existed are not flagged.

let cases: CaseStore;
let custody: CustodyStore;

const sha = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");
const HOUR = 60 * 60 * 1000;
const iso = (ms: number) => new Date(ms).toISOString();

async function writeAged(path: string, text: string, ageMs: number): Promise<void> {
  await writeFile(path, text, "utf8");
  const when = new Date(Date.now() - ageMs);
  await utimes(path, when, when);
}

async function recordCollected(path: string, text: string, at: number): Promise<void> {
  await custody.record("c1", {
    artifactPath: path,
    sha256: sha(text),
    collectedBy: "alice",
    collectedAt: iso(at),
    source: "WS-A",
    trigger: "import",
    caseId: "c1",
  });
}

async function recordReceived(name: string, text: string, at: number): Promise<void> {
  await custody.record("c1", {
    artifactPath: `received:${name}`,
    sha256: sha(text),
    collectedBy: "alice",
    collectedAt: iso(at),
    source: "dashboard upload",
    trigger: "import",
    caseId: "c1",
    event: "received",
    bytes: Buffer.byteLength(text, "utf8"),
  });
}

const unrecorded = async () => (await custody.verifyIntegrity("c1")).filter((m) => m.reason === "unrecorded");

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-custody-unrecorded-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  custody = new CustodyStore(cases);
});

describe("verifyIntegrity lists evidence files with no custody record (#3182)", () => {
  it("lists a stored import whose receipt landed but whose collected entry did not, and keeps the file", async () => {
    await recordReceived("alerts.csv", "a,b\n", Date.now() - 2 * HOUR);
    const path = join(cases.importsDir("c1"), "0001_alerts.csv");
    await writeAged(path, "a,b\n", HOUR);

    const found = await unrecorded();

    expect(found).toEqual([
      { artifactPath: path, recordedSha256: "", actualSha256: sha("a,b\n"), reason: "unrecorded" },
    ]);
    await expect(access(path)).resolves.toBeUndefined();
  });

  it("lists an unrecorded screenshot the same way", async () => {
    await recordReceived("x.csv", "x\n", Date.now() - 2 * HOUR);
    const path = join(cases.screenshotsDir("c1"), "000003_2026-12-01_tab.webp");
    await writeAged(path, "webp-bytes", HOUR);

    expect((await unrecorded()).map((m) => m.artifactPath)).toEqual([path]);
  });

  it("does not list a file that has a custody record", async () => {
    const path = join(cases.importsDir("c1"), "0001_alerts.csv");
    await writeAged(path, "a,b\n", HOUR);
    await recordCollected(path, "a,b\n", Date.now() - 2 * HOUR);

    expect(await custody.verifyIntegrity("c1")).toEqual([]);
  });

  it("does not flag a case that has no custody log at all", async () => {
    await writeAged(join(cases.importsDir("c1"), "0001_old.csv"), "old\n", HOUR);

    expect(await custody.verifyIntegrity("c1")).toEqual([]);
  });

  it("exempts a file numbered before the first recorded file in its folder, whatever its mtime", async () => {
    // A case started before custody existed and later exported and re-imported: the extracted
    // files all carry a fresh mtime, so only the stored sequence number tells old from new.
    const old = join(cases.importsDir("c1"), "0001_precustody.csv");
    const recorded = join(cases.importsDir("c1"), "0002_recorded.csv");
    const failed = join(cases.importsDir("c1"), "0003_failed.csv");
    await recordCollected(recorded, "rec\n", Date.now() - 5 * HOUR);
    await writeAged(old, "old\n", HOUR);
    await writeAged(recorded, "rec\n", HOUR);
    await writeAged(failed, "failed\n", HOUR);

    expect((await unrecorded()).map((m) => m.artifactPath)).toEqual([failed]);
  });

  it("falls back to the first custody record's time when no file in the folder is recorded", async () => {
    await recordReceived("new.csv", "new\n", Date.now() - 2 * HOUR);
    const before = join(cases.importsDir("c1"), "0001_before.csv");
    const after = join(cases.importsDir("c1"), "0002_after.csv");
    await writeAged(before, "before\n", 3 * HOUR);
    await writeAged(after, "after\n", HOUR);

    expect((await unrecorded()).map((m) => m.artifactPath)).toEqual([after]);
  });

  it("leaves a file still being written alone", async () => {
    await recordReceived("big.bin", "big", Date.now() - 2 * HOUR);
    await writeAged(join(cases.importsDir("c1"), "0001_big.bin"), "big", UNRECORDED_GRACE_MS / 2);

    expect(await unrecorded()).toEqual([]);
  });

  it("skips an atomic-write temp file, which is a write in progress rather than evidence", async () => {
    await recordReceived("a.csv", "a\n", Date.now() - 2 * HOUR);
    const temp = join(cases.importsDir("c1"), "0001_a.csv.0123abcd-0123-4567-89ab-0123456789ab.tmp");
    await writeAged(temp, "a\n", HOUR);

    expect(await unrecorded()).toEqual([]);
  });

  it("lists a case's first import whose append failed even though the retry was recorded", async () => {
    // The receipt landed, 0001 was stored and its collected entry failed; the retry stored 0002 and
    // recorded it. 0001 is numbered below the first recorded file, but its bytes match the receipt.
    await recordReceived("alerts.csv", "a,b\n", Date.now() - 3 * HOUR);
    const orphan = join(cases.importsDir("c1"), "0001_alerts.csv");
    const retry = join(cases.importsDir("c1"), "0002_alerts.csv");
    await writeAged(orphan, "a,b\n", 2 * HOUR);
    await writeAged(retry, "a,b\n", HOUR);
    await recordCollected(retry, "a,b\n", Date.now() - HOUR);

    expect((await unrecorded()).map((m) => m.artifactPath)).toEqual([orphan]);
  });

  it("still exempts a pre-custody file whose bytes match no receipt", async () => {
    await recordReceived("new.csv", "new\n", Date.now() - 3 * HOUR);
    const old = join(cases.importsDir("c1"), "0001_old.csv");
    const recorded = join(cases.importsDir("c1"), "0002_new.csv");
    await writeAged(old, "old\n", HOUR); // same size as the receipt, different bytes
    await writeAged(recorded, "new\n", HOUR);
    await recordCollected(recorded, "new\n", Date.now() - HOUR);

    expect(await unrecorded()).toEqual([]);
  });

  describe("a record spelled with different letter case (#3270)", () => {
    const realPlatform = process.platform;
    afterEach(() => {
      Object.defineProperty(process, "platform", { value: realPlatform, configurable: true });
    });

    // An analyst recording a file by hand (POST /cases/:id/custody) types the path; the guard accepts
    // it case-insensitively on Windows and the store keeps the typed spelling.
    async function recordUpperCaseSpelling(): Promise<string> {
      const stored = join(cases.importsDir("c1"), "0001_alerts.csv");
      await writeAged(stored, "a,b\n", HOUR);
      // Recorded before the file's mtime, so neither pre-custody exemption can hide a mismatch.
      await recordCollected(join(cases.importsDir("c1"), "0001_ALERTS.CSV"), "a,b\n", Date.now() - 3 * HOUR);
      return stored;
    }

    it("matches it to the stored file on Windows, whose file names ignore case", async () => {
      await recordUpperCaseSpelling();
      Object.defineProperty(process, "platform", { value: "win32", configurable: true });

      expect(await unrecorded()).toEqual([]);
    });

    it("keeps comparing exactly on a case-sensitive platform", async () => {
      const stored = await recordUpperCaseSpelling();
      // Pinned, so the test means the same on a Windows CI runner as on Linux.
      Object.defineProperty(process, "platform", { value: "linux", configurable: true });

      expect((await unrecorded()).map((m) => m.artifactPath)).toEqual([stored]);
    });
  });
});
