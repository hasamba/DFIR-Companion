import { describe, expect, it } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { exportEncryptedCase } from "../../src/analysis/caseExportArchive.js";
import { archiveCase } from "../../src/analysis/caseArchive.js";
import { decryptBuffer } from "../../src/analysis/caseEncryption.js";
import { readZip } from "../../src/analysis/zipArchive.js";
import { isCaseSecretPath, PUSH_TOKEN_FILE } from "../../src/analysis/caseSecretPaths.js";
import { COLLECTOR_BUILDS_FILE, COLLECTOR_SECRETS_FILE } from "../../src/analysis/collectorBuildStore.js";
import { NEVER_SNAPSHOT_STATE_FILES } from "../../src/analysis/investigationStateFiles.js";
import { HUNT_ZIP_STAGING } from "../../src/composition/dropHuntExtract.js";

// #3336: the per-case offline-collector passwords never leave the instance — checked against real
// archives built from a real case folder, not just the path predicate.

const PASSWORD = "correct horse battery staple";
const SECRET = "pw-planted";
// #3842: the per-case push token is an ingest bearer credential (X-DFIR-Key) — synthetic value.
const PUSH_TOKEN = "0123456789abcdef0123456789abcdef";

async function caseWithSecrets(): Promise<{ store: CaseStore; root: string }> {
  const root = await mkdtemp(join(tmpdir(), "dfir-secretpaths-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "SEC-1", name: "Secret case", investigator: "a", aiProvider: null });
  await mkdir(store.stateDir("SEC-1"), { recursive: true });
  await writeFile(join(store.stateDir("SEC-1"), COLLECTOR_SECRETS_FILE), JSON.stringify({ b1: SECRET }));
  await writeFile(join(store.stateDir("SEC-1"), COLLECTOR_BUILDS_FILE), JSON.stringify([{ buildId: "b1" }]));
  await writeFile(
    join(store.stateDir("SEC-1"), PUSH_TOKEN_FILE),
    JSON.stringify({ token: PUSH_TOKEN, createdAt: "2026-01-01T00:00:00.000Z" }),
  );
  // an imported file with the same NAME is evidence and stays
  await store.saveImport("SEC-1", COLLECTOR_SECRETS_FILE, "{}");
  return { store, root };
}

describe("isCaseSecretPath", () => {
  it("matches only the exact state path, either separator", () => {
    expect(isCaseSecretPath(`state/${COLLECTOR_SECRETS_FILE}`)).toBe(true);
    expect(isCaseSecretPath(`state\\${COLLECTOR_SECRETS_FILE}`)).toBe(true);
    expect(isCaseSecretPath(`imports/${COLLECTOR_SECRETS_FILE}`)).toBe(false);
    expect(isCaseSecretPath(COLLECTOR_SECRETS_FILE)).toBe(false);
  });

  it("matches the per-case push token's state path, never an imported file of the same name (#3842)", () => {
    expect(isCaseSecretPath(`state/${PUSH_TOKEN_FILE}`)).toBe(true);
    expect(isCaseSecretPath(`state\\${PUSH_TOKEN_FILE}`)).toBe(true);
    expect(isCaseSecretPath(`imports/${PUSH_TOKEN_FILE}`)).toBe(false);
  });

  it("backups and snapshots never take the builds or the secrets", () => {
    expect(NEVER_SNAPSHOT_STATE_FILES).toEqual(
      expect.arrayContaining([COLLECTOR_BUILDS_FILE, COLLECTOR_SECRETS_FILE]),
    );
  });
});

describe("case archives leave the collector passwords out", () => {
  it("the encrypted .dfircase export", async () => {
    const { store } = await caseWithSecrets();
    const entries = readZip(
      await decryptBuffer(await exportEncryptedCase(store, "SEC-1", PASSWORD), PASSWORD),
    );
    const paths = entries.map((e) => e.path);
    expect(paths).not.toContain(`state/${COLLECTOR_SECRETS_FILE}`);
    expect(paths).not.toContain(`state/${PUSH_TOKEN_FILE}`);
    expect(paths).toContain(`state/${COLLECTOR_BUILDS_FILE}`);
    expect(paths.some((p) => p.startsWith("imports/") && p.endsWith(COLLECTOR_SECRETS_FILE))).toBe(true);
    for (const e of entries) {
      expect(e.data.toString("latin1")).not.toContain(SECRET);
      expect(e.data.toString("latin1")).not.toContain(PUSH_TOKEN);
    }
  });

  it("the closed-case ZIP and its manifest", async () => {
    const { store, root } = await caseWithSecrets();
    const result = await archiveCase(root, "SEC-1", {}, "Secret case", store.caseDir("SEC-1"));
    const paths = result.manifest.files.map((f) => f.path);
    expect(paths).not.toContain(`state/${COLLECTOR_SECRETS_FILE}`);
    expect(paths).not.toContain(`state/${PUSH_TOKEN_FILE}`);
    expect(paths).toContain(`state/${COLLECTOR_BUILDS_FILE}`);
    const { readFile } = await import("node:fs/promises");
    const zip = await readFile(result.archivePath);
    expect(zip.toString("latin1")).not.toContain(SECRET);
    const entries = readZip(zip);
    expect(entries.map((e) => e.path)).not.toContain(`state/${PUSH_TOKEN_FILE}`);
    for (const e of entries) expect(e.data.toString("latin1")).not.toContain(PUSH_TOKEN);
  });
});

// #3336 review finding B: an import interrupted mid-decryption (a kill, a power loss) leaves its
// staging file behind. Decrypted collection content never belongs in an archive handed to a third
// party, so the drop folder's staging area is left out of both archive writers, whatever is in it.
describe("case archives leave the drop folder's import staging out", () => {
  const LEFTOVER = "decrypted-collection-leftover";
  async function caseWithLeftover(): Promise<{ store: CaseStore; root: string }> {
    const { store, root } = await caseWithSecrets();
    const staging = join(store.caseDir("SEC-1"), "drop", HUNT_ZIP_STAGING);
    await mkdir(join(staging, "sub"), { recursive: true });
    await writeFile(join(staging, "1234.collection.part"), LEFTOVER);
    await writeFile(join(staging, "sub", "member.part"), LEFTOVER);
    await writeFile(join(store.caseDir("SEC-1"), "drop", "evidence.txt"), "kept");
    return { store, root };
  }

  it("the path predicate takes the folder and everything under it, nothing beside it", () => {
    expect(isCaseSecretPath(`drop/${HUNT_ZIP_STAGING}`)).toBe(true);
    expect(isCaseSecretPath(`drop\\${HUNT_ZIP_STAGING}\\a.part`)).toBe(true);
    expect(isCaseSecretPath(`drop/${HUNT_ZIP_STAGING}x/a.part`)).toBe(false);
    expect(isCaseSecretPath(`imports/${HUNT_ZIP_STAGING}/a.part`)).toBe(false);
  });

  it("the encrypted .dfircase export", async () => {
    const { store } = await caseWithLeftover();
    const entries = readZip(
      await decryptBuffer(await exportEncryptedCase(store, "SEC-1", PASSWORD), PASSWORD),
    );
    expect(entries.map((e) => e.path)).toContain("drop/evidence.txt");
    expect(entries.some((e) => e.path.includes(HUNT_ZIP_STAGING))).toBe(false);
    for (const e of entries) expect(e.data.toString("latin1")).not.toContain(LEFTOVER);
  });

  it("the closed-case ZIP and its manifest", async () => {
    const { store, root } = await caseWithLeftover();
    const result = await archiveCase(root, "SEC-1", {}, "Secret case", store.caseDir("SEC-1"));
    const paths = result.manifest.files.map((f) => f.path);
    expect(paths).toContain("drop/evidence.txt");
    expect(paths.some((p) => p.includes(HUNT_ZIP_STAGING))).toBe(false);
    const { readFile } = await import("node:fs/promises");
    expect((await readFile(result.archivePath)).toString("latin1")).not.toContain(LEFTOVER);
  });
});
