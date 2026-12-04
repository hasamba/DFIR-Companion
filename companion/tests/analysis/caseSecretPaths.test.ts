import { describe, expect, it } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { exportEncryptedCase } from "../../src/analysis/caseExportArchive.js";
import { archiveCase } from "../../src/analysis/caseArchive.js";
import { decryptBuffer } from "../../src/analysis/caseEncryption.js";
import { readZip } from "../../src/analysis/zipArchive.js";
import { isCaseSecretPath } from "../../src/analysis/caseSecretPaths.js";
import { COLLECTOR_BUILDS_FILE, COLLECTOR_SECRETS_FILE } from "../../src/analysis/collectorBuildStore.js";
import { NEVER_SNAPSHOT_STATE_FILES } from "../../src/analysis/investigationStateFiles.js";

// #3336: the per-case offline-collector passwords never leave the instance — checked against real
// archives built from a real case folder, not just the path predicate.

const PASSWORD = "correct horse battery staple";
const SECRET = "pw-planted";

async function caseWithSecrets(): Promise<{ store: CaseStore; root: string }> {
  const root = await mkdtemp(join(tmpdir(), "dfir-secretpaths-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "SEC-1", name: "Secret case", investigator: "a", aiProvider: null });
  await mkdir(store.stateDir("SEC-1"), { recursive: true });
  await writeFile(join(store.stateDir("SEC-1"), COLLECTOR_SECRETS_FILE), JSON.stringify({ b1: SECRET }));
  await writeFile(join(store.stateDir("SEC-1"), COLLECTOR_BUILDS_FILE), JSON.stringify([{ buildId: "b1" }]));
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
    expect(paths).toContain(`state/${COLLECTOR_BUILDS_FILE}`);
    expect(paths.some((p) => p.startsWith("imports/") && p.endsWith(COLLECTOR_SECRETS_FILE))).toBe(true);
    for (const e of entries) expect(e.data.toString("latin1")).not.toContain(SECRET);
  });

  it("the closed-case ZIP and its manifest", async () => {
    const { store, root } = await caseWithSecrets();
    const result = await archiveCase(root, "SEC-1", {}, "Secret case", store.caseDir("SEC-1"));
    const paths = result.manifest.files.map((f) => f.path);
    expect(paths).not.toContain(`state/${COLLECTOR_SECRETS_FILE}`);
    expect(paths).toContain(`state/${COLLECTOR_BUILDS_FILE}`);
    const { readFile } = await import("node:fs/promises");
    expect((await readFile(result.archivePath)).toString("latin1")).not.toContain(SECRET);
  });
});
