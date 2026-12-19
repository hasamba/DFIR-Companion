import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, stat, writeFile, chmod } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { PushTokenStore, generatePushToken } from "../../src/analysis/pushTokenStore.js";

describe("PushTokenStore", () => {
  let store: PushTokenStore;
  let cases: CaseStore;

  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-pushtok-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new PushTokenStore(cases);
  });

  // The token is an ingest credential for POST /cases/:id/push, so no other local account may read it (#3863).
  const tokenPath = () => join(cases.stateDir("c1"), "push-token.json");
  const isOwnerOnly = async () => ((await stat(tokenPath())).mode & 0o077) === 0;

  it.skipIf(process.platform === "win32")("set() writes the token file owner-only (#3863)", async () => {
    const prev = process.umask(0o022);
    try {
      await store.set("c1", "tok-abc", "2026-06-13T00:00:00.000Z");
    } finally {
      process.umask(prev);
    }
    expect((await stat(tokenPath())).mode & 0o777).toBe(0o600);
  });

  it.skipIf(process.platform === "win32")("clear() keeps the token file owner-only (#3863)", async () => {
    const prev = process.umask(0o022);
    try {
      await store.set("c1", "tok-abc", "2026-06-13T00:00:00.000Z");
      await store.clear("c1");
    } finally {
      process.umask(prev);
    }
    expect(await isOwnerOnly()).toBe(true);
  });

  it.skipIf(process.platform === "win32")(
    "get() tightens a 0644 token file from an older install (#3863)",
    async () => {
      await writeFile(
        tokenPath(),
        JSON.stringify({ token: "legacy", createdAt: "2026-01-01T00:00:00.000Z" }),
        {
          mode: 0o644,
        },
      );
      await chmod(tokenPath(), 0o644);
      const rec = await store.get("c1");
      expect(rec).toEqual({ token: "legacy", createdAt: "2026-01-01T00:00:00.000Z" });
      expect((await stat(tokenPath())).mode & 0o777).toBe(0o600);
    },
  );

  it("returns null when no token has been generated", async () => {
    expect(await store.get("c1")).toBeNull();
  });

  it("sets and reads a token round-trip", async () => {
    const rec = await store.set("c1", "tok-abc", "2026-06-13T00:00:00.000Z");
    expect(rec.token).toBe("tok-abc");
    const read = await store.get("c1");
    expect(read?.token).toBe("tok-abc");
    expect(read?.createdAt).toBe("2026-06-13T00:00:00.000Z");
  });

  it("rotates the token in place", async () => {
    await store.set("c1", "old", "2026-06-13T00:00:00.000Z");
    await store.set("c1", "new", "2026-06-13T01:00:00.000Z");
    expect((await store.get("c1"))?.token).toBe("new");
  });

  it("clear() removes the token (get → null)", async () => {
    await store.set("c1", "tok", "2026-06-13T00:00:00.000Z");
    await store.clear("c1");
    expect(await store.get("c1")).toBeNull();
  });

  it("generatePushToken returns a 32-hex-char secret, unique per call", () => {
    const a = generatePushToken();
    const b = generatePushToken();
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(a).not.toBe(b);
  });
});
