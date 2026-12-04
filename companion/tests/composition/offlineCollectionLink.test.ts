/**
 * #3336 review finding E: which collector build a returned collection zip is linked to. The build's
 * superTimelineOnly decides where every row goes, so the link must rest on what authenticated the
 * zip — the build password that opened it — never on the file name alone, which anyone can edit.
 * Real synthetic zips through prepareOfflineCollection, two builds with the SAME artifacts and
 * different superTimelineOnly.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  prepareOfflineCollection,
  type OfflineCollectionDeps,
} from "../../src/composition/offlineCollectionImport.js";
import {
  UNCONFIRMED_COLLECTOR,
  type CollectorBuildSecret,
  type CollectorLink,
} from "../../src/analysis/ingest/collectorBuildMatch.js";
import { encryptedCollection, plainCollection } from "../helpers/offlineCollectionZip.js";

const ARTIFACTS = ["Windows.System.Pslist", "Windows.EventLogs.Evtx/Security"];
const SUPER: CollectorBuildSecret = {
  buildId: "aaaaaaaa11111111",
  password: "pw-a",
  artifacts: ARTIFACTS,
  superTimelineOnly: true,
  bundleId: "super-only",
};
const NORMAL: CollectorBuildSecret = {
  buildId: "bbbbbbbb22222222",
  password: "pw-b",
  artifacts: ARTIFACTS,
  superTimelineOnly: false,
  bundleId: "normal",
};
const named = (b: CollectorBuildSecret): string => `Collection-HOST-A-c${b.buildId.slice(0, 8)}.zip`;

let dir = "";
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-link-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function linkOf(zip: Buffer, fileName: string, builds: CollectorBuildSecret[]): Promise<CollectorLink> {
  const path = join(dir, "in.zip");
  await writeFile(path, zip);
  const handle = await open(path, "r");
  try {
    const deps = {
      secrets: async () => builds,
      stagingRoot: join(dir, "staging"),
    } as unknown as OfflineCollectionDeps;
    const r = await prepareOfflineCollection(deps, { caseId: "c1", handle, fileName });
    if (r.kind !== "ready") throw new Error(`not ready: ${r.kind}`);
    await r.collection.close();
    return r.link;
  } finally {
    await handle.close();
  }
}

describe("an encrypted collection is linked to the build whose password opened it", () => {
  it("the file name names the super-timeline build but the normal build's password opened it: no link", async () => {
    const link = await linkOf(encryptedCollection(plainCollection(), "pw-b"), named(SUPER), [SUPER, NORMAL]);
    expect(link).toEqual({ superTimelineOnly: false, note: UNCONFIRMED_COLLECTOR });
  });

  it("the file name names the normal build but the super-timeline build's password opened it: no link", async () => {
    const link = await linkOf(encryptedCollection(plainCollection(), "pw-a"), named(NORMAL), [SUPER, NORMAL]);
    expect(link).toEqual({ superTimelineOnly: false, note: UNCONFIRMED_COLLECTOR });
  });

  it("name and password agree: linked, the build's superTimelineOnly applies", async () => {
    const link = await linkOf(encryptedCollection(plainCollection(), "pw-a"), named(SUPER), [SUPER, NORMAL]);
    expect(link.build?.buildId).toBe(SUPER.buildId);
    expect(link.superTimelineOnly).toBe(true);
  });

  it("a renamed zip (no suffix) is still that build's: the password is the proof", async () => {
    const link = await linkOf(encryptedCollection(plainCollection(), "pw-a"), "renamed.zip", [SUPER, NORMAL]);
    expect(link.build?.buildId).toBe(SUPER.buildId);
    expect(link.superTimelineOnly).toBe(true);
  });
});

describe("a plain collection is never linked by its file name alone", () => {
  it("suffix and artifact list match: provisional — named in the note, superTimelineOnly NOT applied", async () => {
    const link = await linkOf(plainCollection({ artifacts: ARTIFACTS }), named(SUPER), [SUPER, NORMAL]);
    expect(link.build).toBeUndefined();
    expect(link.superTimelineOnly).toBe(false);
    expect(link.note).toContain("aaaaaaaa");
    expect(link.note).toMatch(/not confirmed/i);
  });

  it("an encrypted zip opened by a password the analyst typed is no proof either", async () => {
    const path = join(dir, "typed.zip");
    await writeFile(path, encryptedCollection(plainCollection(), "pw-typed"));
    const handle = await open(path, "r");
    try {
      const builds = [{ ...SUPER, password: undefined }];
      const deps = {
        secrets: async () => builds,
        stagingRoot: join(dir, "staging"),
      } as unknown as OfflineCollectionDeps;
      const r = await prepareOfflineCollection(deps, {
        caseId: "c1",
        handle,
        fileName: named(SUPER),
        typedPassword: "pw-typed",
      });
      if (r.kind !== "ready") throw new Error(r.kind);
      await r.collection.close();
      expect(r.link.superTimelineOnly).toBe(false);
      expect(r.link.build).toBeUndefined();
    } finally {
      await handle.close();
    }
  });
});
