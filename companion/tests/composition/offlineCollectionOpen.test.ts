/**
 * #3336 review findings on opening an offline collection zip (composition/offlineCollectionOpen.ts),
 * tested at the open seam with synthetic zips built at runtime (tests/helpers/offlineCollectionZip.ts).
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, open, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  EMPTY_COLLECTION,
  openOfflineCollection,
  type CollectionOpen,
  type OpenCollectionInput,
} from "../../src/composition/offlineCollectionOpen.js";
import { planOfflineCollection } from "../../src/analysis/ingest/offlineCollectionLayout.js";
import {
  buildZip,
  encryptedCollection,
  plainCollection,
  plainMember,
} from "../helpers/offlineCollectionZip.js";

let dir = "";
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-open-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

/** Open `zip` as the importer would; the result's collection (if any) is closed before returning. */
async function openZipBytes(zip: Buffer, extra: Partial<OpenCollectionInput> = {}): Promise<CollectionOpen> {
  const path = join(dir, "in.zip");
  await writeFile(path, zip);
  const handle = await open(path, "r");
  try {
    const r = await openOfflineCollection({
      handle,
      fileName: "Collection-HOST-A.zip",
      builds: [],
      stagingRoot: join(dir, "staging"),
      ...extra,
    });
    if (r.kind === "open") await r.collection.close();
    return r;
  } finally {
    await handle.close();
  }
}

/** What Velociraptor writes for a collection whose artifacts returned nothing (lab-verified shape). */
function emptyCollection(): Buffer {
  return buildZip([
    plainMember("log.json", '{"message":"collection done"}\n'),
    plainMember("log.json.index", "\u0000"),
    plainMember(
      "collection_context.json",
      JSON.stringify({ request: { artifacts: ["Windows.System.Pslist"] } }),
    ),
    plainMember("requests.json", "{}"),
    plainMember("client_info.json", JSON.stringify({ Hostname: "HOST-A" })),
  ]);
}

describe("a collection with no results (finding H)", () => {
  it("the layout recognises the metadata-only shape, strictly", () => {
    const names = [
      "log.json",
      "log.json.index",
      "collection_context.json",
      "requests.json",
      "client_info.json",
    ];
    expect(planOfflineCollection(names)).toEqual({ kind: "plain", results: [], uploads: [], skipped: [] });
    expect(planOfflineCollection(["collection_context.json"])).toBeNull();
    expect(planOfflineCollection([...names, "notes.txt"])).toBeNull();
    expect(planOfflineCollection(["client_info.json", "requests.json"])).toBeNull();
  });

  it("a plain one is refused with a clear message, not as an unrecognised layout", async () => {
    expect(await openZipBytes(emptyCollection())).toEqual({ kind: "refused", reason: EMPTY_COLLECTION });
    expect(EMPTY_COLLECTION).toBe("This collection contains no results");
  });

  it("an encrypted one says the same once its password opened it", async () => {
    const zip = encryptedCollection(emptyCollection(), "pw-x");
    expect(await openZipBytes(zip, { typedPassword: "pw-x" })).toEqual({
      kind: "refused",
      reason: EMPTY_COLLECTION,
    });
    expect(await readdir(join(dir, "staging")).catch(() => [])).toEqual([]);
  });
});

/** Rewrite the end-of-central-directory record's entry counts to `n` (the directory is unchanged). */
function declareEntries(zip: Buffer, n: number): Buffer {
  const out = Buffer.from(zip);
  const eocd = out.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  out.writeUInt16LE(n, eocd + 8);
  out.writeUInt16LE(n, eocd + 10);
  return out;
}

const overLimit = (n: number): CollectionOpen => ({
  kind: "refused",
  reason: `the collection has over ${n} entries — refused (security)`,
});

describe("entry limits are enforced before and while enumerating (finding C)", () => {
  it("a zip whose central directory declares more entries than the limit is refused unread", async () => {
    // Declares 60000 entries but holds 5: only a check of the declared count can refuse it up front
    // (enumerating would fail on the short directory and wrongly read as "not a collection").
    const zip = declareEntries(plainCollection(), 60000);
    expect(await openZipBytes(zip, { maxEntries: 1000 })).toEqual(overLimit(1000));
  });

  it("an outer zip over the limit is refused with a terminal message", async () => {
    expect(await openZipBytes(plainCollection(), { maxEntries: 3 })).toEqual(overLimit(3));
  });

  it("the inner data.zip gets only what the outer layer left; over it is terminal, not 'corrupt'", async () => {
    // outer: data.zip + metadata.json (2); inner plainCollection: 5 — 7 in all, limit 6.
    const zip = encryptedCollection(plainCollection(), "pw-x");
    const builds = [
      {
        buildId: "aaaaaaaa11111111",
        password: "pw-x",
        artifacts: [],
        superTimelineOnly: false,
        bundleId: "b",
      },
      {
        buildId: "bbbbbbbb22222222",
        password: "pw-y",
        artifacts: [],
        superTimelineOnly: false,
        bundleId: "b",
      },
    ];
    expect(await openZipBytes(zip, { builds, maxEntries: 6 })).toEqual(overLimit(6));
    expect(await readdir(join(dir, "staging")).catch(() => [])).toEqual([]);
    const ok = await openZipBytes(zip, { builds, maxEntries: 7 });
    expect(ok.kind).toBe("open");
  });
});

describe("decrypted staging lives outside the case, one private folder per attempt (finding B)", () => {
  it("the decrypted data.zip is staged under the staging root and removed on close", async () => {
    const root = join(dir, "staging");
    const path = join(dir, "in.zip");
    await writeFile(path, encryptedCollection(plainCollection(), "pw-x"));
    const handle = await open(path, "r");
    try {
      const r = await openOfflineCollection({
        handle,
        fileName: "Collection-HOST-A.zip",
        builds: [],
        typedPassword: "pw-x",
        stagingRoot: root,
      });
      expect(r.kind).toBe("open");
      const attempts = await readdir(root);
      expect(attempts).toHaveLength(1);
      if (process.platform !== "win32")
        expect((await stat(join(root, attempts[0]))).mode & 0o777).toBe(0o700);
      expect((await readdir(join(root, attempts[0]))).length).toBe(1);
      if (r.kind === "open") await r.collection.close();
      expect(await readdir(root)).toEqual([]);
    } finally {
      await handle.close();
    }
  });

  it("a wrong password leaves nothing behind", async () => {
    const zip = encryptedCollection(plainCollection(), "pw-x");
    const r = await openZipBytes(zip, { typedPassword: "pw-y" });
    expect(r.kind).toBe("needs-password");
    expect(await readdir(join(dir, "staging")).catch(() => [])).toEqual([]);
  });
});
