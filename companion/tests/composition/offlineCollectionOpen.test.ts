/**
 * #3336 review findings on opening an offline collection zip (composition/offlineCollectionOpen.ts),
 * tested at the open seam with synthetic zips built at runtime (tests/helpers/offlineCollectionZip.ts).
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, open, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  EMPTY_COLLECTION,
  openOfflineCollection,
  type CollectionOpen,
  type OpenCollectionInput,
} from "../../src/composition/offlineCollectionOpen.js";
import { planOfflineCollection } from "../../src/analysis/ingest/offlineCollectionLayout.js";
import { buildZip, encryptedCollection, plainMember } from "../helpers/offlineCollectionZip.js";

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
      stagingDir: join(dir, "staging"),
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
