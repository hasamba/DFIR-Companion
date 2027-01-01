import { describe, it, expect } from "vitest";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { AnonMapStore } from "../../src/analysis/anonMap.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { caseMaskingStores } from "../../src/composition/caseMaskingStores.js";

// #3150: the server and the standalone synthesis CLIs build the masker's stores one way.

async function caseStore(): Promise<CaseStore> {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-maskstores-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return cases;
}

describe("caseMaskingStores (#3150)", () => {
  it("builds the saved masking map, the asset overrides and the names source", async () => {
    const stores = caseMaskingStores(await caseStore());
    expect(stores.anonMapStore).toBeInstanceOf(AnonMapStore);
    expect(stores.assetOverridesStore).toBeInstanceOf(AssetOverridesStore);
    expect(await stores.rawNamesStore.load("c1")).toEqual({ hosts: [], usernames: [] });
  });

  it("adds the extra names on top of the case's own", async () => {
    const stores = caseMaskingStores(await caseStore(), { hosts: ["host01"], usernames: ["user01"] });
    expect(await stores.rawNamesStore.load("c1")).toEqual({ hosts: ["host01"], usernames: ["user01"] });
  });

  it.each([["synthesize.ts"], ["deep-pass.ts"]])("the %s CLI wires the masker's stores", async (file) => {
    const src = await readFile(join(__dirname, "..", "..", "scripts", file), "utf8");
    // buildCliPipeline is the server's wiring: the masker's stores and the fleet (pipelineWiring.test.ts).
    expect(src).toContain("buildCliPipeline({");
  });
});
