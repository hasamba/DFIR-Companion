import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";

// case.json can hold the case password's scrypt hash, so it is written owner-only (#3863).
describe.skipIf(process.platform === "win32")("case.json file mode (#3863)", () => {
  let root: string;
  let cases: CaseStore;
  let prevUmask: number;

  beforeEach(async () => {
    prevUmask = process.umask(0o022);
    root = await mkdtemp(join(tmpdir(), "dfir-casemeta-mode-"));
    cases = new CaseStore(root);
  });
  afterEach(async () => {
    process.umask(prevUmask);
    await rm(root, { recursive: true, force: true });
  });

  const modeOf = async (caseId: string) => (await stat(cases.caseMetaPath(caseId))).mode & 0o777;
  const password = { salt: "00", hash: "00" };

  it("createCase writes case.json owner-only", async () => {
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null, password });
    expect(await modeOf("c1")).toBe(0o600);
  });

  it("updateCaseMeta keeps case.json owner-only", async () => {
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    await cases.updateCaseMeta("c1", { name: "renamed" });
    expect(await modeOf("c1")).toBe(0o600);
  });
});
