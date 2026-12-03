import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { HuntOutcomeStore } from "../../src/analysis/huntOutcomeStore.js";
import { recordDeploy, vqlFingerprint } from "../../src/analysis/huntOutcomes.js";
import { HuntReportedRunStore, reportedRunKey } from "../../src/analysis/huntReportedRunStore.js";
import { recordHuntRun } from "../../src/analysis/huntRunReport.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #3309: runs the analyst reported (Ran it / Run in Falcon) are remembered in an uncapped per-case
// set, so they stay out of suggestions after the 50-row outcome ledger drops them.

const CQL = "#event_simpleName=DnsRequest | DomainName=/example/i";
const KQL = "DeviceProcessEvents | where FileName =~ 'example.exe'";
const AT = "2026-11-01T00:00:00Z";

let cases: CaseStore;
let outcomes: HuntOutcomeStore;
let store: HuntReportedRunStore;
const file = () => join(cases.stateDir("c1"), "hunt-reported-runs.json");

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-reported-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  outcomes = new HuntOutcomeStore(cases);
  store = new HuntReportedRunStore(cases);
});

const report = (language: string, query: string) => ({
  source: "fleet" as const,
  language,
  title: "t",
  query,
  mitreTechniques: [],
  outcome: "nothing" as const,
  via: "report" as const,
  at: AT,
});

describe("reportedRunKey", () => {
  it("is the language plus the query fingerprint, and empty for an empty query", () => {
    expect(reportedRunKey("cql", CQL)).toBe(`cql:${vqlFingerprint(CQL)}`);
    expect(reportedRunKey("cql", `  ${CQL}\n`)).toBe(reportedRunKey("cql", CQL));
    expect(reportedRunKey("kql-device", CQL)).not.toBe(reportedRunKey("cql", CQL));
    expect(reportedRunKey("cql", "   ")).toBe("");
  });
});

describe("HuntReportedRunStore", () => {
  it("is empty for a fresh case and keeps what was added, idempotently", async () => {
    expect([...(await store.load("c1"))]).toEqual([]);
    await store.add("c1", [reportedRunKey("cql", CQL)]);
    await store.add("c1", [reportedRunKey("cql", CQL), ""]);
    expect([...(await new HuntReportedRunStore(cases).load("c1"))]).toEqual([reportedRunKey("cql", CQL)]);
  });

  it("loses no key when two adds race", async () => {
    await Promise.all([
      store.add("c1", [reportedRunKey("cql", CQL)]),
      new HuntReportedRunStore(cases).add("c1", [reportedRunKey("kql-device", KQL)]),
    ]);
    expect((await store.load("c1")).size).toBe(2);
  });

  it("seeds a case with no file from the ledger's reported rows only, and persists the seed on the first add", async () => {
    let ledger = recordHuntRun([], report("cql", CQL));
    ledger = recordDeploy(ledger, {
      source: "fleet",
      title: "d",
      vql: "SELECT * FROM pslist()",
      deployedAt: AT,
    });
    await outcomes.save("c1", ledger);
    expect([...(await store.load("c1"))]).toEqual([reportedRunKey("cql", CQL)]);
    // The first add writes the file even when every key is already in the seeded set (#3309 review).
    await store.add("c1", [reportedRunKey("cql", CQL)]);
    expect(JSON.parse(await readFile(file(), "utf8"))).toEqual([reportedRunKey("cql", CQL)]);
  });

  it("keeps a seeded key after the ledger drops it", async () => {
    await outcomes.save("c1", recordHuntRun([], report("cql", CQL)));
    await store.add("c1", [reportedRunKey("kql-device", KQL)]);
    await outcomes.save("c1", []);
    expect(await store.load("c1")).toEqual(
      new Set([reportedRunKey("cql", CQL), reportedRunKey("kql-device", KQL)]),
    );
  });

  it("throws on a corrupt file instead of reading it as empty, and an add never overwrites it", async () => {
    await writeFile(file(), "{not json", "utf8");
    await expect(store.load("c1")).rejects.toThrow();
    await expect(store.add("c1", [reportedRunKey("cql", CQL)])).rejects.toThrow();
    expect(await readFile(file(), "utf8")).toBe("{not json");
  });
});
