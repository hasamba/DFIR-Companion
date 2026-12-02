import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { seedDemoCase } from "../../src/analysis/seedDemoCase.js";
import { buildStixBundle, type StixBundle } from "../../src/reports/stix.js";
import { buildIocBlocklistStix } from "../../src/reports/iocBlocklist.js";
import { emptyState, type InvestigationState, type IocEnrichment } from "../../src/analysis/stateTypes.js";

// STIX 2.1 §3.2: `created` is set once and is the same for every version of an object, so a
// re-export after a case edit must keep it and move only `modified` (#3198).

const CREATED = "2026-05-01T08:00:00.000Z";
const UPDATED_A = "2026-05-20T12:00:00.000Z";
const UPDATED_B = "2026-05-21T15:30:00.000Z";

function enrich(verdict: IocEnrichment["verdict"]): IocEnrichment {
  return { source: "VT", verdict, fetchedAt: "2026-05-20T09:00:00Z", status: "live" };
}

function caseState(updatedAt: string): InvestigationState {
  const state = emptyState("c1");
  state.iocs.push({
    id: "i1",
    type: "domain",
    value: "evil.example.test",
    firstSeen: "2026-05-20T09:00:00Z",
    enrichments: [enrich("malicious")],
  });
  state.findings.push({
    id: "f1",
    severity: "High",
    title: "A finding",
    description: "d",
    relatedIocs: ["i1"],
    sourceScreenshots: [],
    mitreTechniques: ["T1071"],
    firstSeen: "2026-05-20T09:00:00Z",
    lastUpdated: "2026-05-20T10:00:00Z",
    status: "open",
  });
  state.mitreTechniques.push({ id: "T1071", name: "Application Layer Protocol", findingIds: ["f1"] });
  state.updatedAt = updatedAt;
  return state;
}

type Builder = (state: InvestigationState, caseCreatedAt?: string) => StixBundle;

const builders: Array<[string, Builder]> = [
  ["full STIX bundle", (s, c) => buildStixBundle(s, { caseCreatedAt: c })],
  ["STIX block-list", (s, c) => buildIocBlocklistStix(s, { caseCreatedAt: c })],
];

describe.each(builders)("%s timestamps (#3198)", (_name, build) => {
  it("keeps id and created across a re-export after an edit; only modified moves", () => {
    const a = build(caseState(UPDATED_A), CREATED);
    const b = build(caseState(UPDATED_B), CREATED);
    expect(a.objects.length).toBeGreaterThan(0);
    expect(b.objects.map((o) => o.id)).toEqual(a.objects.map((o) => o.id));
    for (const o of a.objects) {
      expect(o.created).toBe(CREATED);
      expect(o.modified).toBe(UPDATED_A);
    }
    for (const o of b.objects) {
      expect(o.created).toBe(CREATED);
      expect(o.modified).toBe(UPDATED_B);
    }
  });

  it("stays byte-identical for unchanged inputs", () => {
    expect(JSON.stringify(build(caseState(UPDATED_A), CREATED))).toBe(
      JSON.stringify(build(caseState(UPDATED_A), CREATED)),
    );
  });

  it("falls back to updatedAt for both timestamps without a case creation time", () => {
    for (const o of build(caseState(UPDATED_A)).objects) {
      expect(o.created).toBe(UPDATED_A);
      expect(o.modified).toBe(UPDATED_A);
    }
  });

  it("never emits modified earlier than created when the case was created after updatedAt", () => {
    const later = "2026-06-01T00:00:00.000Z";
    for (const o of build(caseState(UPDATED_A), later).objects) {
      expect(o.created).toBe(later);
      expect(o.modified).toBe(later);
    }
  });

  it("ignores an unparseable case creation time", () => {
    for (const o of build(caseState(UPDATED_A), "not a date").objects) {
      expect(o.created).toBe(UPDATED_A);
      expect(o.modified).toBe(UPDATED_A);
    }
  });
});

describe("full bundle and block-list agree on one indicator (#3198)", () => {
  it("gives the same indicator id the same created and modified", () => {
    const state = caseState(UPDATED_B);
    const full = buildStixBundle(state, { caseCreatedAt: CREATED }).objects.find(
      (o) => o.type === "indicator",
    );
    const list = buildIocBlocklistStix(state, { caseCreatedAt: CREATED }).objects[0];
    expect(full).toBeDefined();
    expect(list.id).toBe(full?.id);
    expect(list.created).toBe(full?.created);
    expect(list.modified).toBe(full?.modified);
  });
});

describe("ReportWriter passes the case creation time to both STIX exports (#3198)", () => {
  it("stamps created with the case meta createdAt", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-stix-created-"));
    await seedDemoCase(root, { caseId: "demo" });
    const cases = new CaseStore(root);
    const states = new StateStore(cases);
    // An edit after the case was created: updatedAt moves past createdAt, so the two differ.
    await states.save({ ...(await states.load("demo")), updatedAt: "2026-07-01T00:00:00.000Z" });
    const writer = new ReportWriter(cases, states);
    const meta = await cases.getCaseMeta("demo");
    expect(meta?.createdAt).toBeTruthy();
    const created = new Date(meta?.createdAt ?? "").toISOString();
    const full = await writer.stixBundle("demo");
    const list = (await writer.iocBlocklist("demo", "stix", { minSeverity: "Info" })) as StixBundle;
    expect(full.objects.length).toBeGreaterThan(0);
    for (const o of [...full.objects, ...list.objects]) {
      expect(o.created).toBe(created);
      expect(o.modified).toBe("2026-07-01T00:00:00.000Z");
    }
  }, 60_000);
});
