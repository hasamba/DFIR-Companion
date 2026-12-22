// #4029: the count shown before an attacker label is set. It must agree with what the label then does.
import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import {
  attackerImpact,
  IMPACT_SUPER_ROWS,
  readAttackerRaiseConfirm,
} from "../../src/analysis/attackerAddressImpact.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const BAD = "203.0.113.66";
const row = (id: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-05-02T10:00:00Z",
  description: `row ${id}`,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  sources: ["test"],
  srcIp: BAD,
  ...over,
});
const refused = {
  schemaVersion: "1.1.0",
  event: { category: "network", type: "flow", action: "deny" },
  time: { observed: "", normalized: "", timezone: "UTC", precision: "second", clockConfidence: "recorded" },
  evidence: { rawRecords: [{ source: "t", locator: "record:0" }] },
  producer: { importer: "t", parserVersion: "1", mappingVersion: "1" },
  fieldProvenance: {},
} as unknown as ForensicEvent["canonical"];

async function setup(rows: ForensicEvent[], raw: ForensicEvent[] = []) {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-attacker-impact-")));
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const forensicGateControlStore = new ForensicGateControlStore(store);
  const app = createApp(store, { stateStore, superTimelineStore, forensicGateControlStore });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await stateStore.save({ ...(await stateStore.load("c1")), forensicTimeline: rows });
  if (raw.length) await superTimelineStore.append("c1", raw);
  const impact = async (value: string, label: string) =>
    request(app).get("/cases/c1/ioc-attribution/impact").query({ value, label });
  const put = (value: string, label: string | null) =>
    request(app).put("/cases/c1/ioc-attribution").send({ value, label });
  const highs = async () =>
    (await stateStore.load("c1")).forensicTimeline.filter((e) => e.severity === "High").length;
  return { stateStore, forensicGateControlStore, impact, put, highs };
}

describe("GET ioc-attribution/impact (#4029)", () => {
  // protects=the counted number is the changed number, both ways, and counting changes nothing;
  // fails_when=count and result differ or a row is written; no_claim=none beyond protects
  it("counts what the label then does", async () => {
    const t = await setup([
      row("a"),
      row("b", { severity: "Medium", srcIp: undefined, dstIp: BAD }),
      row("c", { srcIp: "198.51.100.9" }),
      row("d", { canonical: refused }),
      row("i", { severity: "Critical" }),
    ]);
    const before = await t.stateStore.load("c1");
    const raise = await t.impact(BAD, "attacker");
    expect(raise.status).toBe(200);
    expect(raise.body).toEqual({
      raise: 2,
      lower: 0,
      refusedInbound: 1,
      belowMinimum: 0,
      belowMinimumIsFloor: false,
      confirmAbove: 200,
    });
    expect(await t.stateStore.load("c1")).toEqual(before);
    const saved = await t.put(BAD, "attacker");
    expect(JSON.parse(saved.headers["x-attacker-rows"])).toEqual({ raised: 2, lowered: 0 });
    expect(await t.highs()).toBe(2);
    expect((await t.impact(BAD, "attacker")).body).toMatchObject({ raise: 0, lower: 0 });
    expect((await t.impact(BAD, "ours")).body).toMatchObject({ raise: 0, lower: 2 });
    expect((await t.impact(BAD, "none")).body).toMatchObject({ raise: 0, lower: 2 });
    await t.put(BAD, null);
    expect(await t.highs()).toBe(0);
  });

  // protects=another labelled address keeps its rows out of the count; fails_when=they count as lowered;
  // no_claim=none beyond protects
  it("does not count a row another labelled address still holds up", async () => {
    const t = await setup([row("a", { dstIp: "198.51.100.9" })]);
    await t.put(BAD, "attacker");
    await t.put("198.51.100.9", "attacker");
    expect((await t.impact(BAD, "none")).body).toMatchObject({ raise: 0, lower: 0 });
  });

  // protects=rows only the raw record holds are counted above a Low minimum, by structured address;
  // fails_when=a text mention, an Info row, a row at the minimum or one the forensic timeline holds
  // counts; no_claim=none
  // beyond protects
  it("counts the rows the case minimum kept out", async () => {
    const raw = [
      row("low1"),
      row("low2"),
      row("info", { severity: "Info" }),
      row("text", { srcIp: undefined, description: `mentions ${BAD}` }),
      row("held"),
      row("atMinimum", { severity: "Medium" }),
    ];
    const t = await setup([row("held")], raw);
    expect((await t.impact(BAD, "attacker")).body.belowMinimum).toBe(0);
    await t.forensicGateControlStore.set("c1", { minSeverity: "Medium" });
    expect((await t.impact(BAD, "attacker")).body).toMatchObject({
      raise: 1,
      belowMinimum: 2,
      belowMinimumIsFloor: false,
    });
  });

  // protects=the raw read is bounded and says so; fails_when=it reads on, or a cut count reads as exact;
  // no_claim=none beyond protects
  it("stops at its limit and says the number is a lower bound", async () => {
    const raw = Array.from({ length: IMPACT_SUPER_ROWS + 50 }, (_, i) => row(`r${i}`));
    const t = await setup([], raw);
    await t.forensicGateControlStore.set("c1", { minSeverity: "Medium" });
    expect((await t.impact(BAD, "attacker")).body).toMatchObject({
      belowMinimum: IMPACT_SUPER_ROWS,
      belowMinimumIsFloor: true,
    });
  });

  // protects=a raw read that runs out of time is a lower bound, not an error; fails_when=the count throws
  // or reads as exact; no_claim=how long the default limit is
  it("discloses a raw read that was stopped by its time limit", async () => {
    const stop = new AbortController();
    async function* superRows() {
      yield [row("a")];
      stop.abort();
      throw new Error("aborted");
    }
    const t = await setup([]);
    const deps = {
      store: t.stateStore,
      labels: {},
      min: "Medium" as const,
      malicious: async () => new Set<string>(),
      signal: stop.signal,
      superRows,
    };
    const got = await attackerImpact(deps, "c1", BAD, "attacker");
    expect(got).toMatchObject({ belowMinimum: 1, belowMinimumIsFloor: true });
  });

  // protects=bad input is refused and a non-address counts nothing; fails_when=either throws or counts;
  // no_claim=none beyond protects
  it("refuses an unknown label and counts nothing for a domain", async () => {
    const t = await setup([row("a")]);
    expect((await t.impact(BAD, "enemy")).status).toBe(400);
    expect((await t.impact("", "attacker")).status).toBe(400);
    expect((await t.impact("evil.example", "attacker")).body).toMatchObject({ raise: 0, lower: 0 });
  });

  it("reads the question limit from the setting, 200 when it is not a whole number", () => {
    const of = (v?: string) => readAttackerRaiseConfirm({ DFIR_ATTACKER_RAISE_CONFIRM: v });
    expect([of(), of("0"), of("50"), of("-1"), of("many")]).toEqual([200, 0, 50, 200, 200]);
  });
});
