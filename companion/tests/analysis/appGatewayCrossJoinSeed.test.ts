// #3718 — the access-file-second half of the App Gateway join across uploads: the seed read from the
// forensic timeline, the seeded learner, the fold that lists a folded row's requests, and the Sigma
// re-grade of a seeded row (addendum, AC 16). Synthetic values only.
import { describe, expect, it } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAgwJoinLearner, type AgwFacts } from "../../src/analysis/appGatewayJoin.js";
import { createAgwFold } from "../../src/analysis/appGatewayFold.js";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { AGW_SEED_ROWS, agwSeedNote, seedAgwJoin } from "../../src/analysis/ingest/agwJoinSeed.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader, type SigmaGradingSnapshot } from "../../src/analysis/sigmaImportGrade.js";
import { sigmaRuleMitreIndex } from "../../src/analysis/sigmaRegradeSources.js";
import { loadRegradePlan } from "../../src/routes/sigmaRegradePlan.js";
import type { EntityQuery } from "../../src/analysis/stateStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { MappedEvent, SiemEvent } from "../../src/analysis/siemImport.js";
import { jsonl } from "../helpers/appGatewayFixtures.js";
import { HAFNIUM, HAFNIUM_PATH } from "../helpers/appGatewaySigmaFixtures.js";
import { GW1, req, txnOf, waf } from "../helpers/agwCrossJoinFixtures.js";

const G1 = GW1.toLowerCase();
const SQLI: AgwFacts = { families: ["SQLi"], blocked: false, allowed: false };
const seedOf = (...ns: number[]) => new Map(ns.map((n) => [`${G1}|${txnOf(n)}`, SQLI] as const));

const wafRowEvent = (i: number, t: number): ForensicEvent => ({
  id: `w${i}`,
  timestamp: "2026-12-01T10:00:00.000Z",
  description: `WAF Matched rule 942100 (SQLi) #${i}`,
  severity: "Medium",
  mitreTechniques: ["T1190"],
  relatedFindingIds: [],
  sourceScreenshots: ["waf.jsonl"],
  canonical: {
    agwWaf: {
      gateway: G1,
      txns: [{ t: txnOf(t), f: ["SQLi"], b: false, a: false }],
      total: 1,
      overflow: false,
    },
  } as ForensicEvent["canonical"],
});

/** A forensic timeline of `rows`, paged as the store pages it, recording every query. */
function fakeStore(rows: ForensicEvent[]) {
  const queries: EntityQuery[] = [];
  return {
    queries,
    async queryForensicTimeline(_caseId: string, q: EntityQuery) {
      queries.push(q);
      const from = q.cursor ?? 0;
      const entities = rows.slice(from, from + (q.limit ?? 500));
      const next = from + entities.length;
      return { entities, nextCursor: next < rows.length ? next : null, total: rows.length } as never;
    },
  };
}

// protects=the seed reads WAF rows only through the block prefilter, rebuilds their verdicts, and
// discloses the row cap; fails_when=the query is not prefiltered on "agwWaf", a verdict is lost, or a
// capped read is not said; no_claim=the store's own LIKE prefilter.
describe("seedAgwJoin (#3718)", () => {
  it("rebuilds the verdicts of the WAF rows, prefiltered on the block", async () => {
    const store = fakeStore([wafRowEvent(1, 5), wafRowEvent(2, 6)]);
    const seed = await seedAgwJoin(store, "c1");
    expect(store.queries[0]).toMatchObject({ searchLike: '%"agwWaf"%', searchPrefilter: true });
    expect([...seed.verdicts.keys()]).toEqual([`${G1}|${txnOf(5)}`, `${G1}|${txnOf(6)}`]);
    expect(seed.truncated).toBe(false);
    expect(agwSeedNote(seed)).toBe("");
  });

  it("stops at the row cap and says so", async () => {
    const rows = Array.from({ length: AGW_SEED_ROWS + 1 }, (_, i) => wafRowEvent(i, i));
    const seed = await seedAgwJoin(fakeStore(rows), "c1");
    expect(seed.truncated).toBe(true);
    expect(agwSeedNote(seed)).toContain(`stopped after ${AGW_SEED_ROWS} rows`);
  });
});

// protects=R4 seeding: the upload's own verdicts first, the seed fills the bound, a key both hold is
// merged and marked seeded only when the seed changed it; fails_when=the seed crowds out an own
// verdict, an unchanged key is marked seeded, or a changed one loses its own facts; no_claim=mapping.
describe("the seeded learner (#3718 R4)", () => {
  it("keeps own verdicts first and marks only what the seed changed", () => {
    const learner = createAgwJoinLearner(
      3,
      new Map([...seedOf(5, 6, 7), [`${G1}|${txnOf(8)}`, { ...SQLI, blocked: true }]]),
    );
    learner.add([waf(8), waf(9)]);
    const join = learner.finish();
    expect(join.verdicts.get(`${G1}|${txnOf(9)}`)).toEqual(SQLI);
    const mixed = join.verdicts.get(`${G1}|${txnOf(8)}`)!;
    expect(mixed).toMatchObject({ blocked: true, seeded: true, own: SQLI });
    expect(join.verdicts.get(`${G1}|${txnOf(5)}`)).toMatchObject({ ...SQLI, seeded: true });
    expect(join.verdicts.size).toBe(3);
    expect(join.overflow).toBe(2);
    const same = createAgwJoinLearner(undefined, seedOf(5));
    same.add([waf(5)]);
    expect(same.finish().verdicts.get(`${G1}|${txnOf(5)}`)).toEqual(SQLI);
  });
});

const mapped = (row: Partial<MappedEvent>): MappedEvent => ({
  timestamp: "",
  description: "",
  severity: "Low",
  mitre: [],
  aggKey: "k",
  ...row,
});
const accessBlock = (t: number) => ({ keys: { [G1]: [txnOf(t)] }, total: 1, overflow: false, success: true });

// protects=R2: a folded group lists the requests that reached it, and a group whose members were not
// collected (a mixed budget group) carries no block and is counted; fails_when=a folded row keeps only
// its shown member's id, or a mixed group keeps a block; no_claim=the stream's routing itself.
describe("the fold (#3718 R2)", () => {
  it("lists every member of a folded group and drops the block of an uncollected one", () => {
    const fold = createAgwFold();
    for (const t of [1, 2, 3]) fold.add(mapped({ canonical: { agwAccess: accessBlock(t) } as never }), "g");
    const shown = { canonical: { agwAccess: accessBlock(1) } } as unknown as SiemEvent;
    const { events, unchecked } = fold.stamp(
      [
        { ...shown, id: "a", count: 3, aggKey: "g" },
        { ...shown, id: "b", count: 4, aggKey: "budget|Low|web GET 403" },
        { ...shown, id: "c", aggKey: "x" },
      ] as SiemEvent[],
      undefined,
    );
    expect(events[0].canonical?.agwAccess).toMatchObject({ keys: { [G1]: [1, 2, 3].map(txnOf) }, total: 3 });
    expect(events[1].canonical?.agwAccess).toBeUndefined();
    expect(events[2].canonical?.agwAccess?.keys).toEqual({ [G1]: [txnOf(1)] });
    expect(unchecked).toBe(4);
  });

  it("a seeded folded row reads 'N of N' once, through the shared builder", () => {
    const rows = parseAppGateway(jsonl([req(5), req(6), req(7)]), { seed: seedOf(5, 6, 7) }).events;
    const row = rows.find((e) => e.canonical?.agwAccess)!;
    expect(row.count).toBe(3);
    expect(row.description).toContain(
      "[waf verdict: matched, not blocked: SQLi — answered 2xx — 3 of 3 requests; from a separate upload]",
    );
  });
});

const statuses = ["stable", "test"];
const on = loadBundledSigmaRuleSet({ statuses }).set;
const off = loadBundledSigmaRuleSet({ statuses, disabled: new Map([[HAFNIUM, "test: disabled"]]) }).set;
const snapOn = createSigmaImportGrader(on).snapshot()!;
const snapOff = createSigmaImportGrader(off).snapshot()!;

async function regrade(text: string, rows: ForensicEvent[], snapshot: SigmaGradingSnapshot) {
  const dir = await mkdtemp(join(tmpdir(), "dfir-agw-seed-regrade-"));
  await writeFile(join(dir, "0001_agw.jsonl"), text);
  return loadRegradePlan(
    {
      stateStore: {
        async *forensicTimelineBatches() {
          yield rows;
        },
      },
      importsDir: dir,
      snapshot,
      gate: "Low",
      ruleMitre: sigmaRuleMitreIndex(on),
    },
    "c1",
  );
}

const asStored = (rows: SiemEvent[]): ForensicEvent[] =>
  rows.map((e, i) => ({
    ...e,
    id: `r${i + 1}`,
    relatedFindingIds: [],
    sourceScreenshots: ["0001_agw.jsonl"],
  }));

// protects=addendum AC 16 and R5: the Sigma re-grade pairs a seeded row (its description holds only
// its own file's words) and never lowers the grade or drops the T1190 a WAF verdict from another
// upload owns; fails_when=the row is unmatched, changed by an unchanged rule set, or lowered below
// High / stripped of T1190 or its note when a rule is disabled; no_claim=rows graded in their own upload.
describe("Sigma re-grade of a seeded row (#3718 AC 16)", () => {
  it("an unchanged rule set reports zero changes; the row pairs and stays High", async () => {
    const text = jsonl([req(5)]);
    const rows = asStored(parseAppGateway(text, { seed: seedOf(5), sigma: snapOn }).events);
    expect(rows[0].severity).toBe("High");
    const p = await regrade(text, rows, snapOn);
    expect(p.counts).toMatchObject({ unmatched: 0, changed: 0, tokenOnly: 0, raised: 0, lowered: 0 });
    expect(p.rows.map((r) => r.after)).toEqual(["High"]);
  });

  it("a file whose identical requests are part seeded, part not, pairs with an unchanged rule set", async () => {
    const text = jsonl([1, 2, 3, 4, 5].map((t) => req(t)));
    const rows = asStored(parseAppGateway(text, { seed: seedOf(1, 2, 3), sigma: snapOn }).events);
    expect(rows.map((e) => e.count ?? 1).sort()).toEqual([2, 3]);
    const p = await regrade(text, rows, snapOn);
    // Both rows pair. notKept counts the folded members a row does not show (5 requests, 2 rows): the
    // same #3719 count an unseeded file of 5 folded requests gives (4 of 5), not a pairing failure.
    expect(p.counts).toMatchObject({
      unmatched: 0,
      changed: 0,
      notKept: 3,
      raised: 0,
      lowered: 0,
      unchanged: 2,
    });
  });

  it("a disabled rule keeps the WAF-owned High, T1190 and note", async () => {
    const text = jsonl([req(5, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH, RequestQuery: "" })]);
    const rows = asStored(parseAppGateway(text, { seed: seedOf(5), sigma: snapOn }).events);
    expect(rows[0].severity).toBe("High");
    const p = await regrade(text, rows, snapOff);
    expect(p.counts.unmatched).toBe(0);
    const after = (p.rows[0].forensic ?? p.rows[0].super)!.after;
    expect(after.severity).toBe("High");
    expect(after.mitreTechniques).toContain("T1190");
    expect(after.description).toContain("[waf verdict: matched, not blocked: SQLi — answered 2xx");
  });
});
