import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { excludeDeployedHunts } from "../../src/analysis/ai/hunts.js";
import { alreadyRanPredicate } from "../../src/analysis/ai/languageHunts.js";
import { reportedRunKey } from "../../src/analysis/huntReportedRunStore.js";
import {
  launchFingerprint,
  launchFingerprints,
} from "../../src/analysis/ai/watson/velo/launchFingerprint.js";
import { vqlFingerprint, type HuntOutcome } from "../../src/analysis/huntOutcomes.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #3208: the hunt-outcome ledger keeps only the newest 50 deploys, so a hunt that fell out of it was
// re-proposed. The exclusion also reads the uncapped deploy index; a corrupt index falls back to the
// ledger with a warning.

const VQL_A = "SELECT * FROM glob(globs='C:/Users/*/AppData/Roaming/*.exe')";
const VQL_B = "SELECT Name FROM pslist() WHERE Name =~ 'rundll32'";

const outcome = (i: number, vql: string): HuntOutcome => ({
  id: `o${i}`,
  source: "fleet",
  title: `hunt ${i}`,
  vqlFingerprint: vqlFingerprint(vql),
  vqlPreview: vql.slice(0, 40),
  mitreTechniques: [],
  deployedAt: "2026-11-01T00:00:00Z",
  status: "deployed",
});

// 50 ledger entries, none of them VQL A — A fell out of the capped ledger.
const fullLedger = Array.from({ length: 50 }, (_, i) => outcome(i, `SELECT ${i} FROM info()`));

let stateStore: StateStore;
let warns: string[];

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-huntidx-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  warns = [];
  const s = emptyState("c1");
  s.findings.push({
    id: "f1",
    title: "Dropped binary in AppData",
    description: "Unsigned binary on WS-A",
    severity: "High",
    mitreTechniques: ["T1204"],
    relatedIocs: [],
    status: "open",
  } as never);
  await stateStore.save(s);
});

function pipeline(opts: {
  ledger: HuntOutcome[];
  index?: { load(caseId: string): Promise<ReadonlySet<string>> };
  reported?: { load(caseId: string): Promise<ReadonlySet<string>> };
}): AnalysisPipeline {
  const suggestions = [VQL_A, VQL_B].map((vql, i) => ({ title: `h${i}`, rationale: "r", vql }));
  const analyze = vi.fn(async () => ({ rawText: JSON.stringify({ suggestions }) }));
  const noop = (): void => {};
  return new AnalysisPipeline({
    stateStore,
    synthesisProvider: { name: "fake", analyze } as never,
    imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    logger: { debug: noop, info: noop, error: noop, warn: (m: string) => warns.push(m) } as never,
    huntOutcomeStore: { load: async () => opts.ledger } as never,
    ...(opts.index ? { huntFingerprintIndex: opts.index } : {}),
    ...(opts.reported ? { huntReportedRunIndex: opts.reported } : {}),
  });
}

describe("hunt suggestion exclusion reads the uncapped deploy index (#3208)", () => {
  it("drops a hunt that fell out of the 50-entry ledger but is in the index", async () => {
    const index = { load: async () => new Set([vqlFingerprint(VQL_A)]) };
    const out = await pipeline({ ledger: fullLedger, index }).suggestHunts("c1");
    expect(out.map((s) => s.vql)).toEqual([VQL_B]);
  });

  it("falls back to the ledger, without throwing, when the index is unreadable", async () => {
    const index = {
      load: async (): Promise<ReadonlySet<string>> => {
        throw new Error("corrupt hunt-fingerprints.json");
      },
    };
    const out = await pipeline({ ledger: [outcome(1, VQL_A)], index }).suggestHunts("c1");
    expect(out.map((s) => s.vql)).toEqual([VQL_B]);
    expect(warns.some((w) => w.includes("fingerprint index unreadable, using the ledger only"))).toBe(true);
  });

  it("behaves as before when no index is wired (scripts)", async () => {
    const out = await pipeline({ ledger: [outcome(1, VQL_A)] }).suggestHunts("c1");
    expect(out.map((s) => s.vql)).toEqual([VQL_B]);
    const none = await pipeline({ ledger: fullLedger }).suggestHunts("c1");
    expect(none.map((s) => s.vql)).toEqual([VQL_A, VQL_B]);
  });
});

describe("excludeDeployedHunts (#3208)", () => {
  it("drops a comment-only variant whose canonical key is in the index", () => {
    const variant = { vql: `-- re-run\n${VQL_A}` };
    const canonicalOnly = new Set(launchFingerprints(VQL_A).slice(1));
    expect(canonicalOnly.size).toBe(1);
    expect(excludeDeployedHunts([variant], [], canonicalOnly)).toEqual([]);
  });

  it("drops a collection for host H when its host key is in the index, and only then", () => {
    const indexed = new Set([launchFingerprint(VQL_A, "WS-A")]);
    const onH = { vql: VQL_A, targetHost: "WS-A" };
    const onOther = { vql: VQL_A, targetHost: "WS-B" };
    const fleet = { vql: VQL_A };
    expect(excludeDeployedHunts([onH, onOther, fleet], [], indexed)).toEqual([onOther, fleet]);
  });

  it("still drops a collection whose VQL is in the ledger as a fleet deploy, with an empty index", () => {
    const onH = { vql: VQL_A, targetHost: "WS-A" };
    expect(excludeDeployedHunts([onH], [outcome(1, VQL_A)], new Set())).toEqual([]);
  });

  it("drops a collection when the index holds only that VQL's fleet key", () => {
    const onH = { vql: VQL_A, targetHost: "WS-A" };
    expect(excludeDeployedHunts([onH], [], new Set([launchFingerprint(VQL_A)]))).toEqual([]);
  });
});

// #3309: runs the analyst reported (Ran it / Run in Falcon) live in their own uncapped set, which the
// exclusion reads next to the ledger — and Watson's launch index never does.
describe("reported runs stay excluded after the ledger drops them (#3309)", () => {
  const CQL = "#event_simpleName=DnsRequest | DomainName=/example/i";

  it("drops a VQL suggestion that is only in the reported set", () => {
    const reported = new Set([reportedRunKey("vql", VQL_A)]);
    expect(excludeDeployedHunts([{ vql: VQL_A }, { vql: VQL_B }], [], new Set(), reported)).toEqual([
      { vql: VQL_B },
    ]);
  });

  it("does not drop a VQL suggestion whose text was reported in another language", () => {
    const reported = new Set([reportedRunKey("cql", VQL_A)]);
    expect(excludeDeployedHunts([{ vql: VQL_A }], fullLedger, new Set(), reported)).toEqual([{ vql: VQL_A }]);
  });

  it("a language hunt reported in that language is already-ran with a full ledger that no longer holds it", () => {
    const ran = alreadyRanPredicate(fullLedger, new Set([reportedRunKey("cql", CQL)]), "cql");
    expect(ran(CQL)).toBe(true);
    expect(ran(`  ${CQL}\n`)).toBe(true);
    expect(alreadyRanPredicate(fullLedger, new Set([reportedRunKey("cql", CQL)]), "spl")(CQL)).toBe(false);
    expect(alreadyRanPredicate(fullLedger, new Set(), "cql")(CQL)).toBe(false);
  });

  it("suggestHunts drops a reported VQL that fell out of the ledger, and a bad set falls back with a warning", async () => {
    const reported = { load: async () => new Set([reportedRunKey("vql", VQL_A)]) };
    const p = pipeline({ ledger: fullLedger, reported });
    expect((await p.suggestHunts("c1")).map((s) => s.vql)).toEqual([VQL_B]);
    const broken = {
      load: async (): Promise<ReadonlySet<string>> => {
        throw new Error("corrupt hunt-reported-runs.json");
      },
    };
    const out = await pipeline({ ledger: [outcome(1, VQL_A)], reported: broken }).suggestHunts("c1");
    expect(out.map((s) => s.vql)).toEqual([VQL_B]);
    expect(warns.some((w) => w.includes("reported-run set unreadable"))).toBe(true);
  });
});
