import { describe, it, expect } from "vitest";
import {
  observedTechniqueSequence,
  observedSequences,
  matchPlaybook,
  rankPlaybooks,
  buildPlaybookMatchResult,
  BASE_MATCH_WEIGHT,
  DEFAULT_MIN_SCORE,
  PLAYBOOK_MATCH_CAVEAT,
  DEFAULT_TOP_N,
  MIN_MATCHED_STEPS,
  stepTactic,
  stepTechniqueIds,
  type ObservedSequence,
  type Playbook,
  type KnownPlaybooksDataset,
  type ObservedTechnique,
  type PlaybookMatch,
  type PlaybookMatchOptions,
  type PlaybookMatchResult,
  type PlaybookStep,
  type PlaybookStepMatch,
} from "../../src/analysis/playbookMatch.js";
import { baseTechniqueId, normalizeTechniqueId } from "../../src/analysis/adversaryHints.js";
import { loadKnownPlaybooks } from "../../src/analysis/knownPlaybooksData.js";
import { UNKNOWN_HOST } from "../../src/analysis/sessionSegmentation.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const ev = (id: string, timestamp: string, techniques: string[], asset?: string): ForensicEvent => ({
  id,
  timestamp,
  description: id,
  severity: "High",
  mitreTechniques: techniques,
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...(asset ? { asset } : {}),
});

// A bare case-scope sequence from technique ids, for the tests that only care about order.
const seq = (...techniques: string[]): ObservedSequence => ({
  scope: "case",
  techniques: techniques.map((technique, i) => ({ technique, eventId: `e${i}` })),
});

const conti: Playbook = {
  name: "Conti",
  description: "",
  steps: [
    { technique: "T1566.001", name: "Spearphish" },
    { technique: "T1059.001", name: "PowerShell" },
    { technique: "T1003.001", name: "LSASS dump" },
    { technique: "T1021.002", name: "Lateral SMB" },
    { technique: "T1486", name: "Encryption" },
  ],
};

const dataset = (playbooks: Playbook[]): KnownPlaybooksDataset => ({
  source: "test",
  generated: "2026-07-24",
  playbooks,
});

// Matching is only meaningful if the chronology is right, so these guard the ordering itself.
describe("observedTechniqueSequence", () => {
  it("orders techniques chronologically by event timestamp", () => {
    const s = observedTechniqueSequence([
      ev("e2", "2026-01-02T00:00:00Z", ["T1003.001"]),
      ev("e1", "2026-01-01T00:00:00Z", ["T1566.001", "T1059.001"]),
    ]);
    expect(s.map((t) => t.technique)).toEqual(["T1566.001", "T1059.001", "T1003.001"]);
  });

  it("carries the source event id so a matched step can jump to its evidence", () => {
    const s = observedTechniqueSequence([ev("evt-42", "2026-01-01T00:00:00Z", ["T1486"])]);
    expect(s).toEqual([{ technique: "T1486", eventId: "evt-42" }]);
  });

  it("orders by real instant, not string order, across mixed UTC offsets", () => {
    // 10:00+02:00 is 08:00Z — genuinely BEFORE 09:00Z, though it sorts after as a string.
    const s = observedTechniqueSequence([
      ev("lsass", "2026-01-01T09:00:00Z", ["T1003.001"]),
      ev("phish", "2026-01-01T10:00:00+02:00", ["T1566.001"]),
    ]);
    expect(s.map((t) => t.technique)).toEqual(["T1566.001", "T1003.001"]);
    // …and the chain therefore reads as in-order rather than out-of-order.
    const m = matchPlaybook(conti, { scope: "case", techniques: s });
    expect(m.steps.map((x) => x.status)).toEqual(["matched", "missing", "matched", "missing", "missing"]);
  });

  it("sorts an unparseable timestamp to the END, never to the front of the chain", () => {
    // A blank-timestamped encryption event at the head would make T1486 look like step one and
    // knock the real Impact step out-of-order in every playbook.
    const s = observedTechniqueSequence([
      ev("known", "2026-01-01T01:00:00Z", ["T1566.001"]),
      ev("undated", "", ["T1486"]),
    ]);
    expect(s.map((t) => t.technique)).toEqual(["T1566.001", "T1486"]);
  });

  it("drops non-technique ids and collapses adjacent duplicates", () => {
    const s = observedTechniqueSequence([
      ev("e1", "2026-01-01T00:00:00Z", ["nonsense", "T1059.001"]),
      ev("e2", "2026-01-01T00:00:01Z", ["T1059.001", "T1486"]),
    ]);
    expect(s.map((t) => t.technique)).toEqual(["T1059.001", "T1486"]);
  });

  it("returns an empty sequence when no events carry techniques", () => {
    expect(observedTechniqueSequence([ev("e1", "2026-01-01T00:00:00Z", [])])).toEqual([]);
  });
});

describe("observedSequences", () => {
  it("adds a per-host scope alongside the case scope on a multi-host timeline", () => {
    const scopes = observedSequences([
      ev("e1", "2026-01-01T00:00:00Z", ["T1566.001"], "WKSTN01"),
      ev("e2", "2026-01-01T00:01:00Z", ["T1003.001"], "WKSTN01"),
      ev("e3", "2026-01-01T00:02:00Z", ["T1486"], "DC01"),
    ]);
    expect(scopes.map((s) => `${s.scope}:${s.host ?? "-"}`)).toEqual(["case:-", "host:DC01", "host:WKSTN01"]);
    expect(scopes[0].techniques).toHaveLength(3);
  });

  it("skips host scopes on a single-host case (they would duplicate the case scope)", () => {
    const scopes = observedSequences([
      ev("e1", "2026-01-01T00:00:00Z", ["T1566.001"], "WKSTN01"),
      ev("e2", "2026-01-01T00:01:00Z", ["T1486"], "WKSTN01"),
    ]);
    expect(scopes).toHaveLength(1);
    expect(scopes[0].scope).toBe("case");
  });

  it("gives events with no recorded asset no host scope of their own", () => {
    // That bucket can hold several machines — treating it as one host would invent a chain.
    const scopes = observedSequences([
      ev("e1", "2026-01-01T00:00:00Z", ["T1566.001"]),
      ev("e2", "2026-01-01T00:01:00Z", ["T1486"], "DC01"),
    ]);
    expect(scopes.map((s) => s.scope)).toEqual(["case", "host"]);
    expect(scopes[1].host).toBe("DC01");
  });
});

describe("matchPlaybook", () => {
  it("scores a full in-order chain at 100 and marks all steps matched/exact", () => {
    const m = matchPlaybook(conti, seq("T1566.001", "T1059.001", "T1003.001", "T1021.002", "T1486"));
    expect(m.score).toBe(100);
    expect(m.matchedCount).toBe(5);
    expect(m.exactCount).toBe(5);
    expect(m.missingCount).toBe(0);
    expect(m.outOfOrderCount).toBe(0);
    expect(m.steps.every((s) => s.status === "matched" && s.matchKind === "exact")).toBe(true);
  });

  it("reports the event id behind each matched step", () => {
    const events = [
      ev("phish", "2026-01-01T00:00:00Z", ["T1566.001"]),
      ev("ps", "2026-01-01T00:01:00Z", ["T1059.001"]),
    ];
    const m = matchPlaybook(conti, { scope: "case", techniques: observedTechniqueSequence(events) });
    expect(m.steps[0].matchedEventId).toBe("phish");
    expect(m.steps[1].matchedEventId).toBe("ps");
    expect(m.steps[2].matchedEventId).toBeUndefined(); // missing steps have no evidence to point at
  });

  it("allows unrelated techniques between playbook steps (subsequence match)", () => {
    const m = matchPlaybook(
      conti,
      seq("T1566.001", "T1190", "T1059.001", "T1105", "T1003.001", "T1078", "T1021.002", "T1486"),
    );
    expect(m.matchedCount).toBe(5);
    expect(m.missingCount).toBe(0);
    expect(m.score).toBe(100);
  });

  it("marks unseen steps missing and computes a partial score", () => {
    const m = matchPlaybook(conti, seq("T1566.001", "T1059.001"));
    expect(m.matchedCount).toBe(2);
    expect(m.missingCount).toBe(3);
    expect(m.score).toBe(40);
    expect(m.steps.map((s) => s.status)).toEqual(["matched", "matched", "missing", "missing", "missing"]);
  });

  it("separates out-of-order steps from missing ones in the counts", () => {
    const m = matchPlaybook(conti, seq("T1003.001", "T1566.001", "T1059.001"));
    const lsass = m.steps.find((s) => s.step.technique === "T1003.001");
    expect(lsass?.status).toBe("out-of-order");
    expect(m.matchedCount).toBe(2);
    expect(m.outOfOrderCount).toBe(1);
    expect(m.missingCount).toBe(2); // only the two never seen at all
    // the three counts partition the playbook exactly, so a UI tally always adds up
    expect(m.matchedCount + m.outOfOrderCount + m.missingCount).toBe(conti.steps.length);
  });

  it("awards partial credit for a base-technique match and ranks it below an exact one", () => {
    // Playbook wants T1059.001 (PowerShell); case observed T1059.003 (cmd) — same base.
    const m = matchPlaybook(conti, seq("T1566.001", "T1059.003", "T1003.001", "T1021.002", "T1486"));
    expect(m.matchedCount).toBe(5);
    expect(m.exactCount).toBe(4);
    const ps = m.steps.find((s) => s.step.technique === "T1059.001");
    expect(ps?.status).toBe("matched");
    expect(ps?.matchKind).toBe("base");
    expect(m.score).toBe(Math.round(((4 + BASE_MATCH_WEIGHT) / 5) * 100));
  });
});

describe("rankPlaybooks", () => {
  const lockbit: Playbook = {
    name: "LockBit",
    description: "",
    steps: [
      { technique: "T1190", name: "Exploit App" },
      { technique: "T1105", name: "Tool Transfer" },
      { technique: "T1071.001", name: "C2" },
      { technique: "T1486", name: "Encryption" },
    ],
  };

  it("ranks by score and drops playbooks that barely overlap", () => {
    // Conti's chain is observed end to end; LockBit shares only its final encryption step, which
    // is an overlap rather than a sequence — even with the score floor off it must not surface.
    const observed = seq("T1566.001", "T1059.001", "T1003.001", "T1021.002", "T1486");
    const ranked = rankPlaybooks([conti, lockbit], [observed], { topN: 3, minScore: 0 });
    expect(ranked.map((m) => m.name)).toEqual(["Conti"]);
    expect(ranked[0].score).toBe(100);
  });

  it("caps results at topN", () => {
    const many = Array.from({ length: 5 }, (_, i) => ({
      name: `P${i}`,
      description: "",
      steps: [
        { technique: "T1078", name: "Valid Accounts" },
        { technique: "T1486", name: "Encryption" },
      ],
    }));
    expect(rankPlaybooks(many, [seq("T1078", "T1486")], { topN: 2 })).toHaveLength(2);
  });

  it("returns nothing for an empty observed sequence", () => {
    expect(rankPlaybooks([conti, lockbit], [seq()])).toEqual([]);
  });

  it("drops a single-technique overlap — one shared step is not a sequence", () => {
    // T1486 alone hits every ransomware playbook's last step; reporting it as a ~20% match reads
    // as weak attribution rather than the non-signal it is.
    expect(rankPlaybooks([conti, lockbit], [seq("T1486")])).toEqual([]);
  });

  it("applies the score floor, and honours an explicit override", () => {
    const observed = [seq("T1566.001", "T1059.001")]; // 2 of Conti's 5 steps ⇒ 40
    expect(rankPlaybooks([conti], observed, { minScore: 60 })).toEqual([]);
    expect(rankPlaybooks([conti], observed, { minScore: DEFAULT_MIN_SCORE })).toHaveLength(1);
  });

  it("keeps a playbook's best-scoring scope and says which one it was", () => {
    // The full Conti chain plays out on WKSTN01; DC01 only ever shows encryption. Interleaved at
    // case scope the chain still holds, but the per-host slice is what makes it unambiguous.
    const scopes = observedSequences([
      ev("a", "2026-01-01T00:00:00Z", ["T1566.001"], "WKSTN01"),
      ev("b", "2026-01-01T00:01:00Z", ["T1059.001"], "WKSTN01"),
      ev("c", "2026-01-01T00:02:00Z", ["T1003.001"], "WKSTN01"),
      ev("d", "2026-01-01T00:03:00Z", ["T1021.002"], "WKSTN01"),
      ev("e", "2026-01-01T00:04:00Z", ["T1486"], "WKSTN01"),
      ev("f", "2026-01-01T00:05:00Z", ["T1486"], "DC01"),
    ]);
    const ranked = rankPlaybooks([conti], scopes);
    expect(ranked[0].score).toBe(100);
    expect(["case", "host"]).toContain(ranked[0].scope);
  });

  it("finds a chain on one host that the interleaved case timeline breaks", () => {
    // WKSTN01 runs the whole Conti chain, but tags PowerShell coarsely as T1059.003. A LATE,
    // unrelated T1059.001 on DC01 is an exact hit for that step, so at case scope the walk prefers
    // it and drags the cursor past everything after it — steps 3-5 fall out-of-order. The per-host
    // slice has no such decoy and keeps the real chain.
    const scopes = observedSequences([
      ev("a", "2026-01-01T00:00:00Z", ["T1566.001"], "WKSTN01"),
      ev("b", "2026-01-01T00:01:00Z", ["T1059.003"], "WKSTN01"),
      ev("c", "2026-01-01T00:02:00Z", ["T1003.001"], "WKSTN01"),
      ev("d", "2026-01-01T00:03:00Z", ["T1021.002"], "WKSTN01"),
      ev("e", "2026-01-01T00:04:00Z", ["T1486"], "WKSTN01"),
      ev("decoy", "2026-01-01T00:05:00Z", ["T1059.001"], "DC01"),
    ]);
    const caseOnly = matchPlaybook(conti, scopes[0]);
    expect(caseOnly.matchedCount).toBe(2);
    expect(caseOnly.outOfOrderCount).toBe(3);

    const best = rankPlaybooks([conti], scopes)[0];
    expect(best.scope).toBe("host");
    expect(best.host).toBe("WKSTN01");
    expect(best.matchedCount).toBe(5);
    expect(best.score).toBe(Math.round(((4 + BASE_MATCH_WEIGHT) / 5) * 100));
  });

  it("ranks an exact-heavy playbook above a base-heavy one at equal matched counts", () => {
    const exactPlaybook: Playbook = {
      name: "Exact",
      description: "",
      steps: [
        { technique: "T1059.001", name: "PowerShell" },
        { technique: "T1486", name: "Encryption" },
      ],
    };
    const basePlaybook: Playbook = {
      name: "Base",
      description: "",
      steps: [
        { technique: "T1059.003", name: "Cmd" },
        { technique: "T1486", name: "Encryption" },
      ],
    };
    const ranked = rankPlaybooks([basePlaybook, exactPlaybook], [seq("T1059.001", "T1486")]);
    expect(ranked[0].name).toBe("Exact");
    expect(ranked[0].exactCount).toBe(2);
    expect(ranked[1].exactCount).toBe(1);
  });
});

describe("buildPlaybookMatchResult", () => {
  it("derives the observed sequence from forensic events and returns matches + provenance", () => {
    const events = [
      ev("e1", "2026-01-01T00:00:00Z", ["T1566.001"]),
      ev("e2", "2026-01-01T00:01:00Z", ["T1059.001"]),
      ev("e3", "2026-01-01T00:02:00Z", ["T1003.001"]),
      ev("e4", "2026-01-01T00:03:00Z", ["T1021.002"]),
      ev("e5", "2026-01-01T00:04:00Z", ["T1486"]),
    ];
    const result = buildPlaybookMatchResult(events, dataset([conti]), { topN: 3 });
    expect(result.observed).toEqual(["T1566.001", "T1059.001", "T1003.001", "T1021.002", "T1486"]);
    expect(result.matches).toHaveLength(1);
    expect(result.matches[0].name).toBe("Conti");
    expect(result.matches[0].score).toBe(100);
    expect(result.source).toBe("test");
    expect(result.generated).toBe("2026-07-24");
  });

  it("always carries the non-attribution caveat and the floor it applied", () => {
    const result = buildPlaybookMatchResult([], dataset([conti]));
    expect(result.caveat).toBe(PLAYBOOK_MATCH_CAVEAT);
    expect(result.caveat).toMatch(/not attribution/i);
    expect(result.minScore).toBe(DEFAULT_MIN_SCORE);
    expect(result.matches).toEqual([]);
  });

  it("respects topN", () => {
    const events = [ev("e1", "2026-01-01T00:00:00Z", ["T1078"]), ev("e2", "2026-01-01T00:01:00Z", ["T1486"])];
    const playbooks = Array.from({ length: 5 }, (_, i) => ({
      name: `P${i}`,
      description: "",
      steps: [
        { technique: "T1078", name: "Valid Accounts" },
        { technique: "T1486", name: "Encryption" },
      ],
    }));
    const result = buildPlaybookMatchResult(events, dataset(playbooks), { topN: 2 });
    expect(result.matches).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------------------------
// #3669: the matcher was re-indexed for speed. The output must stay IDENTICAL to the original
// linear algorithm, so a naive copy of that algorithm lives here as the oracle and a seeded random
// property test compares the two on every shape the timeline can take.
// ---------------------------------------------------------------------------------------------

function oracleByEventTime(a: ForensicEvent, b: ForensicEvent): number {
  const ta = Date.parse(a.timestamp);
  const tb = Date.parse(b.timestamp);
  const va = Number.isNaN(ta);
  const vb = Number.isNaN(tb);
  if (va && vb) return 0;
  if (va) return 1;
  if (vb) return -1;
  return ta - tb;
}

function oracleSequence(events: readonly ForensicEvent[]): ObservedTechnique[] {
  const out: ObservedTechnique[] = [];
  let last: string | null = null;
  for (const e of [...events].sort(oracleByEventTime)) {
    for (const raw of e.mitreTechniques ?? []) {
      const id = normalizeTechniqueId(raw);
      if (!id || id === last) continue;
      out.push({ technique: id, eventId: e.id });
      last = id;
    }
  }
  return out;
}

function oracleSequences(events: readonly ForensicEvent[]): ObservedSequence[] {
  const out: ObservedSequence[] = [{ scope: "case", techniques: oracleSequence(events) }];
  const byHost = new Map<string, ForensicEvent[]>();
  let unknown = 0;
  for (const e of events) {
    const host = e.asset || UNKNOWN_HOST;
    if (host === UNKNOWN_HOST) {
      unknown++;
      continue;
    }
    byHost.set(host, [...(byHost.get(host) ?? []), e]);
  }
  if (byHost.size === 1 && unknown === 0) return out;
  for (const [host, hostEvents] of [...byHost.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const techniques = oracleSequence(hostEvents);
    if (techniques.length > 0) out.push({ scope: "host", host, techniques });
  }
  return out;
}

function oracleMatchStep(step: PlaybookStep, observed: readonly ObservedTechnique[], from: number) {
  const exactIds = new Set(stepTechniqueIds(step));
  if (exactIds.size === 0) return null;
  const baseIds = new Set([...exactIds].map((id) => baseTechniqueId(id)).filter(Boolean));
  let partial: { observed: ObservedTechnique; next: number } | null = null;
  for (let i = from; i < observed.length; i++) {
    const obs = observed[i];
    if (exactIds.has(obs.technique)) return { observed: obs, kind: "exact" as const, next: i + 1 };
    const b = baseTechniqueId(obs.technique);
    if (b && baseIds.has(b) && !partial) partial = { observed: obs, next: i + 1 };
  }
  return partial ? { observed: partial.observed, kind: "base" as const, next: partial.next } : null;
}

function oracleSeen(step: PlaybookStep, observed: readonly ObservedTechnique[]): boolean {
  const exactIds = new Set(stepTechniqueIds(step));
  const baseIds = new Set([...exactIds].map((id) => baseTechniqueId(id)).filter(Boolean));
  return observed.some((o) => {
    if (exactIds.has(o.technique)) return true;
    const b = baseTechniqueId(o.technique);
    return !!b && baseIds.has(b);
  });
}

function oracleMatchPlaybook(playbook: Playbook, sequence: ObservedSequence): PlaybookMatch {
  const observed = sequence.techniques;
  const steps: PlaybookStepMatch[] = [];
  let cursor = 0;
  let matched = 0;
  let exact = 0;
  let outOfOrder = 0;
  let weighted = 0;
  for (const step of playbook.steps) {
    const tactic = stepTactic(step);
    const m = oracleMatchStep(step, observed, cursor);
    if (m) {
      steps.push({
        step,
        status: "matched",
        ...(tactic ? { tactic } : {}),
        matchedTechnique: m.observed.technique,
        matchedEventId: m.observed.eventId,
        matchKind: m.kind,
      });
      matched++;
      if (m.kind === "exact") exact++;
      weighted += m.kind === "exact" ? 1 : BASE_MATCH_WEIGHT;
      cursor = m.next;
    } else {
      const seen = oracleSeen(step, observed);
      if (seen) outOfOrder++;
      steps.push({ step, status: seen ? "out-of-order" : "missing", ...(tactic ? { tactic } : {}) });
    }
  }
  return {
    name: playbook.name,
    description: playbook.description,
    ...(playbook.reference ? { reference: playbook.reference } : {}),
    score: Math.round((weighted / Math.max(1, playbook.steps.length)) * 100),
    matchedCount: matched,
    exactCount: exact,
    outOfOrderCount: outOfOrder,
    missingCount: playbook.steps.length - matched - outOfOrder,
    scope: sequence.scope,
    ...(sequence.host ? { host: sequence.host } : {}),
    steps,
  };
}

function oracleBetter(a: PlaybookMatch, b: PlaybookMatch): number {
  return (
    b.score - a.score ||
    b.exactCount - a.exactCount ||
    b.matchedCount - a.matchedCount ||
    a.name.localeCompare(b.name)
  );
}

function oracleRank(
  playbooks: readonly Playbook[],
  sequences: readonly ObservedSequence[],
  opts: PlaybookMatchOptions = {},
): PlaybookMatch[] {
  const topN = Math.max(1, Math.floor(opts.topN ?? DEFAULT_TOP_N));
  const minScore = opts.minScore ?? DEFAULT_MIN_SCORE;
  const usable = sequences.filter((s) => s.techniques.length > 0);
  if (usable.length === 0) return [];
  const matches: PlaybookMatch[] = [];
  for (const p of playbooks) {
    const best = usable.map((s) => oracleMatchPlaybook(p, s)).sort(oracleBetter)[0];
    if (!best || best.matchedCount < MIN_MATCHED_STEPS || best.score < minScore) continue;
    matches.push(best);
  }
  return matches.sort(oracleBetter).slice(0, topN);
}

function oracleResult(
  events: readonly ForensicEvent[],
  ds: KnownPlaybooksDataset,
  opts: PlaybookMatchOptions = {},
): PlaybookMatchResult {
  const scopes = oracleSequences(events);
  const minScore = opts.minScore ?? DEFAULT_MIN_SCORE;
  return {
    observed: (scopes.find((s) => s.scope === "case")?.techniques ?? []).map((t) => t.technique),
    scopes,
    matches: oracleRank(ds.playbooks, scopes, { ...opts, minScore }),
    minScore,
    caveat: PLAYBOOK_MATCH_CAVEAT,
    source: ds.source,
    generated: ds.generated,
  };
}

// Deterministic PRNG so a parity failure always reproduces from its seed.
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Ids chosen to collide on base technique, to include invalid and non-canonical spellings, and to
// overlap the bundled catalog and the synthetic playbooks below.
const ID_POOL = [
  "T1566.001",
  "T1566.002",
  "T1059.001",
  "T1059.003",
  "T1059",
  "T1003.001",
  "T1003",
  "T1021.002",
  "T1021.001",
  "T1486",
  "T1490",
  "T1190",
  "T1078",
  "T1133",
  "T1105",
  "T1071.001",
  " t1059.001 ",
  "bogus",
  "",
  "T12",
];
const HOSTS = ["HOST-A", "HOST-B", "HOST-C", ""];

function randomEvents(rnd: () => number, n: number, hostPool: readonly string[]): ForensicEvent[] {
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)];
  const base = Date.UTC(2026, 0, 1);
  return Array.from({ length: n }, (_, i) => {
    const r = rnd();
    // Coarse buckets make timestamp ties common; a few events are undated or unparseable.
    const timestamp =
      r < 0.05
        ? ""
        : r < 0.08
          ? "not a date"
          : new Date(base + Math.floor(rnd() * 20) * 60_000).toISOString();
    const k = rnd();
    const techniques =
      k < 0.35 ? [] : k < 0.75 ? [pick(ID_POOL)] : [pick(ID_POOL), pick(ID_POOL), pick(ID_POOL)];
    const host = pick(hostPool);
    return ev(`r${i}`, timestamp, techniques, host || undefined);
  });
}

function randomPlaybooks(rnd: () => number): Playbook[] {
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)];
  return Array.from({ length: 4 }, (_, p) => ({
    name: `Synthetic-${p}`,
    description: "",
    steps: Array.from({ length: 2 + Math.floor(rnd() * 5) }, (_, s) => ({
      technique: pick(ID_POOL),
      name: `step-${s}`,
      ...(rnd() < 0.3 ? { alternatives: [pick(ID_POOL), pick(ID_POOL)] } : {}),
    })),
  }));
}

describe("index parity with the original linear matcher (#3669)", () => {
  const real = loadKnownPlaybooks();

  it("buildPlaybookMatchResult equals the oracle on 200 seeded random timelines", () => {
    for (let seed = 1; seed <= 200; seed++) {
      const rnd = mulberry32(seed);
      const hostPool = seed % 7 === 0 ? ["HOST-A"] : HOSTS; // some single-host cases
      const events = randomEvents(rnd, 1 + Math.floor(rnd() * 80), hostPool);
      const synthetic = dataset([...randomPlaybooks(rnd), conti]);
      const opts: PlaybookMatchOptions = seed % 2 === 0 ? { topN: 10, minScore: 0 } : {};
      for (const ds of [real, synthetic]) {
        const label = `seed ${seed} / ${ds.source}`;
        expect(buildPlaybookMatchResult(events, ds, opts), label).toEqual(oracleResult(events, ds, opts));
      }
    }
  });

  it("matchPlaybook equals the oracle on raw, non-normalized sequences", () => {
    for (let seed = 1; seed <= 200; seed++) {
      const rnd = mulberry32(10_000 + seed);
      const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)];
      const s = seq(...Array.from({ length: Math.floor(rnd() * 30) }, () => pick(ID_POOL)));
      for (const p of [...randomPlaybooks(rnd), conti, ...real.playbooks]) {
        expect(matchPlaybook(p, s), `seed ${seed} / ${p.name}`).toEqual(oracleMatchPlaybook(p, s));
      }
      expect(rankPlaybooks(real.playbooks, [s], { minScore: 0, topN: 50 })).toEqual(
        oracleRank(real.playbooks, [s], { minScore: 0, topN: 50 }),
      );
    }
  });
});

describe("pinned ordering and matching cases (#3669)", () => {
  it("keeps input order for tied timestamps, across untagged events in between", () => {
    const t = "2026-01-01T00:00:00Z";
    const s = observedTechniqueSequence([
      ev("a", t, ["T1486"]),
      ev("x", t, []),
      ev("b", t, ["T1078"]),
      ev("y", t, []),
      ev("c", t, ["T1190"]),
    ]);
    expect(s.map((o) => o.eventId)).toEqual(["a", "b", "c"]);
  });

  it("sorts undated events last and keeps two undated events in input order", () => {
    const s = observedTechniqueSequence([
      ev("u1", "", ["T1486"]),
      ev("d", "2026-01-01T00:00:00Z", ["T1078"]),
      ev("u2", "garbage", ["T1190"]),
    ]);
    expect(s.map((o) => o.eventId)).toEqual(["d", "u1", "u2"]);
  });

  it("does not break the consecutive dedupe on an untagged or all-invalid event in between", () => {
    const s = observedTechniqueSequence([
      ev("a", "2026-01-01T00:00:00Z", ["T1486"]),
      ev("b", "2026-01-01T00:00:01Z", []),
      ev("c", "2026-01-01T00:00:02Z", ["bogus", "nope"]),
      ev("d", "2026-01-01T00:00:03Z", ["T1486"]),
    ]);
    expect(s).toEqual([{ technique: "T1486", eventId: "a" }]);
  });

  it("matches at the base technique when only a sibling sub-technique was observed", () => {
    const pb: Playbook = { name: "P", description: "", steps: [{ technique: "T1059.001", name: "PS" }] };
    const m = matchPlaybook(pb, seq("T1059.003"));
    expect(m.steps[0]).toMatchObject({ status: "matched", matchKind: "base", matchedTechnique: "T1059.003" });
  });

  it("prefers a LATER exact match over an earlier partial one", () => {
    const pb: Playbook = { name: "P", description: "", steps: [{ technique: "T1059.001", name: "PS" }] };
    const m = matchPlaybook(pb, seq("T1059.003", "T1486", "T1059.001"));
    expect(m.steps[0]).toMatchObject({ matchKind: "exact", matchedEventId: "e2" });
  });

  it("separates out-of-order (only before the cursor) from missing (never present), with counts", () => {
    const pb: Playbook = {
      name: "P",
      description: "",
      steps: [
        { technique: "T1078", name: "a" },
        { technique: "T1486", name: "b" },
        { technique: "T1003.001", name: "c" },
        { technique: "T1190", name: "d" },
      ],
    };
    const m = matchPlaybook(pb, seq("T1003.001", "T1078", "T1486"));
    expect(m.steps.map((x) => x.status)).toEqual(["matched", "matched", "out-of-order", "missing"]);
    expect([m.matchedCount, m.outOfOrderCount, m.missingCount]).toEqual([2, 1, 1]);
  });

  it("lets a documented alternative satisfy a step", () => {
    const pb: Playbook = {
      name: "P",
      description: "",
      steps: [
        { technique: "T1190", name: "entry", alternatives: ["T1133"] },
        { technique: "T1486", name: "enc" },
      ],
    };
    const m = matchPlaybook(pb, seq("T1133", "T1486"));
    expect(m.steps[0]).toMatchObject({ status: "matched", matchKind: "exact", matchedTechnique: "T1133" });
    expect(m.score).toBe(100);
  });

  it("gives the unknown-asset bucket no host scope, and a single-host case no host scopes", () => {
    const single = observedSequences([
      ev("a", "2026-01-01T00:00:00Z", ["T1078"], "HOST-A"),
      ev("b", "2026-01-01T00:00:01Z", ["T1486"], "HOST-A"),
    ]);
    expect(single.map((s) => s.scope)).toEqual(["case"]);
    const withUnknown = observedSequences([
      ev("a", "2026-01-01T00:00:00Z", ["T1078"], "HOST-A"),
      ev("b", "2026-01-01T00:00:01Z", ["T1486"]),
      ev("c", "2026-01-01T00:00:02Z", ["T1190"], ""),
    ]);
    expect(withUnknown.map((s) => `${s.scope}:${s.host ?? "-"}`)).toEqual(["case:-", "host:HOST-A"]);
  });

  it("gives the same answer when one sequence is matched twice, and after it is changed", () => {
    const s = seq("T1566.001", "T1059.001");
    const first = matchPlaybook(conti, s);
    expect(matchPlaybook(conti, s)).toEqual(first);
    // A caller that edits its own sequence must see the edit, never a cached index of the old one.
    s.techniques.push({ technique: "T1003.001", eventId: "late" });
    const after = matchPlaybook(conti, s);
    expect(after).toEqual(oracleMatchPlaybook(conti, s));
    expect(after.matchedCount).toBe(3);
  });

  it("does not mutate or reorder the caller's events", () => {
    const events = [
      ev("b", "2026-01-01T00:00:01Z", ["T1486"], "HOST-B"),
      ev("a", "2026-01-01T00:00:00Z", ["T1078"], "HOST-A"),
    ];
    const snapshot = structuredClone(events);
    buildPlaybookMatchResult(events, dataset([conti]));
    expect(events).toEqual(snapshot);
  });
});
