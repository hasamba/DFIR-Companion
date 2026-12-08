import { describe, it, expect } from "vitest";
import {
  buildHostScopeLedger,
  evidenceFingerprint,
  hostEvidenceFingerprint,
} from "../../src/analysis/hostScope.js";
import type { HostEvidence, HostEvidenceMap } from "../../src/analysis/hostScopeAggregate.js";
import type { HostScopeDecision } from "../../src/analysis/hostScopeStore.js";
import type { IrisTactic } from "../../src/analysis/mitreTactics.js";

// #3419: a decision goes stale only on what it actually asserted. Out of scope asserts nothing about
// the case's window or tactics, so only this host's own evidence can move it. A clearance also claims
// the window and the case's tactics were checked, so a new window or a NEW tactic moves it, but a
// tactic disappearing never does.

function evidence(over: Partial<HostEvidence> = {}): HostEvidence {
  return {
    collected: true,
    sources: new Set(["Microsoft Defender"]),
    firstSeen: "2026-05-01T00:00:00Z",
    lastSeen: "2026-05-11T00:00:00Z",
    eventCount: 5,
    maxSeverity: "Info",
    findingIds: new Set(),
    referencedBy: new Set(),
    ...over,
  };
}

type Window = { start: string | null; end: string | null };
const WINDOW: Window = { start: "2026-05-01T00:00:00Z", end: "2026-05-11T00:00:00Z" };
const WIDER: Window = { start: "2026-04-01T00:00:00Z", end: "2026-05-11T00:00:00Z" };

function decision(
  to: "out-of-scope" | "cleared",
  recorded: { ev?: HostEvidence; window?: Window; tactics?: IrisTactic[] } = {},
): HostScopeDecision {
  const ev = recorded.ev ?? evidence();
  const window = recorded.window ?? WINDOW;
  const tactics = recorded.tactics ?? [];
  return {
    host: "ws-042",
    from: "unknown",
    to,
    reason: "decommissioned",
    analyst: "a.analyst@example.invalid",
    at: "2026-08-13T09:41:00Z",
    basis: {
      sources: [...ev.sources],
      windowCovered: true,
      tacticsCovered: [],
      evidenceFingerprint: evidenceFingerprint(ev, window, tactics),
      scope: { hostFingerprint: hostEvidenceFingerprint(ev), caseTactics: tactics, window },
    },
  };
}

function rowOf(
  d: HostScopeDecision,
  now: { ev?: HostEvidence; window?: Window; tactics?: IrisTactic[]; stable?: HostEvidence } = {},
) {
  const map: HostEvidenceMap = new Map([["ws-042", now.ev ?? evidence()]]);
  return buildHostScopeLedger({
    evidence: map,
    ...(now.stable ? { stableEvidence: new Map([["ws-042", now.stable]]) } : {}),
    decisions: [d],
    window: now.window ?? WINDOW,
    caseTactics: now.tactics ?? [],
    clients: [],
    fleetSnapshotAt: "",
    nearDuplicates: [],
  }).hosts[0];
}

describe("out-of-scope staleness (#3419)", () => {
  it("is not stale when the case's scope window changes", () => {
    expect(rowOf(decision("out-of-scope"), { window: WIDER }).stale).toBeUndefined();
  });

  it("is not stale when the case's tactics change either way", () => {
    expect(rowOf(decision("out-of-scope"), { tactics: ["Persistence"] }).stale).toBeUndefined();
    expect(
      rowOf(decision("out-of-scope", { tactics: ["Persistence"] }), { tactics: [] }).stale,
    ).toBeUndefined();
  });

  it("is stale when this host's own evidence changes", () => {
    for (const ev of [
      evidence({ eventCount: 6 }),
      evidence({ lastSeen: "2026-05-12T00:00:00Z" }),
      evidence({ firstSeen: "2026-04-20T00:00:00Z" }),
      evidence({ sources: new Set(["Microsoft Defender", "Sysmon"]) }),
    ]) {
      expect(rowOf(decision("out-of-scope"), { ev }).stale).toBe(
        "evidence for this host changed since the decision was recorded",
      );
    }
  });

  it("judges the host by its false-positive-stable evidence, not the filtered view", () => {
    // A false-positive mark removed the only row carrying "Sysmon" from the filtered view.
    const recorded = evidence({ sources: new Set(["Microsoft Defender", "Sysmon"]) });
    const row = rowOf(decision("out-of-scope", { ev: recorded }), {
      ev: evidence(),
      stable: recorded,
    });
    expect(row.stale).toBeUndefined();
  });
});

describe("cleared staleness (#3419)", () => {
  it("is stale when the scope window changes", () => {
    expect(rowOf(decision("cleared"), { window: WIDER }).stale).toMatch(/scope window changed/);
  });

  it("is stale when the case gains a tactic the clearance was not checked against", () => {
    expect(rowOf(decision("cleared"), { tactics: ["Lateral Movement"] }).stale).toMatch(/Lateral Movement/);
  });

  it("is not stale when a tactic disappears from the case", () => {
    expect(rowOf(decision("cleared", { tactics: ["Persistence"] }), { tactics: [] }).stale).toBeUndefined();
  });

  it("is still stale when a finding now references the host", () => {
    const row = rowOf(decision("cleared"), { ev: evidence({ findingIds: new Set(["f-1"]) }) });
    expect(row.stale).toBe("a finding now references this host");
  });
});

describe("decisions recorded before #3419", () => {
  function legacy(to: "out-of-scope" | "cleared"): HostScopeDecision {
    const d = decision(to);
    const { scope: _scope, ...basis } = d.basis;
    return { ...d, basis };
  }

  it("keeps the old comparison and stays fresh while nothing changed", () => {
    expect(rowOf(legacy("out-of-scope")).stale).toBeUndefined();
  });

  it("stays stale when anything moved, and says how to refresh the basis", () => {
    const row = rowOf(legacy("out-of-scope"), { window: WIDER });
    expect(row.stale).toMatch(/Reopen/);
    expect(row.stale).not.toBe("evidence for this host changed since the decision was recorded");
  });
});
