import { describe, it, expect } from "vitest";
import {
  buildContainmentSummary,
  countsSentence,
  currentState,
  handoffContainmentOf,
  UNTRACKED_NAMES_MAX,
} from "../../src/analysis/containment.js";
import { buildHostAliasIndex } from "../../src/analysis/hostAlias.js";
import type { ContainmentChange } from "../../src/analysis/containmentStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

let seq = 0;
function change(over: Partial<ContainmentChange> = {}): ContainmentChange {
  seq += 1;
  return {
    id: `c${seq}`,
    kind: "host",
    name: "ws-042",
    from: "not-contained",
    to: "network-isolated",
    note: "",
    analyst: "alice",
    at: "2026-03-01T12:00:00.000Z",
    ...over,
  };
}

function event(over: Partial<ForensicEvent> = {}): ForensicEvent {
  seq += 1;
  return {
    id: `e${seq}`,
    timestamp: "2026-03-02T00:00:00.000Z",
    description: "process start",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "ws-042",
    ...over,
  } as ForensicEvent;
}

const clean = (over: Partial<ContainmentChange> = {}) =>
  change({ from: "reimaged", to: "verified-clean", note: "rebuilt", ...over });

const acct = (name: string) =>
  ({
    event: { category: "authentication", type: "start" },
    account: { name },
  }) as unknown as ForensicEvent["canonical"];

describe("buildContainmentSummary — states and counts", () => {
  it("keeps the last change per subject and counts of tracked subjects", () => {
    const s = buildContainmentSummary({
      changes: [
        change(),
        change({ from: "network-isolated", to: "reimaged" }),
        change({ name: "ws-043" }),
        change({ kind: "account", name: "CORP\\jdoe", from: "at-risk", to: "password-reset" }),
      ],
    });
    expect(s.hosts.map((h) => [h.name, h.state])).toEqual([
      ["ws-042", "reimaged"],
      ["ws-043", "network-isolated"],
    ]);
    expect(s.hosts[0].changeCount).toBe(2);
    expect(s.counts.tracked).toEqual({ hosts: 2, accounts: 1 });
    expect(s.counts.hosts).toMatchObject({ reimaged: 1, "network-isolated": 1, "not-contained": 0 });
    expect(s.counts.accounts["password-reset"]).toBe(1);
    expect(s.counts.recurrences).toBeUndefined(); // no timeline read
    expect(countsSentence(s.counts, "host")).toBe("2 tracked hosts: 1 network isolated, 1 reimaged.");
  });

  it("folds host spellings an analyst merged into one subject", () => {
    const index = buildHostAliasIndex([], { "ws-042": "ws-042.corp.example.com" });
    const changes = [change({ name: "ws-042" }), change({ name: "ws-042.corp.example.com", to: "reimaged" })];
    const s = buildContainmentSummary({ changes, aliasIndex: index });
    expect(s.hosts).toHaveLength(1);
    expect(s.hosts[0].state).toBe("reimaged");
    expect(currentState(changes, "host", "WS-042", index)).toBe("reimaged");
  });
});

describe("buildContainmentSummary — recurrence", () => {
  it("flags High+ activity dated after verified clean, and never changes the state", () => {
    const s = buildContainmentSummary({
      changes: [clean()],
      events: [
        event({ timestamp: "2026-03-05T00:00:00Z" }),
        event({ timestamp: "2026-03-04T00:00:00Z", severity: "Critical" }),
        event({ timestamp: "2026-02-28T00:00:00Z" }), // before the mark
        event({ timestamp: "2026-03-06T00:00:00Z", severity: "Medium" }), // below High
        event({ timestamp: "2026-03-06T00:00:00Z", asset: "ws-999" }), // another host
      ],
    });
    const row = s.hosts[0];
    expect(row.state).toBe("verified-clean");
    expect(row.recurrence).toMatchObject({
      events: 2,
      firstAt: "2026-03-04T00:00:00.000Z",
      lastAt: "2026-03-05T00:00:00.000Z",
    });
    expect(s.counts.recurrences).toBe(1);
  });

  it("flags an aggregated row whose last occurrence falls after the mark", () => {
    const s = buildContainmentSummary({
      changes: [clean()],
      events: [event({ timestamp: "2026-02-20T00:00:00Z", endTimestamp: "2026-03-03T00:00:00Z" })],
    });
    expect(s.hosts[0].recurrence).toMatchObject({ events: 1, lastAt: "2026-03-03T00:00:00.000Z" });
  });

  it("does not flag a subject whose current state is not verified clean", () => {
    const s = buildContainmentSummary({ changes: [change()], events: [event()] });
    expect(s.hosts[0].recurrence).toBeUndefined();
    expect(s.counts.recurrences).toBe(0);
  });

  it("uses the aligned time when clock alignment is on", () => {
    const e = event({ timestamp: "2026-03-02T00:00:00Z" });
    const s = buildContainmentSummary({
      changes: [clean()],
      events: [e],
      alignedAt: () => Date.parse("2026-02-01T00:00:00Z"),
    });
    expect(s.hosts[0].recurrence).toBeUndefined();
  });

  it("keeps a row whose time may be its import time, marked uncertain", () => {
    const s = buildContainmentSummary({
      changes: [clean()],
      events: [event({ timestamp: "2026-03-02T00:00:00.000Z", importedAt: "2026-03-02T00:00:00.400Z" })],
    });
    expect(s.hosts[0].recurrence).toMatchObject({ events: 1, timeUncertain: 1 });
  });

  it("matches accounts by principal: domain agrees, CORP == corp.example.com, another domain never", () => {
    const s = buildContainmentSummary({
      changes: [clean({ kind: "account", name: "CORP\\jdoe", from: "password-reset" })],
      events: [
        event({ asset: "ws-1", canonical: acct("corp.example.com\\jdoe") }),
        event({ asset: "ws-2", canonical: acct("OTHER\\jdoe") }),
        event({ asset: "ws-3", canonical: acct("jdoe") }), // domain on one side only
      ],
    });
    expect(s.accounts[0].recurrence).toMatchObject({ events: 1, possible: 1 });
  });

  it("lists name-only matches without raising the flag", () => {
    const s = buildContainmentSummary({
      changes: [clean({ kind: "account", name: "CORP\\svc", from: "disabled" })],
      events: [event({ canonical: acct("svc") })],
    });
    expect(s.accounts[0].recurrence).toMatchObject({ events: 0, possible: 1 });
    expect(s.counts.recurrences).toBe(0);
  });

  it("reports untracked hosts and accounts on High+ rows, counted before the cap", () => {
    const events = Array.from({ length: UNTRACKED_NAMES_MAX + 5 }, (_, i) =>
      event({ asset: `host-${String(i).padStart(4, "0")}` }),
    );
    events.push(event({ asset: "ws-042", canonical: acct("CORP\\admin") }));
    events.push(event({ asset: "quiet", severity: "Low" }));
    const s = buildContainmentSummary({ changes: [change()], events });
    expect(s.counts.untracked).toEqual({ hosts: UNTRACKED_NAMES_MAX + 5, accounts: 1 });
    expect(s.untracked?.hosts).toHaveLength(UNTRACKED_NAMES_MAX);
    expect(s.untracked?.hosts).not.toContain("ws-042");
    expect(s.untracked?.hosts).not.toContain("quiet");
  });
});

describe("handoffContainmentOf", () => {
  it("is undefined when nothing is tracked", () => {
    expect(handoffContainmentOf(buildContainmentSummary({ changes: [] }))).toBeUndefined();
  });

  it("carries counts and one plain row per subject", () => {
    const out = handoffContainmentOf(
      buildContainmentSummary({ changes: [change({ proof: { kind: "audit-log", ref: "row-7" } })] }),
    );
    expect(out?.tracked).toEqual({ hosts: 1, accounts: 0 });
    expect(out?.rows[0]).toMatchObject({
      kind: "host",
      name: "ws-042",
      state: "network-isolated",
      proof: "audit-log row-7",
    });
  });
});
