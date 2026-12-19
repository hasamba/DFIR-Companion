// #3905: a bundle hunt the analyst cancelled, or one deleted in Velociraptor, can never be collected.
// Its ledger row must leave "deployed" so the Hunting Profile and the hunt-suggestion prompt stop
// calling it pending forever.
import { describe, it, expect } from "vitest";
import {
  buildHuntingProfile,
  buildPivotProductivity,
  markOutcomeEnded,
  renderPriorHuntsBlock,
  type HuntOutcome,
} from "../../src/analysis/huntOutcomes.js";

const T0 = "2026-06-21T10:00:00.000Z";
const T1 = "2026-06-21T11:00:00.000Z";

const row = (over: Partial<HuntOutcome>): HuntOutcome => ({
  id: over.huntId ?? "x",
  source: "bundle",
  title: "Triage bundle",
  vqlFingerprint: "",
  vqlPreview: "",
  mitreTechniques: [],
  deployedAt: T0,
  status: "deployed",
  ...over,
});

describe("markOutcomeEnded (#3905)", () => {
  it("moves only the matching deployed row to cancelled and stamps why and when", () => {
    const input = [row({ huntId: "H.1" }), row({ huntId: "H.2" })];
    const out = markOutcomeEnded(input, "H.1", "cancelled", T1);
    expect(out[0]).toMatchObject({ status: "cancelled", endedReason: "cancelled", endedAt: T1 });
    expect(out[1].status).toBe("deployed");
    expect(input[0].status).toBe("deployed"); // the input is not mutated
  });

  it("records a hunt deleted in Velociraptor with its own reason", () => {
    const out = markOutcomeEnded([row({ huntId: "H.1" })], "H.1", "deleted", T1);
    expect(out[0]).toMatchObject({ status: "cancelled", endedReason: "deleted" });
  });

  it("leaves a collected or not-run row with the same hunt id unchanged", () => {
    const collected = row({ huntId: "H.1", status: "collected", foundEvidence: true });
    const notRun = row({ huntId: "H.1", status: "not-run" });
    const out = markOutcomeEnded([collected, notRun], "H.1", "cancelled", T1);
    expect(out[0]).toBe(collected);
    expect(out[1]).toBe(notRun);
  });

  it("is a no-op for a blank hunt id", () => {
    const input = [row({})];
    expect(markOutcomeEnded(input, "", "cancelled", T1)).toEqual(input);
  });
});

describe("a cancelled hunt is not pending (#3905)", () => {
  const outcomes = [
    row({ huntId: "H.1" }),
    row({ huntId: "H.2", status: "cancelled", endedReason: "cancelled", endedAt: T1 }),
  ];

  it("the profile counts it as cancelled, not pending, hit or miss", () => {
    const p = buildHuntingProfile(outcomes);
    expect(p).toMatchObject({ total: 2, pending: 1, cancelled: 1, hit: 0, missed: 0 });
  });

  it("the pivot tally counts it toward total only", () => {
    const [only] = buildPivotProductivity([outcomes[1]]);
    expect(only).toMatchObject({ total: 1, pending: 0, hit: 0, missed: 0 });
  });

  it("the prior-hunts prompt calls it cancelled with no evidence either way", () => {
    const block = renderPriorHuntsBlock([outcomes[1]]);
    expect(block).toContain("[cancelled]");
    expect(block).not.toContain("results not yet collected");
    expect(block).toMatch(/no evidence either way/);
  });

  it("the prompt says a hunt deleted in Velociraptor was deleted there", () => {
    const block = renderPriorHuntsBlock([
      row({ huntId: "H.3", status: "cancelled", endedReason: "deleted" }),
    ]);
    expect(block).toContain("[cancelled]");
    expect(block).toMatch(/deleted in Velociraptor/);
  });
});
