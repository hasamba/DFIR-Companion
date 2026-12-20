import { describe, it, expect } from "vitest";
import { diffTimeline, isEmptyTimelineDiff, addedForensicEvents } from "../../src/analysis/timelineDiff.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

function e(
  timestamp: string,
  description: string,
  severity: Severity = "Medium",
  id = description,
): ForensicEvent {
  return {
    id,
    timestamp,
    description,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

describe("diffTimeline", () => {
  it("detects events added by an import (by time+description, ignoring fresh ids)", () => {
    const before = [e("2026-01-01T00:00:00Z", "powershell -enc", "High", "old1")];
    const after = [
      e("2026-01-01T00:00:00Z", "powershell -enc", "High", "new-prefix-id"),
      e("2026-01-01T01:00:00Z", "ransomware note dropped", "Critical", "t2e1"),
    ];
    const d = diffTimeline(before, after);
    expect(d.added).toEqual([
      { timestamp: "2026-01-01T01:00:00Z", description: "ransomware note dropped", severity: "Critical" },
    ]);
    expect(d.removed).toEqual([]);
  });

  it("treats a re-import of the same events as no change", () => {
    const set = [
      e("2026-01-01T00:00:00Z", "logon 4624", "Low"),
      e("2026-01-01T00:05:00Z", "service install", "Medium"),
    ];
    // same content, brand-new ids (a re-import assigns a fresh idPrefix)
    const reimport = [
      e("2026-01-01T00:00:00Z", "logon 4624", "Low", "x1"),
      e("2026-01-01T00:05:00Z", "service install", "Medium", "x2"),
    ];
    expect(isEmptyTimelineDiff(diffTimeline(set, reimport))).toBe(true);
  });

  it("reports events absorbed by correlation as removed", () => {
    const before = [e("2026-01-01T00:00:00Z", "file written: a.exe", "Medium")];
    const after = [e("2026-01-01T00:00:00Z", "malware dropped: a.exe (sha256 ...)", "Critical")];
    const d = diffTimeline(before, after);
    expect(d.added.map((x) => x.description)).toEqual(["malware dropped: a.exe (sha256 ...)"]);
    expect(d.removed.map((x) => x.description)).toEqual(["file written: a.exe"]);
  });

  it("matches descriptions case-insensitively and ignores whitespace differences", () => {
    const before = [e("2026-01-01T00:00:00Z", "Mimikatz  Execution")];
    const after = [e("2026-01-01T00:00:00Z", "mimikatz execution")];
    expect(isEmptyTimelineDiff(diffTimeline(before, after))).toBe(true);
  });

  it("treats the first import on an empty case as all-added", () => {
    const after = [e("2026-01-01T00:00:00Z", "a"), e("2026-01-01T00:01:00Z", "b")];
    const d = diffTimeline([], after);
    expect(d.added).toHaveLength(2);
    expect(d.removed).toHaveLength(0);
  });

  // #3951: one message at one second on three hosts is three rows (correlate keeps them apart), so
  // the receipt must count three, not one.
  it("keeps rows with the same time and description on different hosts apart", () => {
    const at = "2026-01-01T00:00:00Z";
    const msg = "sshd Failed password for alice from 203.0.113.9";
    const after = ["APP-01", "APP-02", "APP-10"].map((asset, i) => ({
      ...e(at, msg, "Medium", `r${i}`),
      asset,
    }));
    const d = diffTimeline([], after);
    expect(d.added).toEqual(
      after.map((x) => ({ timestamp: at, description: msg, severity: "Medium", asset: x.asset })),
    );
    expect(addedForensicEvents(after, d).map((x) => x.id)).toEqual(["r0", "r1", "r2"]);
    // A twin of an existing row on a NEW host is new; the existing host's row is not.
    const twin = diffTimeline([after[0]], after);
    expect(twin.added.map((x) => x.asset)).toEqual(["APP-02", "APP-10"]);
    expect(twin.removed).toEqual([]);
  });

  it("keys the host by its short name, so a row whose host gains its FQDN is unchanged", () => {
    const at = "2026-01-01T00:00:00Z";
    const before = [{ ...e(at, "logon 4624"), asset: "WS01" }];
    const after = [{ ...e(at, "logon 4624"), asset: " ws01.corp.example.test " }];
    expect(isEmptyTimelineDiff(diffTimeline(before, after))).toBe(true);
    // An IP literal is a host of its own, never cut at its first dot.
    const ips = ["203.0.113.8", "203.0.113.77"].map((asset) => ({ ...e(at, "deny"), asset }));
    expect(diffTimeline([], ips).added).toHaveLength(2);
  });

  it("still skips a row with no time and no description, whatever its host", () => {
    expect(diffTimeline([], [{ ...e("", ""), asset: "APP-01" }]).added).toEqual([]);
  });

  it("returns an empty diff for identical timelines", () => {
    const set = [e("2026-01-01T00:00:00Z", "a", "High"), e("2026-01-01T00:01:00Z", "b", "Low")];
    expect(isEmptyTimelineDiff(diffTimeline(set, set))).toBe(true);
  });
});

describe("addedForensicEvents", () => {
  it("resolves the FULL added events from the after-state, not the lossy diff", () => {
    const before = [e("2026-01-01T00:00:00Z", "logon 4624", "Low", "old1")];
    const richNew: ForensicEvent = {
      ...e("2026-01-01T01:00:00Z", "ransomware note dropped", "Critical", "t2e1"),
      asset: "WEB01",
      sources: ["EventLog"],
      sha256: "deadbeef",
    };
    const after = [before[0], richNew];
    const diff = diffTimeline(before, after);
    const added = addedForensicEvents(after, diff);
    // The whole object comes back (id/sources/hash preserved) — the super-timeline needs these.
    expect(added).toEqual([richNew]);
  });

  it("returns nothing on a no-op re-import (nothing added)", () => {
    const set = [e("2026-01-01T00:00:00Z", "a"), e("2026-01-01T00:01:00Z", "b")];
    const reimport = [
      e("2026-01-01T00:00:00Z", "a", "Medium", "x1"),
      e("2026-01-01T00:01:00Z", "b", "Medium", "x2"),
    ];
    expect(addedForensicEvents(reimport, diffTimeline(set, reimport))).toEqual([]);
  });

  it("returns one full event per added key (first occurrence wins)", () => {
    const dupA = e("2026-01-01T00:00:00Z", "a", "Medium", "first");
    const dupB = e("2026-01-01T00:00:00Z", "a", "Medium", "second"); // same diff-key as dupA
    const added = addedForensicEvents([dupA, dupB], diffTimeline([], [dupA, dupB]));
    expect(added).toEqual([dupA]);
  });
});
