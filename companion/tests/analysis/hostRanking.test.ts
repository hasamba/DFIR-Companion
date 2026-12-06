import { describe, it, expect } from "vitest";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";
import { rankHosts, buildSignalConcentrationDigest } from "../../src/analysis/hostRanking.js";
import { buildHostAliasIndex } from "../../src/analysis/hostAlias.js";

function ev(
  id: string,
  asset: string,
  severity: Severity,
  ts: string,
  mitre: string[],
  description: string,
): ForensicEvent {
  return {
    id,
    timestamp: ts,
    description,
    severity,
    mitreTechniques: mitre,
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Sysmon"],
  };
}

function caseState(): ReturnType<typeof emptyState> {
  const s = emptyState("veridia");
  // WS-DEV-01 — the real workstation: Critical/High + techniques.
  s.forensicTimeline.push(
    ev(
      "a1",
      "WS-DEV-01",
      "Critical",
      "2024-03-18T15:24:38Z",
      ["T1003.001"],
      "LSASS dump by wdi-svc.exe (marcus.chen)",
    ),
    ev(
      "a2",
      "WS-DEV-01",
      "High",
      "2024-03-18T14:17:07Z",
      ["T1204.002"],
      "dropper brsvc.exe by DOMAIN\\marcus.chen",
    ),
    ev("a3", "WS-DEV-01", "Medium", "2024-03-18T14:24:41Z", ["T1069.002"], "net group Domain Admins /domain"),
  );
  // DB-01 — the DB server: Medium collection/exfil.
  s.forensicTimeline.push(
    ev("b1", "DB-01", "Medium", "2024-03-18T16:25:02Z", ["T1005"], "mysqldump payment_methods"),
    ev("b2", "DB-01", "Medium", "2024-03-18T16:50:22Z", ["T1041"], "curl POST exfil"),
  );
  // WS-HR-01 — pure benign noise: many Info events, no techniques.
  for (let i = 0; i < 40; i++)
    s.forensicTimeline.push(ev(`n${i}`, "WS-HR-01", "Info", "2024-03-18T12:00:00Z", [], "benign telemetry"));
  // An IOC referenced only by a1's description — should link to WS-DEV-01 via the asset graph, not DB-01.
  s.iocs.push({ id: "i1", type: "process", value: "wdi-svc.exe", firstSeen: "2024-03-18T15:24:38Z" });
  return s;
}

describe("rankHosts (#202)", () => {
  it("ranks the high-signal host first and excludes the benign-but-chatty host", () => {
    const { ranks } = rankHosts(caseState());
    expect(ranks[0].name).toBe("WS-DEV-01");
    expect(ranks.find((r) => r.name === "DB-01")).toBeDefined();
    expect(ranks.find((r) => r.name === "WS-HR-01")).toBeUndefined(); // 40 Info events → score 0 → dropped
  });

  it("scores by signal not volume (WS-DEV-01 > DB-01 despite similar event counts)", () => {
    const { ranks } = rankHosts(caseState());
    const dev = ranks.find((r) => r.name === "WS-DEV-01")!;
    const db = ranks.find((r) => r.name === "DB-01")!;
    expect(dev.score).toBeGreaterThan(db.score);
    expect(dev.critical).toBe(1);
    expect(dev.high).toBe(1);
  });

  it("extracts the compromised account as a ranked entity", () => {
    const { ranks } = rankHosts(caseState());
    expect(ranks.some((r) => r.type === "account" && /marcus\.chen/i.test(r.name))).toBe(true);
  });

  it("suggests a scope window covering the top hosts' activity", () => {
    const { suggestedWindow, topHosts } = rankHosts(caseState());
    expect(topHosts).toContain("WS-DEV-01");
    expect(suggestedWindow.start).toBe("2024-03-18T14:17:07Z");
    expect(suggestedWindow.end).toBeTruthy();
  });

  it("builds a signal-concentration digest naming the top hosts", () => {
    const digest = buildSignalConcentrationDigest(rankHosts(caseState()));
    expect(digest).toContain("SIGNAL CONCENTRATION");
    expect(digest).toContain("WS-DEV-01");
  });

  it("merges a short-name/FQDN duplicate into one ranked entity when an alias index is given", () => {
    const s = emptyState("veridia");
    s.forensicTimeline.push(
      ev("a1", "WIN11", "Critical", "2024-03-18T15:24:38Z", ["T1003.001"], "LSASS dump"),
      ev("a2", "WIN11.windomain.local", "High", "2024-03-18T14:17:07Z", ["T1204.002"], "dropper"),
    );
    const merged = rankHosts(s).ranks.filter((r) => r.type === "host");
    expect(merged).toHaveLength(2); // no alias index: two distinct rows

    const aliasIndex = buildHostAliasIndex([], { win11: "win11.windomain.local" });
    const { ranks, topHosts } = rankHosts(s, { aliasIndex });
    const hosts = ranks.filter((r) => r.type === "host");
    expect(hosts).toHaveLength(1);
    expect(hosts[0].name).toBe("win11.windomain.local");
    expect(hosts[0].critical).toBe(1);
    expect(hosts[0].high).toBe(1);
    expect(topHosts).toEqual(["win11.windomain.local"]);
  });

  it("returns empty ranking when nothing carries signal", () => {
    const s = emptyState("c");
    s.forensicTimeline.push(ev("x", "H1", "Info", "2024-03-18T12:00:00Z", [], "benign"));
    const { ranks, topHosts } = rankHosts(s);
    expect(ranks).toHaveLength(0);
    expect(topHosts).toHaveLength(0);
  });

  it("collects each entity's contributing event ids (#237)", () => {
    const { ranks } = rankHosts(caseState());
    const dev = ranks.find((r) => r.name === "WS-DEV-01")!;
    expect(dev.eventIds.slice().sort()).toEqual(["a1", "a2", "a3"]);
    const db = ranks.find((r) => r.name === "DB-01")!;
    expect(db.eventIds.slice().sort()).toEqual(["b1", "b2"]);
  });

  it("links each entity's connected IOC ids via the asset graph (#237)", () => {
    const { ranks } = rankHosts(caseState());
    const dev = ranks.find((r) => r.name === "WS-DEV-01")!;
    expect(dev.iocIds).toContain("i1");
    const db = ranks.find((r) => r.name === "DB-01")!;
    expect(db.iocIds).not.toContain("i1");
  });

  it("caps the Medium contribution so a noisy host cannot outrank a Critical host (#3389)", () => {
    const s = emptyState("c");
    for (let i = 0; i < 10; i++)
      s.forensicTimeline.push(ev(`c${i}`, "HOST-A", "Critical", `2024-03-18T10:0${i}:00Z`, [], "critical"));
    for (let i = 0; i < 300; i++)
      s.forensicTimeline.push(ev(`m${i}`, "HOST-B", "Medium", "2024-03-18T20:00:00Z", [], "medium noise"));
    const result = rankHosts(s);
    const hosts = result.ranks.filter((r) => r.type === "host");
    expect(hosts.map((r) => r.name)).toEqual(["HOST-A", "HOST-B"]);
    expect(hosts[1].medium).toBe(300); // the count is kept, only the score is capped
    expect(result.topHosts).toContain("HOST-A");
    expect(buildSignalConcentrationDigest(result)).toContain("HOST-A");
    expect(result.suggestedWindow.start).toBe("2024-03-18T10:00:00Z");
    expect(result.suggestedWindow.end! >= "2024-03-18T10:09:00Z").toBe(true);
  });

  it("never drops a host with a Critical/High event from the top hosts by the coverage cut (#3389)", () => {
    const s = emptyState("c");
    s.forensicTimeline.push(ev("h1", "HOST-A", "High", "2024-03-18T09:00:00Z", [], "high"));
    for (let i = 0; i < 200; i++)
      s.forensicTimeline.push(ev(`m${i}`, "HOST-B", "Medium", "2024-03-18T20:00:00Z", [], "medium noise"));
    const result = rankHosts(s);
    // HOST-B still scores higher (capped Medium 15 > one High 3), and covers > 70% of the signal on
    // its own — but HOST-A has a High event, so it must stay in the focus hint and the window.
    expect(result.ranks[0].name).toBe("HOST-B");
    expect(result.topHosts).toEqual(["HOST-B", "HOST-A"]);
    expect(buildSignalConcentrationDigest(result)).toContain("HOST-A");
    expect(result.suggestedWindow.start).toBe("2024-03-18T09:00:00Z");
  });

  it("keeps a Critical host in focus when five noisier Medium-only hosts outscore it (#3389)", () => {
    const s = emptyState("c");
    s.forensicTimeline.push(ev("crit", "HOST-A", "Critical", "2024-03-18T08:00:00Z", [], "critical"));
    for (const h of ["HOST-B", "HOST-C", "HOST-D", "HOST-E", "HOST-F"])
      for (let i = 0; i < 15; i++)
        s.forensicTimeline.push(
          ev(`${h}-${i}`, h, "Medium", "2024-03-18T20:00:00Z", ["T1059"], "medium noise"),
        );
    const result = rankHosts(s);
    expect(result.topHosts).toContain("HOST-A");
    expect(result.topHosts.length).toBeLessThanOrEqual(5);
    expect(buildSignalConcentrationDigest(result)).toContain("HOST-A");
    expect(result.suggestedWindow.start).toBe("2024-03-18T08:00:00Z");
  });

  it("keeps ranking Medium-only hosts by score and coverage (#3389)", () => {
    const s = emptyState("c");
    for (let i = 0; i < 10; i++)
      s.forensicTimeline.push(ev(`c${i}`, "HOST-C", "Medium", "2024-03-18T10:00:00Z", [], "m"));
    for (let i = 0; i < 2; i++)
      s.forensicTimeline.push(ev(`d${i}`, "HOST-D", "Medium", "2024-03-18T11:00:00Z", [], "m"));
    s.forensicTimeline.push(ev("e0", "HOST-E", "Medium", "2024-03-18T12:00:00Z", [], "m"));
    const result = rankHosts(s);
    expect(result.ranks.filter((r) => r.type === "host").map((r) => [r.name, r.score])).toEqual([
      ["HOST-C", 10],
      ["HOST-D", 2],
      ["HOST-E", 1],
    ]);
    expect(result.topHosts).toEqual(["HOST-C"]); // 10/13 >= 0.7 coverage
  });
});
