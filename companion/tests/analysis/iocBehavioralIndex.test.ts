// #3556: scoreIocs asked "does a Medium+ event carry this value?" by walking every event once per IOC.
// The index answers the same question from one pass. These tests pin that it answers EXACTLY what the
// per-event scan answers, including the IPv4 boundary rule and description edges, and that the
// classifier only asks when the answer can change the verdict. All values are synthetic.
import { describe, expect, it } from "vitest";
import {
  buildBehavioralIndex,
  classifyVerdict,
  iocHasBehavioralEvent,
  iocHasBehavioralEventIn,
} from "../../src/analysis/iocAnchors.js";
import { scoreIocs } from "../../src/analysis/iocRiskScore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

function ev(p: Partial<ForensicEvent>): ForensicEvent {
  return {
    id: "e",
    timestamp: "2026-01-01T00:00:00Z",
    description: "",
    severity: "High",
    sourceScreenshots: [],
    mitreTechniques: [],
    ...p,
  } as ForensicEvent;
}

const same = (value: string, events: ForensicEvent[], maxChars?: number) =>
  expect(iocHasBehavioralEventIn(value, buildBehavioralIndex(events, maxChars))).toBe(
    iocHasBehavioralEvent(value, events),
  );

describe("buildBehavioralIndex / iocHasBehavioralEventIn (#3556)", () => {
  it("matches structured fields after trim + lowercase, Medium+ only, skipping falsy fields", () => {
    const events = [
      ev({ severity: "Medium", dstIp: " 203.0.113.9 " }),
      ev({ severity: "Info", path: "C:\\Temp\\Quiet.exe" }),
      ev({ severity: "Critical", processName: "EVIL.EXE" }),
      ev({ severity: "High", srcIp: "" }),
    ];
    for (const v of ["203.0.113.9", "c:\\temp\\quiet.exe", "evil.exe", "  Evil.Exe ", "", "   ", "0"]) {
      same(v, events);
    }
    expect(iocHasBehavioralEventIn("evil.exe", buildBehavioralIndex(events))).toBe(true);
    expect(iocHasBehavioralEventIn("c:\\temp\\quiet.exe", buildBehavioralIndex(events))).toBe(false);
  });

  it("keeps the IPv4 boundary rule, including at description edges", () => {
    const events = [
      ev({ description: "beacon to 203.0.113.80 over 443" }),
      ev({ description: "ends with 203.0.113.8." }),
      ev({ description: "5 at start" }),
      ev({ description: "first 198.51.100.10 then 198.51.100.1" }),
      ev({ description: "198.51.100.2" }),
      ev({ description: "2.7 tail 192.0.2.1" }),
      ev({ description: "0 next" }),
    ];
    for (const v of [
      "203.0.113.8",
      "203.0.113.80",
      "198.51.100.1",
      "198.51.100.10",
      "198.51.100.2",
      "192.0.2.1",
      "192.0.2.10",
      "192.0.2.44",
    ]) {
      same(v, events);
    }
    // the next description starts with a digit: still no false "continues the address"
    expect(iocHasBehavioralEventIn("203.0.113.8", buildBehavioralIndex(events))).toBe(true);
    expect(iocHasBehavioralEventIn("192.0.2.1", buildBehavioralIndex(events))).toBe(true);
  });

  it("never lets a match span two descriptions, and handles NUL inside a description or value", () => {
    const events = [
      ev({ description: "abc" }),
      ev({ description: "def" }),
      ev({ description: "x\u0000y" }),
      ev({ description: undefined }),
    ];
    for (const v of ["abcdef", "c\u0000d", "x\u0000y", "x", "cd", "abc"]) same(v, events);
    expect(iocHasBehavioralEventIn("c\u0000d", buildBehavioralIndex(events))).toBe(false);
    expect(iocHasBehavioralEventIn("x\u0000y", buildBehavioralIndex(events))).toBe(true);
  });

  it("lowercases each description on its own (context-sensitive casing unchanged)", () => {
    const events = [ev({ description: "ΟΔΟΣ" }), ev({ description: "Σ" })];
    for (const v of ["οδος", "οδοσ", "σ", "ς"]) same(v, events);
  });

  it("falls back to the per-event scan when the joined text would pass the cap", () => {
    const events = [
      ev({ description: "a".repeat(50) + " evil.example" }),
      ev({ description: "b".repeat(50) + " 203.0.113.80" }),
    ];
    for (const v of ["evil.example", "203.0.113.8", "203.0.113.80", "missing"]) same(v, events, 10);
    expect(iocHasBehavioralEventIn("evil.example", buildBehavioralIndex(events, 10))).toBe(true);
  });

  it("turns itself off for a malformed row, so the ordered scan still stops at an earlier match", () => {
    const bad = ev({ description: 0 as unknown as string });
    const events = [ev({ description: "beacon to evil.example" }), bad];
    const index = buildBehavioralIndex(events);
    expect(index.exact).toBe(false);
    expect(iocHasBehavioralEventIn("evil.example", index)).toBe(true);
    expect(() => iocHasBehavioralEventIn("missing.example", index)).toThrow();
    expect(() => iocHasBehavioralEvent("missing.example", events)).toThrow();
  });

  it("scoreIocs gives the same answer as the per-IOC scan when a malformed row follows a match", () => {
    const bad = [{ source: "VT", verdict: "malicious" as const, fetchedAt: "2026-01-01T00:00:00Z" }];
    const iocs = [
      {
        id: "i1",
        type: "domain",
        value: "evil.example",
        firstSeen: "2026-01-01T00:00:00Z",
        enrichments: bad,
      },
    ];
    const events = [
      ev({ description: "beacon to evil.example" }),
      ev({ description: 0 as unknown as string }),
    ];
    const risk = scoreIocs(iocs as never, events, { hostNames: new Set() });
    expect(risk.i1.factors.join(" ")).toContain("carried by a Medium+ event");
  });

  it("agrees with the per-event scan on randomized events", () => {
    let seed = 3556;
    const rnd = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };
    const atoms = ["203.0.113.8", "203.0.113.80", "Evil.EXE", "bad.example", ".", "5", " ", "\u0000", "Σ"];
    const sevs = ["Info", "Low", "Medium", "High", "Critical"];
    const pick = () => atoms[rnd(atoms.length)];
    for (let round = 0; round < 40; round++) {
      const events = Array.from({ length: 1 + rnd(12) }, () =>
        ev({
          severity: sevs[rnd(5)] as ForensicEvent["severity"],
          description: Array.from({ length: rnd(5) }, pick).join(""),
          ...(rnd(3) === 0 ? { dstIp: pick() } : {}),
          ...(rnd(4) === 0 ? { processName: pick() } : {}),
        }),
      );
      const values = [...atoms, ...Array.from({ length: 10 }, () => pick() + pick())];
      for (const v of values) {
        same(v, events);
        same(v, events, 8);
      }
    }
  });
});

describe("classifyVerdict reads a lazy behavioral answer only when it can matter (#3556)", () => {
  const hostNames = new Set(["ws-001"]);
  const bad = [{ source: "VT", verdict: "malicious" as const, fetchedAt: "2026-01-01T00:00:00Z" }];
  it("does not ask with no malicious/suspicious hit, nor for a conflicted value", () => {
    let asked = 0;
    const thunk = () => {
      asked++;
      return true;
    };
    expect(classifyVerdict({ value: "x.example" }, { hasBehavioralEvent: thunk, hostNames })).toBe("none");
    expect(
      classifyVerdict({ value: "10.0.0.5", enrichments: bad }, { hasBehavioralEvent: thunk, hostNames }),
    ).toBe("conflicted");
    expect(asked).toBe(0);
  });
  it("gives the same class as the boolean form", () => {
    for (const b of [true, false]) {
      expect(
        classifyVerdict({ value: "x.example", enrichments: bad }, { hasBehavioralEvent: () => b, hostNames }),
      ).toBe(classifyVerdict({ value: "x.example", enrichments: bad }, { hasBehavioralEvent: b, hostNames }));
    }
  });
});
