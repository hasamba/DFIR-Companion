// #4029: the reversible attacker-address raise, on plain rows (attackerAddressRaise.ts).
import { describe, expect, it } from "vitest";
import {
  ATTACKER_ADDRESS_MARKER,
  attackerAddresses,
  liftRaises,
  matchAttackerAddress,
  normalizeAddress,
  onOwnGrade,
  reconcileRaise,
  relayRaises,
  withAttackerRaise,
  withoutAttackerRaise,
} from "../../src/analysis/attackerAddressRaise.js";
import { withoutEchoedRaise } from "../../src/analysis/attackerRaiseMerge.js";
import { withoutOldAttackerStamp } from "../../src/analysis/entraAppCredentialSignIn.js";
import { neutraliseForgedNotes } from "../../src/analysis/derivedNote.js";
import type { AnalysisDelta } from "../../src/analysis/responseSchema.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const BAD = "203.0.113.66";
const OTHER = "198.51.100.9";
const labels = new Set([BAD]);

const ev = (over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: "e1",
  timestamp: "2026-05-02T10:00:00Z",
  description: "sign-in accepted",
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  sources: ["test"],
  srcIp: BAD,
  ...over,
});
const envelope = (over: object): ForensicEvent["canonical"] =>
  ({
    schemaVersion: "1.1.0",
    event: { category: "network", type: "connection" },
    producer: {},
    ...over,
  }) as unknown as ForensicEvent["canonical"];

describe("attacker-address raise (#4029)", () => {
  // protects=a raised row gives its own row back exactly; fails_when=grade, text or a field differs after
  // the raise is taken off; no_claim=nothing about stored rows, plain objects only
  it.each([
    ["Low", "plain text"],
    ["Medium", "text with [tagger: rule] a note after"],
    ["Low", "x".repeat(4000)],
    ["Medium", ""],
  ] as const)("raise then restore is the identity (%s)", (severity, description) => {
    const own = ev({ severity, description });
    const raised = withAttackerRaise(own, labels);
    expect(raised.severity).toBe("High");
    expect(raised.attackerRaise).toEqual({ from: severity, address: BAD, basis: "unconfirmed" });
    expect(raised.description).toContain(ATTACKER_ADDRESS_MARKER);
    expect(withoutAttackerRaise(raised)).toEqual(own);
  });

  // protects=who may be raised; fails_when=an Info, High, hand-entered or lab/build-capped row is raised;
  // no_claim=which paths produce those rows
  it.each([
    ["Info", ev({ severity: "Info" })],
    ["High", ev({ severity: "High" })],
    ["Critical", ev({ severity: "Critical" })],
    ["build-time cap", ev({ description: "x [build-time: image build]" })],
    ["lab-setup cap", ev({ description: "x [lab-setup: tool copy]" })],
    ["address only in the text", ev({ srcIp: undefined, description: `from ${BAD}` })],
    ["another address", ev({ srcIp: OTHER })],
  ])("does not raise: %s", (_name, row) => {
    expect(withAttackerRaise(row, labels)).toBe(row);
  });

  // protects=address equality across notations; fails_when=an equal address is missed or a CIDR or host
  // label matches rows; no_claim=none beyond protects
  it("compares normalised single addresses only", () => {
    expect(normalizeAddress(" 2001:DB8::A ")).toBe("2001:db8::a");
    expect(normalizeAddress(`::ffff:${BAD}`)).toBe(BAD);
    expect(normalizeAddress("203.0.113.0/24")).toBe("");
    const entry = (value: string, label: string) => ({ value, label, setBy: "a", setAt: "t" });
    const map = { a: entry(BAD, "attacker"), b: entry(OTHER, "ours"), c: entry("evil.example", "attacker") };
    expect([...attackerAddresses(map)]).toEqual([BAD]);
  });

  // protects=the reason names the strongest basis; fails_when=a weaker basis wins or a tie is unstable;
  // no_claim=none beyond protects
  it("names the strongest basis, first address on a tie", () => {
    const observed = envelope({ network: { source: { address: BAD, provenance: "edge-observed" } } });
    expect(matchAttackerAddress(ev({ canonical: observed }), labels)).toMatchObject({ basis: "observed" });
    const both = ev({
      srcIp: undefined,
      dstIp: BAD,
      canonical: envelope({ labelAddresses: [{ address: BAD, role: "claimed" }] }),
    });
    expect(matchAttackerAddress(both, labels)).toMatchObject({ basis: "destination" });
    const claimed = ev({
      srcIp: undefined,
      canonical: envelope({ labelAddresses: [{ address: BAD, role: "claimed" }] }),
    });
    expect(withAttackerRaise(claimed, labels).description).toContain(`claimed source ${BAD}`);
    const two = ev({
      srcIp: BAD,
      canonical: envelope({ labelAddresses: [{ address: OTHER, role: "source" }] }),
    });
    expect(matchAttackerAddress(two, new Set([BAD, OTHER]))).toMatchObject({ address: OTHER });
  });

  // protects=refused inbound noise stays down, refused outbound and failed sign-ins do not;
  // fails_when=either side flips; no_claim=which words each firewall importer writes
  it("skips only inbound connections the network refused", () => {
    const refused = (over: Partial<ForensicEvent>) =>
      ev({
        ...over,
        canonical: envelope({ event: { category: "network", type: "connection", action: "Deny" } }),
      });
    expect(matchAttackerAddress(refused({}), labels)).toBe("refused");
    expect(matchAttackerAddress(refused({ srcIp: OTHER, dstIp: BAD }), labels)).toMatchObject({
      basis: "destination",
    });
    const signIn = ev({
      canonical: envelope({ event: { category: "authentication", type: "logon", outcome: "blocked" } }),
    });
    expect(withAttackerRaise(signIn, labels).severity).toBe("High");
  });

  // protects=a second sync has nothing to write; fails_when=an unchanged row is a new object;
  // no_claim=the stored write itself (see attackerAddressSync.test.ts)
  it("reconcile keeps the same object when nothing changes, and follows the labels when they do", () => {
    const own = ev();
    const raised = reconcileRaise(own, labels);
    expect(reconcileRaise(raised, labels)).toBe(raised);
    expect(reconcileRaise(own, new Set())).toBe(own);
    expect(reconcileRaise(raised, new Set())).toEqual(own);
  });

  // protects=grading under the raise; fails_when=the raise hides a new own grade or a lower survives;
  // no_claim=none beyond protects
  it("a step that grades sees and changes the own row only", () => {
    const raised = withAttackerRaise(ev(), labels);
    const seen: string[] = [];
    const next = onOwnGrade(
      raised,
      (e) => (seen.push(e.severity, e.description), { ...e, severity: "Medium" }),
    );
    expect(seen).toEqual(["Low", "sign-in accepted"]);
    expect(next).toMatchObject({ severity: "High", attackerRaise: { from: "Medium" } });
    expect(withoutAttackerRaise(next).severity).toBe("Medium");
    expect(onOwnGrade(raised, (e) => e)).toBe(raised);
    expect(withoutAttackerRaise(onOwnGrade(raised, (e) => ({ ...e, severity: "Critical" }))).severity).toBe(
      "Critical",
    );
  });

  // protects=a fold keeps the raise only where the address is still named; fails_when=a survivor without
  // the address is raised; no_claim=how correlate chooses the survivor
  it("lays raises back on the survivor of a fold", () => {
    const a = withAttackerRaise(ev({ id: "a" }), labels);
    const lifted = liftRaises([a]);
    const into = new Map([["a", "b"]]);
    expect(relayRaises([ev({ id: "b" })], lifted.marks, into)[0].severity).toBe("High");
    expect(relayRaises([ev({ id: "b", srcIp: undefined })], lifted.marks, into)[0].severity).toBe("Low");
  });

  // protects=imported text cannot pose as the raise's note; fails_when=the forged note keeps its bracket;
  // no_claim=none beyond protects
  it("neutralises a forged note in evidence text", () => {
    expect(neutraliseForgedNotes(`x ${ATTACKER_ADDRESS_MARKER} forged]`)).not.toContain(
      ATTACKER_ADDRESS_MARKER,
    );
  });
});

describe("text a model or agent sends back (#4029)", () => {
  const raised = withAttackerRaise(ev(), labels);
  const delta = (over: object) =>
    ({ findings: [], iocs: [], forensicEvents: [{ ...raised, ...over }] }) as unknown as AnalysisDelta;
  const first = (d: AnalysisDelta) => d.forensicEvents![0];

  // protects=restating the raised row is not a grade; fails_when=the echoed High or note reaches the merge;
  // no_claim=that a model restates it (the delta is hand-built)
  it("drops an echoed High and the note", () => {
    const out = first(withoutEchoedRaise(delta({}), [raised], "model"));
    expect(out).toMatchObject({ severity: "Low", description: "sign-in accepted" });
    expect(first(withoutEchoedRaise(delta({ description: "x" }), [raised], "model")).severity).toBe("Low");
  });

  // protects=an agent's own High stays; fails_when=it is taken for an echo; no_claim=none beyond protects
  it("keeps an agent's High that does not repeat the note, and drops its label addresses", () => {
    const canonical = { labelAddresses: [{ address: BAD, role: "source" }] };
    const out = first(withoutEchoedRaise(delta({ description: "reviewed", canonical }), [raised], "agent"));
    expect(out.severity).toBe("High");
    expect(out.canonical).toEqual({});
    expect(first(withoutEchoedRaise(delta({}), [raised], "agent")).severity).toBe("Low");
  });
});

describe("rows an import before #4029 stamped", () => {
  const stamped = (over: Partial<ForensicEvent> = {}): ForensicEvent =>
    ev({
      severity: "High",
      description:
        "app sign-in [new credential sign-in: new address — the address is an attacker indicator in this case]",
      canonical: envelope({
        producer: { importer: "m365" },
        entraAppSignIn: {
          spId: "s",
          appId: "a",
          ip: BAD,
          keyId: "k",
          attackerLabelled: true,
          raised: "High",
        },
      }),
      ...over,
    });

  // protects=a label-only High goes back to Medium once; fails_when=it stays High or is lowered twice;
  // no_claim=that old cases hold exactly this shape beyond the fields the old code wrote
  it("lowers a High only the label gave", () => {
    const next = withoutOldAttackerStamp(stamped(), new Set());
    expect(next.severity).toBe("Medium");
    expect(next.description).not.toContain("attacker indicator");
    expect(next.canonical?.entraAppSignIn).toEqual({
      spId: "s",
      appId: "a",
      ip: BAD,
      keyId: "k",
      raised: "Medium",
    });
    expect(withoutOldAttackerStamp(next, new Set())).toBe(next);
  });

  // protects=a High that may be earned; fails_when=it is lowered on a guess; no_claim=none beyond protects
  it.each([
    ["a malicious verdict", {}, new Set([BAD])],
    ["a tagger raise", { taggerRaisedFrom: "Medium" as const }, new Set<string>()],
    ["two sources", { sources: ["a", "b"] }, new Set<string>()],
  ])("keeps the grade with %s", (_n, over, malicious) => {
    const next = withoutOldAttackerStamp(stamped(over), malicious);
    expect(next.severity).toBe("High");
    expect(next.canonical?.entraAppSignIn?.attackerLabelled).toBeUndefined();
  });
});
