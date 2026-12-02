import { describe, it, expect } from "vitest";
import { buildLateralPaths } from "../../src/analysis/evidenceGraph.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

// #3091: a 4648 on the source names the server the credentials were used against. It CONFIRMS a
// network logon by the same account on that server whose own record names no usable source — and
// never draws a path on its own. Synthetic hosts and TEST-NET addresses only.

function ev(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: "",
    description: "",
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

const T = (hhmm: string) => `2026-05-20T${hhmm}:00Z`;

// A 4624 in the legacy mapWindows shape the canonical upgrader reads.
function logon(
  id: string,
  target: string,
  at: string,
  o: { ws?: string; ip?: string; account?: string; timestamp?: string } = {},
): ForensicEvent {
  const parts = [
    "Windows Security Successful logon (EID 4624)",
    o.account ?? "CORP\\opsuser",
    "LogonType=3",
    ...(o.ip ? [`IpAddress=${o.ip}`] : []),
    `WorkstationName=${o.ws ?? "-"}`,
  ];
  return ev({
    id,
    asset: target,
    timestamp: o.timestamp ?? T(at),
    description: `${parts.join(" - ")} @ ${target} [Network]`,
  });
}

// A 4648 as mapWindows now stores it: recorded on `source`, credential account as actor (read from
// the Target user fields unless `fromSubject`), TargetServerName as the destination host.
function explicitCred(
  id: string,
  source: string,
  at: string,
  targetServer: string,
  o: { user?: string; domain?: string; fromSubject?: boolean; timestamp?: string } = {},
): ForensicEvent {
  const user = o.user ?? "opsuser";
  const domain = o.domain ?? "CORP";
  const name = domain ? `${domain}\\${user}` : user;
  const ts = o.timestamp ?? T(at);
  return ev({
    id,
    asset: source,
    timestamp: ts,
    description: `Windows Security explicit credential logon (EID 4648) - ${name} - TargetServerName=${targetServer} @ ${source}`,
    canonical: createCanonicalEvent({
      event: { category: "authentication", type: "explicit-credential-logon" },
      actor: { kind: "account", name, ...(domain ? { domain } : {}) },
      target: { kind: "host", name: source },
      network: { destination: { hostname: targetServer } },
      time: { observed: ts, normalized: ts },
      evidence: { rawRecords: [{ source: "test", locator: `row:${id}` }] },
      producer: { importer: "windows-event", parserVersion: "1", mappingVersion: "windows-event-v1" },
      rawFieldMap: {
        "actor.name": o.fromSubject
          ? ["EventData.SubjectDomainName", "EventData.SubjectUserName"]
          : ["EventData.TargetDomainName", "EventData.TargetUserName"],
        "target.name": ["Computer"],
        "network.destination.hostname": ["EventData.TargetServerName"],
      },
    }),
  });
}

function serviceInstall(id: string, host: string, at: string): ForensicEvent {
  return ev({
    id,
    asset: host,
    timestamp: T(at),
    description: "service installed",
    canonical: createCanonicalEvent({
      event: { category: "service", type: "service" },
      target: { kind: "host", name: host },
      service: { name: "PSEXESVC", executable: "%SystemRoot%\\PSEXESVC.exe" },
      time: { observed: T(at), normalized: T(at) },
      evidence: { rawRecords: [{ source: "test", locator: `row:${id}` }] },
      producer: { importer: "test", parserVersion: "1", mappingVersion: "1" },
    }),
  });
}

const seen = (id: string, host: string, at = "07:00") =>
  ev({ id, asset: host, timestamp: T(at), description: "PsExec.exe started", processName: "PsExec.exe" });

function caseOf(...events: ForensicEvent[]): InvestigationState {
  const s = emptyState("c1");
  s.forensicTimeline.push(...events);
  return s;
}

const hops = (s: InvestigationState, window?: { from?: string; until?: string }) =>
  buildLateralPaths(s, window).flatMap((p) => p.hops);
const pairs = (s: InvestigationState, window?: { from?: string; until?: string }) =>
  hops(s, window).map((h) => `${h.from} > ${h.to}`);

describe("explicit-credential lateral hops (#3091)", () => {
  it("the issue's shape: a 4648 on the source confirms the target's unattributed network logon", () => {
    const s = caseOf(explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"), logon("l1", "HOST-DST", "08:01"));
    const h = hops(s);
    expect(h).toHaveLength(1);
    expect(h[0]).toMatchObject({
      from: "host:host-src",
      to: "host:host-dst",
      rule: "explicit-credential",
      confidence: "medium",
      actor: "CORP\\opsuser",
      actorKind: "account",
    });
    expect([...h[0].eventIds].sort()).toEqual(["l1", "x1"]);
  });

  it("confirms a logon that names no source at all", () => {
    const s = caseOf(explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"), logon("l1", "HOST-DST", "07:55"));
    expect(pairs(s)).toEqual(["host:host-src > host:host-dst"]);
  });

  it("resolves a short TargetServerName onto the case's FQDN host", () => {
    const s = caseOf(
      explicitCred("x1", "host-src.corp.example", "08:00", "HOST-DST"),
      logon("l1", "host-dst.corp.example", "08:01"),
    );
    expect(pairs(s)).toEqual(["host:host-src.corp.example > host:host-dst.corp.example"]);
  });

  it("never draws a path from a 4648 alone", () => {
    const s = caseOf(explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"), seen("d0", "HOST-DST"));
    expect(hops(s)).toEqual([]);
  });

  it("needs the target to be a host the case knows", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-ELSEWHERE"),
      logon("l1", "HOST-DST", "08:01"),
    );
    expect(hops(s)).toEqual([]);
  });

  it("never swaps a logon's stated source that resolves to another host", () => {
    const s = caseOf(
      seen("o0", "HOST-OTHER"),
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      logon("l1", "HOST-DST", "08:01", { ws: "HOST-OTHER" }),
    );
    expect(pairs(s)).toEqual(["host:host-other > host:host-dst"]);
  });

  it("never confirms a logon whose Workstation Name is a machine the case does not know", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      logon("l1", "HOST-DST", "08:01", { ws: "UNKNOWN-BOX" }),
    );
    expect(hops(s)).toEqual([]);
  });

  it("never confirms a logon that records a client IP, even one no record binds to a host", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      logon("l1", "HOST-DST", "08:01", { ip: "192.0.2.50" }),
    );
    expect(hops(s)).toEqual([]);
  });

  it("never confirms a loopback logon", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      logon("l1", "HOST-DST", "08:01", { ip: "127.0.0.1" }),
    );
    expect(hops(s)).toEqual([]);
  });

  it("needs the same account, inside ±10 minutes, with valid timestamps", () => {
    const other = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST", { user: "someoneelse" }),
      logon("l1", "HOST-DST", "08:01"),
    );
    expect(hops(other)).toEqual([]);
    const late = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      logon("l1", "HOST-DST", "08:11"),
    );
    expect(hops(late)).toEqual([]);
    const undated = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST", { timestamp: "not a time" }),
      logon("l1", "HOST-DST", "08:00", { timestamp: "not a time" }),
    );
    expect(hops(undated)).toEqual([]);
  });

  it("never reads a machine account or a credential taken from the Subject fields", () => {
    const machine = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST", { user: "HOST-SRC$" }),
      logon("l1", "HOST-DST", "08:01", { account: "CORP\\HOST-SRC$" }),
    );
    expect(hops(machine)).toEqual([]);
    const subject = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST", { fromSubject: true }),
      logon("l1", "HOST-DST", "08:01"),
    );
    expect(hops(subject)).toEqual([]);
  });

  it("matches domains by realm: NetBIOS against its DNS name, never two different DNS realms", () => {
    const netbios = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST", { domain: "corp.example" }),
      logon("l1", "HOST-DST", "08:01", { account: "CORP\\opsuser" }),
    );
    expect(pairs(netbios)).toEqual(["host:host-src > host:host-dst"]);
    const realms = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST", { domain: "corp.east.example" }),
      logon("l1", "HOST-DST", "08:01", { account: "corp.west.example\\opsuser" }),
    );
    expect(hops(realms)).toEqual([]);
  });

  it("never matches a bare built-in local account against another host's local account", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST", { user: "Administrator", domain: "" }),
      logon("l1", "HOST-DST", "08:01", { account: "HOST-DST\\Administrator" }),
    );
    expect(hops(s)).toEqual([]);
  });

  it("is ambiguous when two sources used the same account against the target", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      explicitCred("x2", "HOST-SRC2", "08:02", "HOST-DST"),
      logon("l1", "HOST-DST", "08:01"),
    );
    expect(hops(s)).toEqual([]);
  });

  it("counts a competing 4648 outside the display window, so narrowing cannot invent a source", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:05", "HOST-DST"),
      explicitCred("x2", "HOST-SRC2", "07:58", "HOST-DST"),
      logon("l1", "HOST-DST", "08:03"),
    );
    expect(hops(s, { from: T("08:00") })).toEqual([]);
  });

  it("keeps a confirmed hop at medium — a nearby remote-service install does not raise it", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      logon("l1", "HOST-DST", "08:01"),
      serviceInstall("svc", "HOST-DST", "08:02"),
    );
    const h = hops(s);
    expect(h).toHaveLength(1);
    expect(h[0]).toMatchObject({ rule: "explicit-credential", confidence: "medium" });
  });

  it("keeps attempts hours apart as two hops", () => {
    const s = caseOf(
      explicitCred("x1", "HOST-SRC", "08:00", "HOST-DST"),
      logon("l1", "HOST-DST", "08:01"),
      explicitCred("x2", "HOST-SRC", "12:00", "HOST-DST"),
      logon("l2", "HOST-DST", "12:01"),
    );
    expect(hops(s).map((h) => h.eventIds.sort().join(","))).toEqual(["l1,x1", "l2,x2"]);
  });
});
