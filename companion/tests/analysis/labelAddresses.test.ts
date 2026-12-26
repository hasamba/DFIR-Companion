// #4029: importers whose rows name their address only in the text store it for the attacker label.
import { describe, expect, it } from "vitest";
import { withAttackerRaise } from "../../src/analysis/attackerAddressRaise.js";
import { mergeCanonicalEvents } from "../../src/analysis/canonicalMerge.js";
import { parseEmail } from "../../src/analysis/emailImport.js";
import { stampLabelAddresses } from "../../src/analysis/labelAddressStamp.js";
import { parseK8sAudit } from "../../src/analysis/k8sAuditImport.js";
import { parseOsqueryLog } from "../../src/analysis/osqueryImport.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { parseOktaSystemLog } from "../../src/analysis/oktaImport.js";
import { groupDetections, renderGroupSuffix } from "../../src/analysis/synthGroup.js";
import { parseSyslog } from "../../src/analysis/syslogImport.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const BAD = "203.0.113.66";
const okta = (over: object = {}) => ({
  uuid: "e1",
  published: "2026-05-02T10:00:00.000Z",
  eventType: "user.session.start",
  severity: "WARN",
  actor: { id: "u", type: "User", alternateId: "jdoe@example.invalid" },
  client: { ipAddress: BAD },
  outcome: { result: "FAILURE" },
  ...over,
});
const mde = (over: object = {}) => ({
  Timestamp: "2026-05-02T10:00:00Z",
  ActionType: "ConnectionSuccess",
  DeviceName: "host1",
  DeviceId: "d1",
  RemoteIP: BAD,
  ...over,
});
const stamped = (e: SiemEvent) => stampLabelAddresses({ ...e, id: "i1" }) as unknown as ForensicEvent;

describe("label addresses (#4029)", () => {
  // protects=the client address of an Okta row; fails_when=it is absent or stated as the network peer;
  // no_claim=other Okta address fields (the proxy chain)
  it("Okta: the client address is a source the raise reads, never the network peer", () => {
    const e = stamped(parseOktaSystemLog(JSON.stringify([okta()])).events[0]);
    expect(e.canonical?.labelAddresses).toEqual([{ address: BAD, role: "source" }]);
    expect(e.canonical?.network?.source).toBeUndefined();
    expect(withAttackerRaise(e, new Set([BAD])).severity).toBe("High");
  });

  // protects=both hunting addresses by what their column means; fails_when=a direction is swapped or
  // dropped; no_claim=action names other than the ones tried
  it("Defender hunting: RemoteIP is the far end, or the caller of an inbound connection", () => {
    const roles = (over: object) =>
      stamped(parseMdeHunting(JSON.stringify([mde(over)])).events[0]).canonical?.labelAddresses;
    expect(roles({})).toEqual([{ address: BAD, role: "destination" }]);
    expect(roles({ ActionType: "InboundConnectionAccepted" })).toEqual([{ address: BAD, role: "source" }]);
    expect(roles({ IPAddress: "198.51.100.9" })).toEqual([
      { address: "198.51.100.9", role: "source" },
      { address: BAD, role: "destination" },
    ]);
  });

  // protects=a forged header cannot read as an observed sender; fails_when=its role is not claimed;
  // no_claim=none beyond protects
  it("email: the originating address is only claimed", () => {
    const eml = [
      "From: a@example.invalid",
      "To: b@example.test",
      "Subject: s",
      "Date: Fri, 01 May 2026 10:00:00 +0000",
      `X-Originating-IP: [${BAD}]`,
      "",
      "body",
    ].join("\r\n");
    const e = parseEmail(eml, {}).events[0] as unknown as ForensicEvent;
    expect(e.canonical?.labelAddresses).toEqual([{ address: BAD, role: "claimed" }]);
    expect(e.canonical?.network?.source).toBeUndefined();
  });

  // protects=re-importing an old file adds the address, and a fold keeps both; fails_when=one is lost;
  // no_claim=none beyond protects
  it("a merge keeps the addresses of both rows", () => {
    const a = stamped(parseOktaSystemLog(JSON.stringify([okta()])).events[0]).canonical!;
    const { labelAddresses: _none, ...old } = a;
    expect(mergeCanonicalEvents(old, a)?.labelAddresses).toEqual(a.labelAddresses);
    const b = { ...a, labelAddresses: [{ address: "198.51.100.9", role: "source" as const }] };
    expect(mergeCanonicalEvents(a, b)?.labelAddresses).toHaveLength(2);
  });

  // protects=a Kubernetes audit request is raised by any address the API server recorded; fails_when=the
  // connection's own address is lost behind a forwarded header; no_claim=none beyond protects
  it("Kubernetes audit: every recorded caller address, over a whole group of requests", () => {
    const get = (sourceIPs: string[]) => ({
      kind: "Event",
      level: "Metadata",
      stage: "ResponseComplete",
      requestReceivedTimestamp: "2026-05-02T10:00:00.000000Z",
      user: { username: "dev@example.invalid" },
      sourceIPs,
      verb: "get",
      objectRef: { resource: "secrets", namespace: "default", name: "s" },
      responseStatus: { code: 200 },
    });
    const { events } = parseK8sAudit(
      [get(["198.51.100.9"]), get(["198.51.100.9", "198.51.100.7", BAD])]
        .map((e) => JSON.stringify(e))
        .join("\n"),
    );
    expect(events).toHaveLength(1);
    const e = stamped(events[0]);
    expect(e.severity).toBe("Medium");
    expect(e.canonical?.labelAddresses?.map((a) => a.address)).toEqual(["198.51.100.9", "198.51.100.7", BAD]);
    expect(withAttackerRaise(e, new Set([BAD]))).toMatchObject({
      severity: "High",
      attackerRaise: { from: "Medium", address: BAD, basis: "unconfirmed" },
    });
  });

  // protects=a socket's far end; fails_when=it is absent, or this host's own address is taken for a peer;
  // no_claim=custom column names
  it("osquery: the far end of a socket, never a bare address column", () => {
    const line = (columns: object) =>
      JSON.stringify({ name: "q", hostIdentifier: "h", unixTime: 1777716000, action: "added", columns });
    const of = (columns: object) =>
      stamped(parseOsqueryLog(line(columns)).events[0]).canonical?.labelAddresses;
    expect(of({ pid: "1", remote_address: BAD })).toEqual([{ address: BAD, role: "destination" }]);
    expect(of({ interface: "eth0", address: BAD })).toBeUndefined();
  });

  // protects=the addresses of ssh lines reach the AI line and the raise; fails_when=a row stores none, or a
  // counted row only those its text names; no_claim=none beyond protects
  it("syslog sign-ins: every address, also one that a counted row does not name (#4204)", () => {
    const failed = (n: number) =>
      Array.from(
        { length: n },
        (_, i) =>
          `<38>1 2026-05-02T10:00:${String(i).padStart(2, "0")}Z web01 sshd 9 - - Failed password for dana from 203.0.113.${60 + i} port 4100 ssh2`,
      ).join("\n");
    const rows = parseSyslog(failed(5)).events.map(
      (e, i) => stampLabelAddresses({ ...e, id: `i${i}` }) as unknown as ForensicEvent,
    );
    expect(rows).toHaveLength(5);
    expect(renderGroupSuffix(groupDetections(rows)[0])).toContain("from 5 addresses (203.0.113.60, ");

    const [counted, ...others] = parseSyslog(failed(12)).events.map(stamped);
    expect(others).toEqual([]);
    expect(counted.description).not.toContain(BAD);
    expect(withAttackerRaise(counted, new Set([BAD])).severity).toBe("High");
  });
});
