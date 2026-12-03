import { describe, it, expect } from "vitest";
import {
  looksLikePanos,
  parsePanosLog,
  parsePanosLogProgress,
  PANOS_SOURCE,
} from "../../src/analysis/panosImport.js";
import { PANOS_FIELDS } from "../../src/analysis/panosFields.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";

// Synthetic PAN-OS 11.1 syslog CSV records, built field-by-field from the documented order so the
// fixture shape matches a real device. RFC 5737 addresses, made-up device and user names.
const SERIAL = "013201000001";
function record(type: string, values: Record<string, string>): string {
  const names = PANOS_FIELDS[type];
  return names
    .map((n) => {
      if (n === "futureuse0") return "1";
      if (n === "type") return type;
      if (n === "serial") return SERIAL;
      const v = values[n] ?? "";
      return /[",]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
    })
    .concat(["0", "", ""]) // newer PAN-OS appends fields; a positional read must not care
    .join(",");
}
const t = (sec: number) => `2026/11/30 10:00:${String(sec).padStart(2, "0")}`;
const traffic = (sec: number, action = "allow", extra: Record<string, string> = {}) =>
  record("TRAFFIC", {
    receivetime: t(sec),
    subtype: action === "allow" ? "end" : "deny",
    generatedtime: t(sec),
    src: "10.20.30.40",
    dst: "203.0.113.10",
    rule: "allow-web",
    srcuser: "example\\alice",
    app: "ssl",
    vsys: "vsys1",
    fromzone: "trust",
    tozone: "untrust",
    sport: "51234",
    dport: "443",
    proto: "tcp",
    action,
    bytes: "20464",
    bytessent: "2140",
    bytesreceived: "18324",
    devicename: "PA-EDGE-01",
    ...extra,
  });
const threat = (sec: number) =>
  record("THREAT", {
    receivetime: t(sec),
    subtype: "vulnerability",
    generatedtime: t(sec),
    src: "203.0.113.77",
    dst: "192.0.2.10",
    rule: "inbound-gp",
    app: "web-browsing",
    sport: "55000",
    dport: "443",
    proto: "tcp",
    action: "reset-both",
    misc: "gp-portal.example.test/global-protect/login.esp",
    threatid: "GlobalProtect Portal Exploit Attempt(95187)",
    category: "any",
    severity: "critical",
    direction: "client-to-server",
    devicename: "PA-EDGE-01",
  });
const gp = (sec: number, eventid: string, status: string, user = "alice@example.test", ip = "198.51.100.7") =>
  record("GLOBALPROTECT", {
    receivetime: t(sec),
    subtype: "globalprotect",
    generatedtime: t(sec),
    vsys: "vsys1",
    eventid,
    stage: "login",
    authmethod: "LDAP",
    tunneltype: "IPSec",
    srcuser: user,
    srcregion: "US",
    machinename: "LAPTOP-0042",
    publicip: ip,
    privateip: "10.99.0.12",
    status,
    error: status === "failure" ? "Authentication failed: Invalid username or password" : "",
    description: status === "failure" ? "Authentication failed, user credentials are invalid" : "",
    portal: "GP-Portal",
    gateway: "GP-Gateway-01",
    devicename: "PA-EDGE-01",
  });

const logins = (events: SiemEvent[]) =>
  events.map((e) => parseLoginEvent({ ...e, relatedFindingIds: [], sourceScreenshots: [] })).filter(Boolean);

describe("looksLikePanos", () => {
  const body = [traffic(1), threat(2), gp(3, "gateway-auth", "failure")];
  it("claims bare, RFC 3164 and RFC 5424 framed syslog CSV", () => {
    expect(looksLikePanos(body.join("\n"))).toBe(true);
    expect(looksLikePanos(body.map((l) => `<14>Nov 30 10:00:01 PA-EDGE-01 ${l}`).join("\n"))).toBe(true);
    expect(
      looksLikePanos(body.map((l) => `<14>1 2026-11-30T10:00:01Z PA-EDGE-01 - - - - ${l}`).join("\n")),
    ).toBe(true);
  });
  it("claims a WebUI CSV export with a header row", () => {
    expect(looksLikePanos(EXPORT)).toBe(true);
  });
  it("does not claim a generic CSV, Cisco ASA or plain syslog", () => {
    expect(looksLikePanos("time,user,action\n2026-11-30,alice,login")).toBe(false);
    expect(
      looksLikePanos(
        "<164>May 14 19:02:58 fw01 %ASA-4-106023: Deny tcp src inside:10.0.0.1/1 dst outside:203.0.113.1/23",
      ),
    ).toBe(false);
    expect(
      looksLikePanos("Jan  1 10:00:00 host-a sshd[1]: Accepted password for alice from 198.51.100.7"),
    ).toBe(false);
  });
});

const EXPORT = [
  '"Domain","Receive Time","Serial #","Type","Threat/Content Type","Config Version","Generate Time","Source address","Destination address","NAT Source IP","NAT Destination IP","Rule","Source User","Destination User","Application","Virtual System","Source Zone","Destination Zone","Inbound Interface","Outbound Interface","Log Action","Time Logged","Session ID","Repeat Count","Source Port","Destination Port","NAT Source Port","NAT Destination Port","Flags","IP Protocol","Action","Bytes","Bytes Sent","Bytes Received","Device Name"',
  `"1","${t(1)}","${SERIAL}","TRAFFIC","end","2560","${t(1)}","10.20.30.41","203.0.113.20","","","allow-web","","","ssl","vsys1","trust","untrust","ethernet1/2","ethernet1/1","fwd","${t(1)}","1001","1","50000","443","0","0","0x400000","tcp","allow","3000","1000","2000","PA-EDGE-02"`,
  `"1","${t(2)}","${SERIAL}","TRAFFIC","deny","2560","${t(2)}","203.0.113.66","192.0.2.10","","","deny-all","","","ms-rdp","vsys1","untrust","trust","ethernet1/1","","fwd","${t(2)}","1002","1","40001","3389","0","0","0x0","tcp","deny","0","0","0","PA-EDGE-02"`,
].join("\n");

describe("parsePanosLog — syslog CSV", () => {
  it("maps allowed TRAFFIC to an Info network event with addresses, ports, action and bytes", () => {
    const r = parsePanosLog(traffic(1));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("Info");
    expect(e).toMatchObject({ srcIp: "10.20.30.40", dstIp: "203.0.113.10", port: 443, asset: "PA-EDGE-01" });
    expect(e.timestamp).toBe("2026-11-30T10:00:01.000Z");
    expect(e.description).toContain("10.20.30.40:51234 → 203.0.113.10:443");
    expect(e.description).toMatch(/allow/);
    expect(e.description).toMatch(/sent 2140b, received 18324b/);
    expect(e.sources).toEqual([PANOS_SOURCE]);
  });
  it("keeps both public endpoints of allowed TRAFFIC on the event but out of the IOC list (#3296)", () => {
    const r = parsePanosLog(traffic(1, "allow", { src: "198.51.100.20" }));
    expect(r.events[0]).toMatchObject({ srcIp: "198.51.100.20", dstIp: "203.0.113.10", severity: "Info" });
    expect(r.iocs).toEqual([]);
  });
  it("still lists the public endpoints of denied TRAFFIC and of every THREAT record", () => {
    const denied = parsePanosLog(traffic(1, "deny", { src: "198.51.100.20" }));
    expect(denied.iocs.map((i) => i.value).sort()).toEqual(["198.51.100.20", "203.0.113.10"]);
    expect(parsePanosLog(threat(1)).iocs.map((i) => i.value)).toContain("203.0.113.77");
  });
  it("treats allowed TRAFFIC ended by threat prevention as blocked (Low, listed)", () => {
    const r = parsePanosLog(traffic(1, "allow", { sessionendreason: "threat" }));
    expect(r.events[0].severity).toBe("Low");
    expect(r.events[0].description).toMatch(/session ended: threat/);
    expect(r.iocs.map((i) => i.value)).toEqual(["203.0.113.10"]);
  });
  it("grades denied / dropped / reset TRAFFIC Low", () => {
    for (const a of ["deny", "drop", "reset-both"])
      expect(parsePanosLog(traffic(1, a)).events[0].severity).toBe("Low");
  });
  it("keeps the device's THREAT severity", () => {
    const e = parsePanosLog(threat(1)).events[0];
    expect(e.severity).toBe("Critical");
    expect(e.description).toContain("GlobalProtect Portal Exploit Attempt(95187)");
    expect(e.description).toContain("reset-both");
  });
  it("maps a GlobalProtect auth failure and success to logons (user, public IP, gateway)", () => {
    const r = parsePanosLog([gp(1, "gateway-auth", "failure"), gp(2, "gateway-auth", "success")].join("\n"));
    const ls = logins(r.events);
    expect(ls).toHaveLength(2);
    expect(ls).toContainEqual(
      expect.objectContaining({
        account: "alice@example.test",
        host: "GP-Gateway-01",
        outcome: "failed",
        sourceIp: "198.51.100.7",
      }),
    );
    expect(ls).toContainEqual(expect.objectContaining({ outcome: "success", host: "GP-Gateway-01" }));
    expect(r.iocs).toContainEqual(expect.objectContaining({ type: "ip", value: "198.51.100.7" }));
  });
  it("uses the portal as the host for a portal-auth event", () => {
    const [l] = logins(parsePanosLog(gp(1, "portal-auth", "failure")).events);
    expect(l).toMatchObject({ host: "GP-Portal", outcome: "failed" });
  });
  it("keeps non-auth GlobalProtect events as Info rows, not logons", () => {
    const r = parsePanosLog(gp(1, "gateway-connected", "success"));
    expect(logins(r.events)).toHaveLength(0);
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].description).toContain("gateway-connected");
  });
  it("escalates a GlobalProtect success after a burst of failures from one address", () => {
    const lines = [1, 2, 3, 4, 5]
      .map((s) => gp(s, "gateway-auth", "failure"))
      .concat(gp(20, "gateway-auth", "success"));
    const r = parsePanosLog(lines.join("\n"));
    const hit = r.events.find((e) => e.severity === "Medium")!;
    expect(hit.mitreTechniques).toContain("T1110.001");
    expect(hit.description).toMatch(/after 5 failed attempts from 198\.51\.100\.7/);
  });
  it("reads the syslog header host when the record has no device name, and survives headers", () => {
    const line = `<14>Nov 30 10:00:01 PA-EDGE-09 ${traffic(1, "allow", { devicename: "" })}`;
    expect(parsePanosLog(line).events[0].asset).toBe("PA-EDGE-09");
  });
  it("keeps a malformed record as a generic Info row instead of misreading columns", () => {
    const bad = `1,${t(1)},${SERIAL},TRAFFIC,end,0,${t(1)},not-an-ip,also-bad`;
    const r = parsePanosLog(bad);
    expect(r.events).toHaveLength(1);
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].srcIp).toBeUndefined();
  });
  it("a record with a shifted column (action is not an action) is a generic row, not misread fields", () => {
    const shifted = traffic(1).replace(",tcp,allow,", ",tcp,9999,allow,");
    const r = parsePanosLog(shifted);
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].description).toMatch(/^PAN-OS TRAFFIC\//);
    expect(r.events[0].srcIp).toBeUndefined();
  });
  it("keeps other log types as Info rows", () => {
    const sys = `1,${t(1)},${SERIAL},SYSTEM,general,0,${t(1)},,general,,0,0,general,informational,"User admin logged in via Web from 192.0.2.50",1,0x0`;
    const r = parsePanosLog(sys);
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].description).toMatch(/PAN-OS SYSTEM/);
  });
});

describe("parsePanosLog — CSV export with header", () => {
  it("maps rows by header name", () => {
    const r = parsePanosLog(EXPORT);
    expect(r.total).toBe(2);
    const allow = r.events.find((e) => e.dstIp === "203.0.113.20")!;
    expect(allow).toMatchObject({ severity: "Info", srcIp: "10.20.30.41", port: 443, asset: "PA-EDGE-02" });
    expect(allow.description).toMatch(/sent 1000b, received 2000b/);
    expect(r.events.find((e) => e.port === 3389)!.severity).toBe("Low");
  });
});

describe("parsePanosLogProgress", () => {
  it("matches the sync parser", async () => {
    const text = [traffic(1), threat(2), gp(3, "gateway-auth", "failure")].join("\n");
    const a = parsePanosLog(text);
    const b = await parsePanosLogProgress(text);
    expect(b.events.map((e) => e.description)).toEqual(a.events.map((e) => e.description));
  });
});
