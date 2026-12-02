import { describe, it, expect } from "vitest";
import { parseFortigateLogProgress } from "../../src/analysis/fortigateImport.js";
import { maxEventsDefault } from "../../src/analysis/eventAggregate.js";
import { estimateIncomingEvents } from "../../src/analysis/importMemoryGuard.js";

// #3237 acceptance: a 100k-line FortiGate export imports within the import memory guard. The guard
// admits an import on an estimate capped at DFIR_MAX_EVENTS rows; this proves the parser never emits
// more than that estimate, streams the file (the distinct traffic groups far exceed the cap), and that
// the cap never cuts the VPN log-ins or the brute-force hit an investigator needs. Synthetic lines.
const DEV = 'devname="FGT-EDGE-01" devid="FG100FTK00000001" vd="root"';
const stamp = (i: number) => {
  const d = new Date(Date.UTC(2026, 10, 30, 0, 0, 0) + i * 500);
  return `date=${d.toISOString().slice(0, 10)} time=${d.toISOString().slice(11, 19)} ${DEV} eventtime=${d.getTime()}000000 tz="+0000"`;
};
const traffic = (i: number) =>
  `${stamp(i)} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.20.${(i >> 8) & 255}.${i & 255} srcport=${1024 + (i % 60000)} srcintf="port2" dstip=203.0.113.${i % 250} dstport=${[443, 80, 53, 8443][i % 4]} dstintf="wan1" sessionid=${i} proto=6 action="close" policyid=12 service="HTTPS" sentbyte=${i % 9000} rcvdbyte=${i % 70000}`;
const vpn = (i: number, action: string, logid: string, user: string, ip: string) =>
  `${stamp(i)} logid="${logid}" type="event" subtype="vpn" level="alert" logdesc="SSL VPN" action="${action}" tunneltype="ssl-web" remip=${ip} user="${user}" reason="x"`;

describe("FortiGate 100k-line import (#3237)", () => {
  it("stays within the memory guard's estimate and keeps every log-in through the cap", async () => {
    const lines: string[] = [];
    for (let i = 0; i < 100_000; i++) lines.push(traffic(i));
    // a brute-force burst then success in the middle of the file, and two ordinary log-ins
    for (let k = 0; k < 6; k++)
      lines.splice(50_000 + k, 0, vpn(50_000 + k, "ssl-login-fail", "0101039426", "alice", "198.51.100.7"));
    lines.splice(50_010, 0, vpn(50_010, "tunnel-up", "0101039947", "alice", "198.51.100.7"));
    lines.push(vpn(99_998, "tunnel-up", "0101039947", "bob", "192.0.2.77"));
    lines.push(vpn(99_999, "ssl-login-fail", "0101039426", "carol", "203.0.113.200"));
    const text = lines.join("\n");

    const r = await parseFortigateLogProgress(text);
    expect(r.total).toBe(lines.length);
    expect(r.groups).toBeGreaterThan(maxEventsDefault()); // the cap really bit
    const estimate = estimateIncomingEvents(maxEventsDefault(), { incomingBytes: Buffer.byteLength(text) });
    expect(r.events.length).toBeLessThanOrEqual(estimate);

    const hit = r.events.find((e) => e.severity === "Medium");
    expect(hit?.description).toMatch(/alice/);
    expect(hit?.description).toMatch(/after 6 failed attempts/);
    for (const who of ["bob", "carol"])
      expect(r.events.some((e) => e.description.includes(`login for ${who}`))).toBe(true);
    expect(r.events.find((e) => e.description.includes("Failed login for alice"))?.count).toBe(6);
  }, 60_000);
});
