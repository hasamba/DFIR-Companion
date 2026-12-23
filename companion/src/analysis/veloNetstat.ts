// A Velociraptor netstat row → one connection event with structured addresses (#4079). Lifted out of
// velociraptorImport.ts (a ledgered oversized file), which still collects the row's IOCs and hashes.

import { addIoc, cleanIp, firstStr, getCI, str, type MappedEvent, type SiemIoc } from "./siemImport.js";
import type { Severity } from "./stateTypes.js";
import { netstatAggKey } from "./veloAggKeys.js";
import { pickTime } from "./veloRowTime.js";
import { capWithHostSuffix } from "./velociraptorTitle.js";

type Row = Record<string, unknown>;

// The first non-empty column, trying each name as a LITERAL key first: a VQL column can itself be
// named "Laddr.IP", which a dotted-path lookup would miss. The path lookup covers a nested Laddr.
function column(row: Row, names: string[]): string {
  for (const name of names) {
    const value = str(getCI(row, name)).trim();
    if (value) return value;
  }
  return firstStr(row, names);
}

export function mapNetstat(
  row: Row,
  host: string,
  sink: Map<string, SiemIoc>,
  { sha256, md5 }: { sha256?: string; md5?: string },
): MappedEvent {
  // Column names: NetstatEnriched / MacOS, then Windows.Network.Netstat, then Linux.Network.Netstat.
  const laddr = column(row, ["Laddr", "Laddr.IP", "LocalAddr"]);
  const lport = column(row, ["Lport", "Laddr.Port", "LocalPort"]);
  const raddr = column(row, ["Raddr", "Raddr.IP", "RemoteAddr"]);
  const rport = column(row, ["Rport", "Raddr.Port", "RemotePort"]);
  const status = column(row, ["Status", "State"]);
  const proto = firstStr(row, ["Type", "Proto", "Family"]);
  const name = str(getCI(row, "Name")).trim();
  const pid = str(getCI(row, "Pid")).trim();
  const path = firstStr(row, ["Path", "Exe"]);

  // Remote IP as IOC for non-zero, non-loopback addresses
  const rAddrIsReal =
    raddr && raddr !== "0.0.0.0" && raddr !== "::" && raddr !== "::1" && raddr !== "127.0.0.1";
  if (rAddrIsReal) addIoc(sink, "ip", raddr);
  if (name) addIoc(sink, "process", name);

  // ESTABLISHED connections to non-RFC-1918 remote IPs are Low (worth reviewing)
  const isExternal = rAddrIsReal && !/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(raddr);
  const severity: Severity = status === "ESTABLISHED" && isExternal ? "Low" : "Info";

  // "svchost.exe (pid 896) - TCP - LISTEN - 0.0.0.0:135 → 0.0.0.0"
  const src = lport ? `${laddr}:${lport}` : laddr;
  const dst = rport && rport !== "0" ? `${raddr}:${rport}` : raddr;
  let description = `${name || "process"}${pid ? ` (pid ${pid})` : ""}`;
  if (proto) description += ` - ${proto}`;
  if (status) description += ` - ${status}`;
  description += ` - ${src} → ${dst}`;
  description = capWithHostSuffix(description, host, 600);

  // Local = source, remote = destination, as the memory importer's netscan rows have it.
  const srcIp = cleanIp(laddr);
  const dstIp = cleanIp(raddr);
  const port = Number(rport);

  return {
    timestamp: pickTime(row),
    description,
    severity,
    mitre: [],
    aggKey: netstatAggKey(host, name, status, lport, raddr, rport),
    sources: ["Velociraptor"],
    ...(sha256 ? { sha256 } : {}),
    ...(md5 && !sha256 ? { md5 } : {}),
    ...(path ? { path } : {}),
    ...(host ? { asset: host } : {}),
    ...(name ? { processName: name } : {}),
    ...(srcIp ? { srcIp } : {}),
    ...(dstIp ? { dstIp } : {}),
    ...(dstIp && port > 0 ? { port } : {}),
  };
}
