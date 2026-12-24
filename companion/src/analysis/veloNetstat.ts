// A Velociraptor netstat row → one connection event with structured addresses (#4079). Lifted out of
// velociraptorImport.ts (a ledgered oversized file), which still collects the row's IOCs and hashes.

import { isInternalIp, isInternalIpv6 } from "./anonymize.js";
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
  // Column names: NetstatEnriched / MacOS, then Windows.Network.Netstat, then Linux.Network.Netstat,
  // flat and then the older nested {IP, Port} objects (#4099).
  const laddr = column(row, ["Laddr", "Laddr.IP", "LocalAddr", "LocalAddr.IP"]);
  const lport = column(row, ["Lport", "Laddr.Port", "LocalPort", "LocalAddr.Port"]);
  const raddr = column(row, ["Raddr", "Raddr.IP", "RemoteAddr", "RemoteAddr.IP"]);
  const rport = column(row, ["Rport", "Raddr.Port", "RemotePort", "RemoteAddr.Port"]);
  const status = column(row, ["Status", "State"]);
  const proto = firstStr(row, ["Type", "Proto", "Family"]);
  // Linux.Network.Netstat nests {Pid, Command} under ProcessInfo; the Linux enriched and MacOS
  // artifacts nest the process under ProcInfo and keep Pid at the top level (#4097).
  const name = column(row, ["Name", "ProcInfo.Name", "ProcessInfo.Command"]);
  const pid = column(row, ["Pid", "ProcessInfo.Pid"]);
  const path = firstStr(row, ["Path", "Exe"]);

  // Remote IP as IOC for non-zero, non-loopback addresses
  const rAddrIsReal =
    raddr && raddr !== "0.0.0.0" && raddr !== "::" && raddr !== "::1" && raddr !== "127.0.0.1";
  if (rAddrIsReal) addIoc(sink, "ip", raddr);
  if (name) addIoc(sink, "process", name);

  // Local = source, remote = destination, as the memory importer's netscan rows have it.
  const srcIp = cleanIp(laddr);
  const dstIp = cleanIp(raddr);
  const port = Number(rport);

  // An established connection to an outside peer is Low (worth reviewing). The stock artifacts write
  // ESTAB, Established or ESTABLISHED (#4089). cleanIp has already dropped loopback and unwrapped
  // ::ffff:, so what is left to rule out is the internal ranges of either family.
  const established = /^estab(lished)?$/i.test(status);
  const isExternal = !!dstIp && !isInternalIp(dstIp) && !isInternalIpv6(dstIp);
  const severity: Severity = established && isExternal ? "Low" : "Info";

  // "svchost.exe (pid 896) - TCP - LISTEN - 0.0.0.0:135 → 0.0.0.0"
  const src = lport ? `${laddr}:${lport}` : laddr;
  const dst = rport && rport !== "0" ? `${raddr}:${rport}` : raddr;
  let description = `${name || "process"}${pid ? ` (pid ${pid})` : ""}`;
  if (proto) description += ` - ${proto}`;
  if (status) description += ` - ${status}`;
  description += ` - ${src} → ${dst}`;
  description = capWithHostSuffix(description, host, 600);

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
