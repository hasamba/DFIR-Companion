// Per-host volume state for the "Data leaving the network" panel (#3235). The rule this file exists
// for: a host the case holds but has no byte telemetry for is "volume unknown", in words — never a
// 0 B that a reader would take as "nothing left".

import { isIP } from "node:net";
import type { HostVolume, LegacyByteRow, UndirectedRow } from "./dataLeavingTypes.js";

export const NO_TELEMETRY_NOTE = "volume unknown, no byte telemetry imported";

/**
 * One key per spelling, case-insensitive. The full name, never its first label: web.lab.example and
 * web.corp.example are two machines, and folding them would put one host's bytes on the other.
 */
export function hostKey(name: string): string {
  return name.trim().toLowerCase();
}

export interface HostVolumeInput {
  hosts: readonly string[];
  pairs: readonly { host: string; destination: string; bytes: number }[];
  undirected: readonly UndirectedRow[];
  internalHosts: ReadonlySet<string>;
  legacy: readonly LegacyByteRow[];
  unmatchedAddresses: number;
}

function noTelemetryNote(unmatched: number): string {
  if (!unmatched) return NO_TELEMETRY_NOTE;
  return (
    `volume unknown, no byte telemetry under this host name; ${unmatched} internal address(es) with ` +
    "outbound bytes are not matched to a host name and may include this host"
  );
}

export function hostVolumes(input: HostVolumeInput): HostVolume[] {
  const names = new Map<string, string>();
  const add = (h: string | undefined): void => {
    if (h && !isIP(h.trim()) && !names.has(hostKey(h))) names.set(hostKey(h), h);
  };
  input.hosts.forEach(add);
  input.pairs.forEach((p) => add(p.host));
  input.undirected.forEach((u) => (u.hostBasis === "name" ? add(u.host) : undefined));
  input.internalHosts.forEach(add);

  const outBytes = new Map<string, { bytes: number; destinations: number }>();
  for (const p of input.pairs) {
    const k = hostKey(p.host);
    const cur = outBytes.get(k) ?? { bytes: 0, destinations: 0 };
    outBytes.set(k, { bytes: cur.bytes + p.bytes, destinations: cur.destinations + 1 });
  }
  const undirected = new Set(
    input.undirected.filter((u) => u.hostBasis === "name").map((u) => hostKey(u.host)),
  );
  const internal = new Set([...input.internalHosts].map(hostKey));
  const legacy = new Set(input.legacy.filter((l) => l.asset).map((l) => hostKey(l.asset!)));

  return [...names]
    .map(([k, host]): HostVolume => {
      const out = outBytes.get(k);
      if (out)
        return {
          host,
          state: "outbound",
          bytesOut: out.bytes,
          note: `to ${out.destinations} external destination(s)`,
        };
      if (undirected.has(k))
        return {
          host,
          state: "undirected",
          note: "volume recorded with no destination (SRUM or a tool's run summary)",
        };
      if (internal.has(k))
        return {
          host,
          state: "internal-only",
          note: "byte telemetry present; every destination it names is internal",
        };
      if (legacy.has(k))
        return {
          host,
          state: "legacy",
          note: "volume unknown, its byte rows were imported before byte counting was added",
        };
      return { host, state: "none", note: noTelemetryNote(input.unmatchedAddresses) };
    })
    .sort((a, b) => (b.bytesOut ?? -1) - (a.bytesOut ?? -1) || a.host.localeCompare(b.host));
}
