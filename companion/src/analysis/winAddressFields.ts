// Which EventData fields hold a Windows record's source and destination network address, per event
// ID. The importer reads the address from the first key that has a value and cites the same keys
// (as `EventData.<key>`) in rawFieldMap, so the read and the citation can never disagree (#1213).
//
// - 5156 (WFP connection allowed) spells them SourceAddress / DestAddress (#1211).
// - 4648 (explicit-credential logon) is recorded on the SOURCE host; its IpAddress is the address
//   of the TARGET server it named, so it is a destination, never an edge-observed source (#3096).
// - Every other record (4624/4625 logons, Sysmon 3, …) carries the remote client in IpAddress /
//   SourceIp and the peer in DestinationIp.
// - 4648 also names the server the credentials were used against in TargetServerName — the
//   destination HOST (#3091). No other record carries a destination host name here.

import { shortHostKey } from "./hostShortKey.js";

export interface WinAddressKeys {
  source: readonly string[];
  destination: readonly string[];
  destinationHost: readonly string[];
  port: string;
}

const WFP_5156: WinAddressKeys = {
  source: ["SourceAddress"],
  destination: ["DestAddress"],
  destinationHost: [],
  port: "DestPort",
};
const EXPLICIT_CRED_4648: WinAddressKeys = {
  source: [],
  destination: ["IpAddress", "DestinationIp"],
  destinationHost: ["TargetServerName"],
  port: "DestinationPort",
};
const DEFAULT_KEYS: WinAddressKeys = {
  source: ["IpAddress", "SourceIp"],
  destination: ["DestinationIp"],
  destinationHost: [],
  port: "DestinationPort",
};

/** The EventData address keys for a Windows record with this event ID. */
export function windowsAddressKeys(eid: number): WinAddressKeys {
  if (eid === 5156) return WFP_5156;
  if (eid === 4648) return EXPLICIT_CRED_4648;
  return DEFAULT_KEYS;
}

/** The rawFieldMap citation names for a list of EventData keys. */
export function eventDataFields(keys: readonly string[]): string[] {
  return keys.map((k) => `EventData.${k}`);
}

const NON_HOST_NAMES = new Set(["", "-", "*", "localhost", "localhost.localdomain"]);
const IP_LITERAL = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.%]*)$/i;

// Same machine: exact name, or the short name when one side is a bare short name — so
// "srv.east.example" and "srv.west.example" stay two machines.
function sameMachine(a: string, b: string): boolean {
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  if (x === y) return true;
  if (x.includes(".") && y.includes(".")) return false;
  return shortHostKey(x) === shortHostKey(y); // an address is kept whole (#3317)
}

/**
 * The destination host a record names (a 4648's TargetServerName), or undefined. Placeholders,
 * loopback names, IP literals (the address already sits in destination.address) and the recording
 * host itself (boot-time 4648s to localhost / self) are not a destination host.
 */
export function windowsDestinationHost(
  keys: WinAddressKeys,
  read: (key: string) => string,
  selfHost: string,
): string | undefined {
  const raw = keys.destinationHost.map((k) => read(k).trim()).find((v) => v) ?? "";
  // A UNC prefix (\\host) or an SPN-style service prefix and port (cifs/host:445) is not the name.
  const name = raw
    .replace(/^\\+/, "")
    .replace(/^[a-z][\w-]*\//i, "")
    .replace(/:\d+$/, "")
    .trim();
  if (NON_HOST_NAMES.has(name.toLowerCase()) || IP_LITERAL.test(name)) return undefined;
  if (selfHost.trim() && sameMachine(name, selfHost.trim())) return undefined;
  return name;
}

/** A source address with its #1265 trust stamp. The importer builds it, at its own audited write site. */
export interface WinStampedSource {
  address: string;
  provenance: "edge-observed";
}

export interface WinNetworkParts {
  sourceIp?: string;
  /** The stamped source the block carries; `sourceIp` alone only drives the rawFieldMap citation. */
  source?: WinStampedSource;
  destinationIp?: string;
  destinationHost?: string;
  destinationPort?: number;
  protocol?: string;
}

const validPort = (p: number | undefined): p is number => Number.isInteger(p) && (p as number) > 0;

/** The canonical `network` block of a Windows record, or {} when it states no network fact. */
export function windowsNetworkBlock(p: WinNetworkParts): {
  network?: {
    source?: WinStampedSource;
    destination?: { address?: string; hostname?: string; port?: number };
    protocol?: string;
  };
} {
  const port = validPort(p.destinationPort) ? p.destinationPort : undefined;
  const hasDestination = !!p.destinationIp || !!p.destinationHost || port !== undefined;
  if (!p.source && !hasDestination) return {};
  return {
    network: {
      ...(p.source ? { source: p.source } : {}),
      ...(hasDestination
        ? {
            destination: {
              ...(p.destinationIp ? { address: p.destinationIp } : {}),
              ...(p.destinationHost ? { hostname: p.destinationHost } : {}),
              ...(port !== undefined ? { port } : {}),
            },
          }
        : {}),
      ...(p.protocol ? { protocol: p.protocol } : {}),
    },
  };
}

/** The rawFieldMap citations for the network facts a Windows record stated. */
export function windowsNetworkProvenance(keys: WinAddressKeys, p: WinNetworkParts): Record<string, string[]> {
  return {
    ...(p.sourceIp ? { "network.source.address": eventDataFields(keys.source) } : {}),
    ...(p.destinationIp ? { "network.destination.address": eventDataFields(keys.destination) } : {}),
    ...(p.destinationHost ? { "network.destination.hostname": eventDataFields(keys.destinationHost) } : {}),
  };
}

const LOOPBACK_SOURCE = /^(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1|::ffff:127\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i;

/**
 * A Windows record's source address for the canonical event. `clean` is the IOC address filter; a
 * loopback source it drops is still kept here, as a fact about the connection (#3091: a logon from
 * loopback is a local logon, and the lateral-path rule must see that). It never becomes an IOC.
 */
export function windowsSourceAddress(raw: string, clean: (v: string) => string): string {
  const v = raw.trim();
  const kept = clean(v);
  if (kept) return kept;
  if (!LOOPBACK_SOURCE.test(v)) return "";
  return v.toLowerCase().startsWith("::ffff:") ? v.slice(7) : v.toLowerCase();
}
