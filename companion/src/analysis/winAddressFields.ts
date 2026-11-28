// Which EventData fields hold a Windows record's source and destination network address, per event
// ID. The importer reads the address from the first key that has a value and cites the same keys
// (as `EventData.<key>`) in rawFieldMap, so the read and the citation can never disagree (#1213).
//
// - 5156 (WFP connection allowed) spells them SourceAddress / DestAddress (#1211).
// - 4648 (explicit-credential logon) is recorded on the SOURCE host; its IpAddress is the address
//   of the TARGET server it named, so it is a destination, never an edge-observed source (#3096).
// - Every other record (4624/4625 logons, Sysmon 3, …) carries the remote client in IpAddress /
//   SourceIp and the peer in DestinationIp.

export interface WinAddressKeys {
  source: readonly string[];
  destination: readonly string[];
  port: string;
}

const WFP_5156: WinAddressKeys = {
  source: ["SourceAddress"],
  destination: ["DestAddress"],
  port: "DestPort",
};
const EXPLICIT_CRED_4648: WinAddressKeys = {
  source: [],
  destination: ["IpAddress", "DestinationIp"],
  port: "DestinationPort",
};
const DEFAULT_KEYS: WinAddressKeys = {
  source: ["IpAddress", "SourceIp"],
  destination: ["DestinationIp"],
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
