// Synthetic Azure traffic analytics rows (#3693), in the shapes a Log Analytics export writes: the field
// names, the empty-string defaults and the public-IP list format of the real tables. Every value is made
// up — private ranges, RFC 5737 documentation addresses, invented VM names and a zero subscription.

type Row = Record<string, unknown>;

export const SUB = "00000000-1111-2222-3333-444444444444";

export function netRow(over: Row = {}): Row {
  return {
    TenantId: "00000000-0000-0000-0000-000000000000",
    TimeGenerated: "2026-01-10T02:31:58.400Z",
    SubType: "FlowLog",
    FaSchemaVersion: "3",
    FlowIntervalStartTime: "2026-01-10T02:00:00Z",
    FlowIntervalEndTime: "2026-01-10T02:30:00Z",
    FlowType: "IntraVNet",
    FlowStartTime: "2026-01-10T02:10:00.000Z",
    FlowEndTime: "2026-01-10T02:20:00.000Z",
    SrcIp: "10.20.1.5",
    DestIp: "10.20.2.7",
    SrcPublicIps: "",
    DestPublicIps: "",
    DestPort: 445,
    L4Protocol: "TCP",
    FlowDirection: "Outbound",
    FlowStatus: "Allowed",
    MacAddress: "00-11-22-33-44-55",
    TargetResourceId: `${SUB}/rg-lab-net/vnet-lab`,
    SrcSubscription: SUB,
    DestSubscription: SUB,
    SrcVm: "rg-lab/vm-web1",
    DestVm: "rg-lab/vm-file1",
    AclRule: "allow-vnet-out",
    Country: "",
    AllowedInFlows: 0,
    DeniedInFlows: 0,
    AllowedOutFlows: 1,
    DeniedOutFlows: 0,
    PacketsSrcToDest: 10,
    PacketsDestToSrc: 8,
    BytesSrcToDest: 1000,
    BytesDestToSrc: 500,
    Type: "NTANetAnalytics",
    ...over,
  };
}

/** One `*PublicIps` list entry: ip|started|ended|pktsSrcToDest|pktsDestToSrc|bytesSrcToDest|bytesDestToSrc. */
export const pub = (ip: string, up: number, down: number): string => `${ip}|1|1|10|10|${up}|${down}`;

/** A workload sending to public peers listed in DestPublicIps (the AzurePublic / ExternalPublic shape). */
export function egressRow(entries: string[], over: Row = {}): Row {
  return netRow({
    FlowType: "ExternalPublic",
    DestIp: "",
    DestVm: "",
    DestSubscription: "",
    DestPublicIps: entries.join(" "),
    DestPort: 443,
    AclRule: "allow-web-out",
    BytesSrcToDest: 0,
    BytesDestToSrc: 0,
    ...over,
  });
}

export function ipRow(over: Row = {}): Row {
  return {
    TenantId: "00000000-0000-0000-0000-000000000000",
    TimeGenerated: "2026-01-10T02:31:54.250Z",
    SubType: "FlowLog",
    FaSchemaVersion: "3",
    FlowIntervalStartTime: "2026-01-10T02:00:00Z",
    FlowIntervalEndTime: "2026-01-10T02:30:00Z",
    FlowType: "ExternalPublic",
    Ip: "198.51.100.20",
    PublicIpDetails: "example hosting llc",
    ThreatType: "",
    DnsDomain: "",
    ThreatDescription: "",
    Location: "zz",
    Url: "",
    Port: null,
    Type: "NTAIpDetails",
    ...over,
  };
}

export function topologyRow(over: Row = {}): Row {
  return {
    TimeGenerated: "2026-01-10T02:11:24.385Z",
    SubType: "Topology",
    TopologyVersion: "10-01-2026-02-11-20_1",
    SchemaVersion: "1",
    Name: "rg-lab-net/nsg-lab/deny-all-in",
    AzureResourceType: "NetworkSecurityGroupRule",
    Subscription: SUB,
    Type: "NTATopologyDetails",
    ...over,
  };
}

export const jsonl = (rows: Row[]): string => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";
