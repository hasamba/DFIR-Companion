// Samples for the cloud formats. Each record is cut from the shape the importer's own test or test
// helper uses (named above it), with invented values. importSamples.ts holds the rule.
import { array, csv, iso, ndjson, sample, secs, user, type ImportSample, uid } from "./importSampleKit.js";

const SUB = "00000000-1111-2222-3333-444444444444";

export const CLOUD_SAMPLES: readonly ImportSample[] = [
  // tests/helpers/graphActivityFixtures.ts (mgal)
  sample(
    "graph",
    "MicrosoftGraphActivityLogs.jsonl",
    ndjson((r) => ({
      TenantId: "00000000-0000-4000-8000-0000000000ff",
      TimeGenerated: iso(r),
      Location: "West Europe",
      RequestId: `00000000-0000-4000-9000-${String(uid(r)).padStart(12, "0")}`,
      ApiVersion: "v1.0",
      RequestMethod: "GET",
      ResponseStatusCode: 200,
      AadTenantId: "00000000-0000-4000-8000-0000000000aa",
      IPAddress: r.addr,
      UserAgent: "",
      RequestUri: "https://graph.microsoft.com/v1.0/me/messages",
      ResponseSizeBytes: 512,
      AppId: "00000000-0000-4000-8000-0000000000a1",
      UserId: r.user ?? "00000000-0000-4000-8000-000000000001",
      ServicePrincipalId: "",
      Scopes: "User.Read Mail.Read",
      Type: "MicrosoftGraphActivityLogs",
    })),
    { hasHost: false, carries: ["user"] },
  ),
  // tests/analysis/azureFlowLogImport.test.ts: one record, one tuple per row
  sample(
    "azureflowlog",
    "PT1H.json",
    (rows) =>
      JSON.stringify({
        records: rows.map((r) => ({
          time: iso(r),
          flowLogVersion: 4,
          flowLogGUID: "66aa66aa-bb77-cc88-dd99-00ee00ee00ee",
          macAddress: "112233445566",
          category: "FlowLogFlowEvent",
          flowLogResourceID: `/SUBSCRIPTIONS/${SUB}/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.NETWORK/NETWORKWATCHERS/NW/FLOWLOGS/VNET`,
          targetResourceID: `/subscriptions/${SUB}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet`,
          operationName: "FlowLogFlowEvent",
          flowRecords: {
            flows: [
              {
                aclID: "00aa00aa-bb11-cc22-dd33-44ee44ee44ee",
                flowGroups: [
                  {
                    rule: "deny-in",
                    flowTuples: [`${secs(r) * 1000},192.0.2.200,${r.addr},23956,443,6,O,D,NX,0,0,0,0`],
                  },
                ],
              },
            ],
          },
        })),
      }),
    { hasHost: false, form: "json" },
  ),
  // tests/helpers/azureTrafficFixtures.ts (netRow)
  sample(
    "azuretraffic",
    "NTANetAnalytics.jsonl",
    ndjson((r) => ({
      TenantId: "00000000-0000-0000-0000-000000000000",
      TimeGenerated: iso(r),
      SubType: "FlowLog",
      FaSchemaVersion: "3",
      FlowIntervalStartTime: iso(r),
      FlowIntervalEndTime: iso(r),
      FlowType: "IntraVNet",
      FlowStartTime: iso(r),
      FlowEndTime: iso(r),
      SrcIp: "192.0.2.200",
      DestIp: r.addr,
      SrcPublicIps: "",
      DestPublicIps: "",
      DestPort: 445,
      L4Protocol: "TCP",
      FlowDirection: "Outbound",
      FlowStatus: "Denied",
      MacAddress: "00-11-22-33-44-55",
      TargetResourceId: `${SUB}/rg-lab-net/vnet-lab`,
      SrcSubscription: SUB,
      DestSubscription: SUB,
      SrcVm: `rg-lab/${r.host}`,
      DestVm: "rg-lab/vm-file1",
      AclRule: "deny-vnet-out",
      AllowedOutFlows: 0,
      DeniedOutFlows: 1,
      BytesSrcToDest: 1000,
      BytesDestToSrc: 500,
      Type: "NTANetAnalytics",
    })),
  ),
  // tests/analysis/gcpFlowLogImport.test.ts
  sample(
    "gcpflowlog",
    "vpc_flows.json",
    array((r) => ({
      insertId: `flow-${uid(r)}`,
      logName: "projects/test/logs/compute.googleapis.com%2Fvpc_flows",
      resource: {
        type: "gce_subnetwork",
        labels: { project_id: "test", subnetwork_name: "default", location: "us-central1" },
      },
      timestamp: iso(r),
      receiveTimestamp: iso(r),
      jsonPayload: {
        connection: { src_ip: "192.0.2.200", dest_ip: r.addr, src_port: 51234, dest_port: 443, protocol: 6 },
        reporter: "SRC",
        bytes_sent: "8420",
        packets_sent: "12",
        start_time: iso(r),
        end_time: iso(r),
        src_instance: { project_id: "test", zone: "us-central1-a", vm_name: r.host },
      },
    })),
  ),
  // tests/analysis/azureStorageLogImport.test.ts
  sample(
    "azurestoragelog",
    "StorageBlobLogs.jsonl",
    ndjson((r) => ({
      time: iso(r),
      resourceId:
        "/subscriptions/abc/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1/blobServices/default",
      category: "StorageRead",
      operationName: "GetBlob",
      statusCode: 200,
      callerIpAddress: `${r.addr}:44123`,
      uri: "https://acct1.blob.core.windows.net/cont1/obj1.png",
      identity: {
        type: "OAuth",
        tokenHash: "test-fake-token-hash-not-a-real-fingerprint",
        requester: { upn: `${user(r)}@example.com`, objectId: "obj-1", tenantId: "ten-1" },
        authorization: [{ result: "Granted" }],
      },
      properties: { accountName: "acct1" },
    })),
    { hasHost: false, carries: ["user"] },
  ),
  // tests/helpers/appGatewayFixtures.ts (wafRow)
  sample(
    "azureappgateway",
    "AGWFirewallLogs.jsonl",
    ndjson((r) => ({
      TenantId: "00000000-0000-0000-0000-00000000aaaa",
      TimeGenerated: iso(r),
      OperationName: "ApplicationGatewayFirewall",
      InstanceId: "appgw_0",
      ClientIp: r.addr,
      RequestUri: "/index.aspx",
      RuleSetType: "Microsoft_DefaultRuleSet",
      RuleSetVersion: "2.1",
      RuleId: "942100",
      Message: "SQL Injection Attack Detected via libinjection",
      Action: "Blocked",
      DetailedMessage: "Matched Data: 1' or '1'='1 found within ARGS:id",
      Hostname: "app.example.com",
      TransactionId: uid(r).toString(16).padStart(32, "0"),
      Type: "AGWFirewallLogs",
      _ResourceId: "/subscriptions/s/resourcegroups/rg/providers/microsoft.network/applicationgateways/agw",
    })),
    { hasHost: false },
  ),
  // tests/analysis/cloudSnapshot.test.ts (InboxRules.csv)
  sample(
    "cloudsnapshot",
    "20260514-120000-InboxRules.csv",
    csv(
      "UserName,RuleName,Enabled,RuleIdentity,MoveToFolder,RedirectTo,ForwardTo,DeleteMessage,WhenChanged",
      (r) => [
        `${user(r)}@example.com`,
        "r1",
        "True",
        String(uid(r)),
        "",
        "",
        `drop-${r.addr}@example.net`,
        "True",
        iso(r),
      ],
    ),
    { hasHost: false, carries: ["user"], form: "csv" },
  ),
];
