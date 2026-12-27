// Cloud-provider JSON signatures, moved out of importDetect.ts (#1294) when that file reached the
// 800-line cap. Order is load-bearing only in the sense that a flow-log record must be claimed
// BEFORE the activity/audit catch-alls: an Azure flow record carries `operationName` (but never
// `caller`/`resourceId`/`correlationId`), and a GCP flow entry carries `logName` (but never
// `protoPayload` or a `cloudaudit` log name) — so today neither catch-all would claim them, and
// tests pin that the reverse never happens either (a flow predicate never claims an activity,
// audit or storage fixture).

import { getCI, isObject, str } from "./siemImport.js";
import { isAzureStorageLog } from "./azureStorageLogImport.js";
import { isAppGatewayRecord } from "./appGatewayRecord.js";
import { isAzureFlowLogUpload } from "./azureFlowLogImport.js";
import { isAzureTrafficAnalytics } from "./azureTrafficDetect.js";
import { isGcpFlowLogEntry } from "./gcpFlowLogImport.js";
import { isGcpLogEntry } from "./gcpLogShape.js";
import { isLogAnalyticsEntra } from "./cloudExportDetect.js";
import { isAzureDiagnosticEntra } from "./azureDiagnosticRecord.js";
import { isGuardDutyUpload } from "./guardDutyRecord.js";
import { looksLikeAzureDns } from "./azureDnsRecord.js";
import { isGraphActivityRecord } from "./graphActivityRecord.js";
import { isServicePrincipalSignIn } from "./entraAuditImport.js";

type Row = Record<string, unknown>;

export type CloudJsonKind =
  | "azureflowlog"
  | "azuretraffic"
  | "gcpflowlog"
  | "aws"
  | "cloud"
  | "azurestoragelog"
  | "azureappgateway"
  | "m365"
  | "guardduty"
  | "azuredns"
  | "graph";

export function isAws(s: Row): boolean {
  return !!getCI(s, "eventName") && !!getCI(s, "eventSource");
}
export function isGcp(s: Row): boolean {
  return !!getCI(s, "protoPayload") || /cloudaudit/i.test(str(getCI(s, "logName"))) || isGcpLogEntry(s);
}
export function isAzure(s: Row): boolean {
  return (
    (!!getCI(s, "operationName") || !!getCI(s, "OperationNameValue") || !!getCI(s, "OperationName")) &&
    (!!getCI(s, "caller") ||
      !!getCI(s, "Caller") ||
      !!getCI(s, "resourceId") ||
      !!getCI(s, "ResourceId") ||
      !!getCI(s, "correlationId"))
  );
}

// Graph writes `createdDateTime` as an ISO-8601 string; anything else is not a Graph sign-in.
function isGraphTimestamp(v: unknown): boolean {
  return typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v.trim()) && !Number.isNaN(Date.parse(v));
}

/**
 * A Graph `/auditLogs/signIns` row for a service principal or managed identity (#3690): the m365
 * importer's own workload predicate (empty user, a service principal), so detection and the
 * importer's classification never disagree — plus Graph's own timestamp and a sign-in outcome or
 * client app id. The timestamp guard keeps Defender `AADSpnSignInEventsBeta` rows (`Timestamp`,
 * no `createdDateTime`) on their current route.
 */
export function isGraphWorkloadSignIn(s: Row): boolean {
  return (
    isServicePrincipalSignIn(s) &&
    isGraphTimestamp(getCI(s, "createdDateTime")) &&
    (isObject(getCI(s, "status")) || !!str(getCI(s, "appId")).trim())
  );
}

export function detectCloudJson(root: unknown, sample: Row): CloudJsonKind | null {
  // A GuardDuty findings export (#2361) — its own signature (finding type + GuardDuty service/ARN,
  // never Security Hub ASFF), first: a finding has no field any later check reads.
  if (isGuardDutyUpload(root, sample)) return "guardduty";
  // Azure DNS query logs (#3691): ASimDnsActivityLogs / DNSQueryLogs, by Log Analytics `Type` or their
  // own columns; before the Azure activity catch-all (a DNSQueryLogs row carries OperationName).
  if (looksLikeAzureDns(sample)) return "azuredns";
  // A Microsoft Graph request row (#3689) — MicrosoftGraphActivityLogs or Defender XDR's
  // GraphAPIAuditEvents. Before every later cloud check and before importDetect's Defender advanced-
  // hunting signature: Graph rows carry no field those read, but the order is pinned by tests.
  if (isGraphActivityRecord(sample)) return "graph";
  if (isAzureTrafficAnalytics(sample)) return "azuretraffic"; // #3693: NTANetAnalytics / NTAIpDetails / NTATopologyDetails
  if (isAzureFlowLogUpload(root, sample)) return "azureflowlog";
  if (isGcpFlowLogEntry(sample)) return "gcpflowlog";
  if (isAws(sample)) return "aws";
  if (isGcp(sample)) return "cloud";
  if (isAzureStorageLog(sample)) return "azurestoragelog";
  // An App Gateway access/WAF row (#3692): a legacy AzureDiagnostics one carries OperationName +
  // ResourceId, which isAzure below would claim as Activity.
  if (isAppGatewayRecord(sample)) return "azureappgateway";
  // A Log Analytics sign-in/audit row also carries OperationName + ResourceId (#2302).
  if (isLogAnalyticsEntra(sample)) return "m365";
  // So does an Entra record exported by diagnostic settings (PT1H.json), with the Graph record under `properties` (#2304).
  if (isAzureDiagnosticEntra(sample)) return "m365";
  // A Graph sign-in for a workload identity has no user, so the user sign-in signature misses it.
  if (isGraphWorkloadSignIn(sample)) return "m365";
  if (isAzure(sample)) return "cloud";
  return null;
}
