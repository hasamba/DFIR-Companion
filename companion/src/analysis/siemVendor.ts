// The vendor or tool behind a generic SIEM record, from its source, provider and index fields.

import { firstStr } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

// Detect the vendor/tool behind a generic record from its source/provider/index fields.
export function detectVendor(rec: Row): string | undefined {
  const blob = firstStr(rec, [
    "vendor",
    "product",
    "source_name",
    "provider",
    "provider_guid",
    "_index",
    "agent.type",
    "observer.vendor",
    "tags",
  ]);
  if (/sentinel.?one/i.test(blob)) return "SentinelOne";
  if (/crowdstrike|falcon/i.test(blob)) return "CrowdStrike Falcon";
  if (/defender|mde/i.test(blob)) return "Microsoft Defender";
  if (/carbon.?black/i.test(blob)) return "Carbon Black";
  if (/cortex|palo.?alto/i.test(blob)) return "Cortex XDR";
  if (/splunk/i.test(blob)) return "Splunk";
  if (/elastic|kibana|winlogbeat|filebeat|beats/i.test(blob)) return "Elastic";
  if (/qradar/i.test(blob)) return "QRadar";
  if (/wazuh/i.test(blob)) return "Wazuh";
  return undefined;
}
