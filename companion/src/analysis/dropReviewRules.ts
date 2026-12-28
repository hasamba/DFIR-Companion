/**
 * How a record names its own log type (#4334): the table, dataset, channel or log name it carries. Taken from
 * the vendors' public format documentation. The first rule that matches decides, so a narrow rule stands
 * before the wide one. Pure data.
 */
import type { ImportKind } from "./importDetect.js";
import type { DropTypeId } from "./dropReviewTypes.js";

type Rule = readonly [RegExp, DropTypeId];

/** Azure Monitor, Sentinel and Defender hunting table names (`Type`, `TableName`, or the file's name). */
export const TABLE_RULES: readonly Rule[] = [
  [/^(SecurityAlert|SecurityIncident|AlertInfo|AlertEvidence|AWSGuardDuty)$/i, "alerts"],
  [/^(MicrosoftGraphActivityLogs|GraphAPIAuditEvents)$/i, "graph"],
  [/^(AAD\w*SignIn\w*|SigninLogs|ADFSSignInLogs|EntraIdS\w*SignIn\w*|EntraIdSignInEvents)$/i, "signins"],
  [/^(AuditLogs|AADProvisioningLogs|AAD\w*Risk\w*|Identity(Logon|Directory|Query)Events)$/i, "signins"],
  [/^(Okta\w*|GWorkspace\w*|ASimAuthentication\w*)$/i, "signins"],
  [/^(OfficeActivity|CloudAppEvents)$/i, "m365"],
  [/^(Email\w+|UrlClickEvents|MessageTrace\w*|MessagePostDeliveryEvents)$/i, "mail"],
  [/^(AzureActivity|AWSCloudTrail|GCPAuditLogs|AZKVAuditLogs|CloudAuditEvents)$/i, "cloud-audit"],
  [/^(AKSAudit\w*|AKSControlPlane|KubeEvents|CloudProcessEvents)$/i, "k8s"],
  [/^ContainerLog(V2)?$/i, "container"],
  [/^(DeviceInfo|DeviceNetworkInfo|DeviceTvm\w*|ExposureGraph\w*|IdentityInfo)$/i, "inventory"],
  [/^(Device\w+|ASim(Process|File|Registry)\w*)$/i, "endpoint"],
  [/^(SecurityEvent|WindowsEvent|Event)$/i, "windows"],
  [/^LinuxAuditLog\w*$/i, "linux"],
  [/^Syslog$/i, "syslog"],
  [/^(SQLSecurityAuditEvents|PGSQL\w*|MySql\w*Audit\w*|CDB\w*Requests)$/i, "database"],
  [/^(AZFWDnsQuery|DNSQueryLogs|DnsEvents|ASimDns\w*|Route53\w*)$/i, "dns"],
  [/^(AZFW\w+|AGWFirewallLogs|CommonSecurityLog|AWSWAF|AzureDiagnosticsFirewall)$/i, "firewall"],
  [/^(Storage(Blob|File|Queue|Table)Logs|AWSS3ServerAccess)$/i, "storage"],
  [/^(W3CIISLog|AGWAccessLogs|AppServiceHTTPLogs|AppRequests|ApiManagementGatewayLogs)$/i, "web"],
  [/^(ASimWebSession\w*|ProxyLogs?)$/i, "proxy"],
  [/^(NTANetAnalytics|AzureNetworkAnalytics\w*|\w*VPCFlow\w*|VMConnection|ASimNetworkSession\w*)$/i, "flows"],
  [/^(PowerShellTranscript\w*)$/i, "pstranscript"],
  [/^(Heartbeat|AzureMetrics\w*|Perf|InsightsMetrics|AppMetrics|Usage|Operation|SentinelHealth)$/i, "health"],
];

/** `category` of an Azure resource log. */
export const AZURE_CATEGORY_RULES: readonly Rule[] = [
  [/^(kube-audit|kube-audit-admin|guard|kube-apiserver)$/i, "k8s"],
  [/^(\w*SignInLogs|AuditLogs|ProvisioningLogs|Risky?\w+|UserRiskEvents)$/i, "signins"],
  [/^MicrosoftGraphActivityLogs$/i, "graph"],
  [
    /^(ApplicationGatewayFirewallLog|FrontDoorWebApplicationFirewallLog|AzureFirewall\w+|AZFW\w+)$/i,
    "firewall",
  ],
  [/^(ApplicationGatewayAccessLog|FrontDoorAccessLog|AppServiceHTTPLogs|GatewayLogs)$/i, "web"],
  [/^Storage(Read|Write|Delete)$/i, "storage"],
  [/^(SQLSecurityAuditEvents|PostgreSQL\w+|MySql\w+)$/i, "database"],
  [/^(NetworkSecurityGroup\w+|FlowLogFlowEvent)$/i, "flows"],
  [/^(AuditEvent|Administrative|Policy|ServiceHealth|ResourceHealth)$/i, "cloud-audit"],
  [/^AllMetrics$/i, "health"],
];

/** Elastic `data_stream.dataset` / `event.dataset`, else `event.module`. */
export const DATASET_RULES: readonly Rule[] = [
  [
    /^(elastic_agent|beat|filebeat|metricbeat|fleet_server|system\.(cpu|memory|load|network|process|disk\w*|filesystem|fsstat|uptime|socket_summary)|\w+\.stats|zeek\.(stats|capture_loss))/i,
    "health",
  ],
  [/^(windows|system\.(security|application|system)|winlog|powershell|sysmon)/i, "windows"],
  [/^(auditd|auditd_manager|system\.auth|linux|fim|sysmon_linux)/i, "linux"],
  [/^(system\.syslog|syslog|journald)/i, "syslog"],
  [/^(kubernetes\.audit_logs|kubernetes\.event|gcp\.gke)/i, "k8s"],
  [/^(kubernetes\.container_logs|docker\.container_logs)/i, "container"],
  [/^kubernetes\./i, "health"],
  [/^(iis|apache|nginx|traefik|haproxy|tomcat|aws\.(elb|cloudfront)\w*)/i, "web"],
  [/^(squid|zscaler\w*|bluecoat)/i, "proxy"],
  [/^(suricata|snort|zeek\.notice)/i, "netalerts"],
  [/^zeek/i, "zeek"],
  [/^(network_traffic\.dns|dns)/i, "dns"],
  [/^(network_traffic|netflow|aws\.vpcflow|gcp\.vpcflow)/i, "flows"],
  [/^(gcp\.firewall|aws\.(waf|firewall)\w*|panw|fortinet\w*|cisco_\w+|checkpoint|pfsense)/i, "firewall"],
  [/^(aws\.cloudtrail|azure\.(activitylogs|platformlogs)|gcp\.audit)/i, "cloud-audit"],
  [/^aws\.s3access/i, "storage"],
  [
    /^(azure\.(signinlogs|auditlogs|identity_protection|provisioning)|entityanalytics|okta|google_workspace)/i,
    "signins",
  ],
  [/^azure\.graphactivitylogs/i, "graph"],
  [/^(o365|microsoft_exchange\w*audit)/i, "m365"],
  [/^microsoft_exchange\w*message/i, "mail"],
  [
    /^(endpoint\.alerts|aws\.guardduty|falco|m365_defender\.(alert|incident)|microsoft_defender_endpoint)/i,
    "alerts",
  ],
  [/^(endpoint|m365_defender)/i, "endpoint"],
  [/^(mssql|mysql|postgresql|oracle|mongodb)/i, "database"],
];

/** The last part of a Google Cloud log name. */
export const GCP_LOG_RULES: readonly Rule[] = [
  [/^(stdout|stderr)$/i, "container"],
  [/vpc_flows$/i, "flows"],
  [/dns_quer(y|ies)$/i, "dns"],
  [/^compute\.googleapis\.com\/firewall$/i, "firewall"],
  [/^(requests|run\.googleapis\.com\/requests|appengine\.googleapis\.com\/request_log)$/i, "web"],
  [/^(events|kubelet|container-runtime|kube-\w+|node-problem-detector|cluster-autoscaler\w*)$/i, "k8s"],
  [/^(cloudsql\.googleapis\.com|postgres|mysql)/i, "database"],
  [/^(syslog|serialconsole\.googleapis\.com|cos-\w+|messages)/i, "syslog"],
  [/^(linux-auditd|auth|auditd)$/i, "linux"],
  [/^(winevt|windows_event_log)/i, "windows"],
  [/^securitycenter/i, "alerts"],
  // The one agent log that Google documents as health only. Other agents can log new accounts or scripts.
  [/^ops-agent-health(-checks)?$/i, "health"],
];

/** What a file's name says when nothing in it does. Read on the name without `.gz`. */
export const NAME_RULES: readonly Rule[] = [
  [/\.(pcap|pcapng|cap)\d*$/i, "pcap"],
  [/\.(raw|mem|vmem|lime|dmp|e01|ex01|aff4?|vmdk|vhdx?|qcow2|dd|img)$/i, "disk"],
  [/^(read ?me|manifest|checksums?|hashes|(md5|sha1|sha256|sha512)(sums?)?)([._ -][\w.-]*)?$/i, "records"],
  [/\.(md5|sha1|sha256|sha512|sha256sum|md5sum)$/i, "records"],
  [/([._-]|^)(manifest|checksums?|collection[._-]?log|run[._-]?log)\.(json|csv|txt|log|md)$/i, "records"],
  [/\.(evtx|evt)$/i, "windows"],
  [/\.eml$/i, "mail"],
  [/\.(png|jpe?g|webp|gif|bmp|tiff?)$/i, "screenshots"],
  [/\.(zip|7z|rar|tar|tgz|zst|bz2|xz|cab)$/i, "archives"],
];

/** The same, but only for a file whose records or lines name nothing. */
export const WEAK_NAME_RULES: readonly Rule[] = [
  [
    /(inbox|transport|forwarding)[._ -]?rules?|(oauth|app)[._ -]?(consent|grants?|permissions?)|role[._ -]?(assignments?|members?)/i,
    "settings",
  ],
  [
    /inventory|licen[cs]es|secure[._ -]?score|(^|[._ -])(resources|applications|subscriptions|skus)([._ -]|$)/i,
    "inventory",
  ],
];

/**
 * The type of what an importer reads, for a file whose records name none. null: the importer takes many
 * kinds of log, so its name says nothing.
 */
export const KIND_TYPES: Readonly<Record<ImportKind, DropTypeId | null>> = {
  ...{ siem: null, csv: null, log: null, unknown: null, cloud: "cloud-audit", network: "zeek" },
  ...{ thor: "tools", chainsaw: "tools", hayabusa: "tools", yara: "tools", sandbox: "tools" },
  ...{ flossresult: "tools", caparesult: "tools", olevbaresult: "tools", mobsfpermission: "tools" },
  ...{ nuclei: "tools", socrates: "tools", rclone: "tools", diskimagelog: "tools" },
  ...{ bulkextractorurl: "tools", bulkextractorcarved: "tools", plaso: "triage", memory: "triage" },
  ...{ evtxxml: "windows", pstranscript: "pstranscript" },
  ...{ ecar: "endpoint", crowdstrike: "endpoint", mdehunting: "endpoint", sentinellinux: "endpoint" },
  ...{ sysdig: "endpoint", osquery: "endpoint" },
  ...{ velociraptor: "triage", kape: "triage", cybertriage: "triage", hindsight: "triage", macos: "triage" },
  ...{ leapp: "triage", wer: "triage", linuxpersist: "triage", macospersist: "triage" },
  ...{ bashhistory: "triage", sqliterowstate: "triage", macfsevent: "triage", macspotlightusage: "triage" },
  ...{ macloginitem: "triage" },
  ...{ securityonion: "netalerts", snort: "netalerts" },
  ...{ guardduty: "alerts", wazuh: "alerts", thehive: "alerts" },
  ...{ m365: "m365", okta: "signins", gws: "signins", graph: "graph", email: "mail" },
  ...{ aws: "cloud-audit", k8s: "k8s", cloudsnapshot: "inventory", azurestoragelog: "storage" },
  ...{ awsflowlog: "flows", azureflowlog: "flows", azuretraffic: "flows", gcpflowlog: "flows" },
  ...{ exporterflow: "flows", azuredns: "dns", azureappgateway: "web", combinedlog: "web" },
  ...{ auditd: "linux", journald: "linux", syslog: "syslog" },
  ...{ asa: "firewall", fortigate: "firewall", panos: "firewall" },
};

export const firstRule = (rules: readonly Rule[], value: string): DropTypeId | null =>
  value ? (rules.find(([re]) => re.test(value))?.[1] ?? null) : null;
