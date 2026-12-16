// Synthetic Azure Application Gateway access and WAF records (#3692), in the three shapes Azure
// writes: the Log Analytics resource-specific tables, the legacy AzureDiagnostics table, and the
// diagnostic-settings export. Documentation addresses (RFC 5737) and example names only.

type Row = Record<string, unknown>;

export const GW =
  "/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg-example/providers/microsoft.network/applicationgateways/agw-example";
export const ATTACKER = "203.0.113.50";
export const OTHER = "198.51.100.7";

const txn = (n: number): string => n.toString(16).padStart(32, "0");

/** An AGWAccessLogs row (resource-specific table). */
export function accessRow(n: number, over: Row = {}): Row {
  return {
    TenantId: "00000000-0000-0000-0000-00000000aaaa",
    TimeGenerated: `2026-12-01T10:00:${String(n % 60).padStart(2, "0")}Z`,
    OperationName: "ApplicationGatewayAccess",
    ListenerName: "lst-https",
    RuleName: "rule-https",
    InstanceId: "appgw_0",
    ClientIp: ATTACKER,
    ClientPort: 50000 + n,
    HttpMethod: "GET",
    RequestUri: "/index.aspx",
    RequestQuery: "",
    UserAgent: "curl/8.0.1",
    HttpStatus: 200,
    HttpVersion: "HTTP/1.1",
    ReceivedBytes: 90,
    SentBytes: 1500,
    WafMode: "Detection",
    TransactionId: txn(n),
    ServerRouted: "10.0.1.4:80",
    ServerStatus: 200,
    ErrorInfo: "ERRORINFO_NO_ERROR",
    Host: "app.example.com",
    OriginalHost: "app.example.com",
    Type: "AGWAccessLogs",
    _ResourceId: GW,
    ...over,
  };
}

/** An AGWFirewallLogs row (resource-specific table). */
export function wafRow(n: number, over: Row = {}): Row {
  return {
    TenantId: "00000000-0000-0000-0000-00000000aaaa",
    TimeGenerated: `2026-12-01T10:00:${String(n % 60).padStart(2, "0")}Z`,
    OperationName: "ApplicationGatewayFirewall",
    InstanceId: "appgw_0",
    ClientIp: ATTACKER,
    RequestUri: "/index.aspx",
    RuleSetType: "Microsoft_DefaultRuleSet",
    RuleSetVersion: "2.1",
    RuleId: "942100",
    Message: "SQL Injection Attack Detected via libinjection",
    Action: "Matched",
    DetailedMessage: "Matched Data: 1' or '1'='1 found within ARGS:id",
    DetailedData: "{1' or '1'='1 found within [ARGS:id]}",
    Hostname: "app.example.com",
    TransactionId: txn(n),
    PolicyId: "default",
    PolicyScope: "Global",
    Type: "AGWFirewallLogs",
    _ResourceId: GW,
    ...over,
  };
}

/** The legacy AzureDiagnostics shape of an access row. */
export function diagAccessRow(n: number): Row {
  return {
    TimeGenerated: `2026-12-01T11:00:${String(n % 60).padStart(2, "0")}Z`,
    ResourceId: GW.toUpperCase(),
    Category: "ApplicationGatewayAccessLog",
    OperationName: "ApplicationGatewayAccess",
    ResourceType: "APPLICATIONGATEWAYS",
    clientIP_s: OTHER,
    httpMethod_s: "POST",
    requestUri_s: "/login.aspx",
    requestQuery_s: "",
    userAgent_s: "Mozilla/5.0",
    httpStatus_d: 401,
    sentBytes_d: 300,
    host_s: "app.example.com",
    transactionId_g: txn(9000 + n),
  };
}

/** The legacy AzureDiagnostics shape of a WAF row. */
export function diagWafRow(n: number, ruleId = "932100", action = "Blocked"): Row {
  return {
    TimeGenerated: `2026-12-01T11:00:${String(n % 60).padStart(2, "0")}Z`,
    ResourceId: GW.toUpperCase(),
    Category: "ApplicationGatewayFirewallLog",
    OperationName: "ApplicationGatewayFirewall",
    clientIp_s: OTHER,
    requestUri_s: "/login.aspx",
    ruleSetType_s: "OWASP",
    ruleSetVersion_s: "3.2",
    ruleId_s: ruleId,
    Message: "Remote Command Execution: Unix Command Injection",
    action_s: action,
    details_message_s: "Matched Data: ;id found within ARGS:user",
    details_data_s: ";id",
    transactionId_g: txn(9000 + n),
  };
}

/** The diagnostic-settings export shape (`properties`), as an access or a firewall record. */
export function blobRecord(kind: "access" | "waf", n: number): Row {
  return kind === "access"
    ? {
        time: `2026-12-01T12:00:${String(n % 60).padStart(2, "0")}Z`,
        resourceId: GW.toUpperCase(),
        operationName: "ApplicationGatewayAccess",
        category: "ApplicationGatewayAccessLog",
        properties: {
          instanceId: "appgw_1",
          clientIP: OTHER,
          httpMethod: "GET",
          requestUri: "/files/report.pdf",
          requestQuery: "",
          userAgent: "Mozilla/5.0",
          httpStatus: 200,
          sentBytes: 4096,
          host: "app.example.com",
          transactionId: txn(7000 + n),
        },
      }
    : {
        timeStamp: `2026-12-01T12:00:${String(n % 60).padStart(2, "0")}+00:00`,
        resourceId: GW.toUpperCase(),
        operationName: "ApplicationGatewayFirewall",
        category: "ApplicationGatewayFirewallLog",
        properties: {
          instanceId: "appgw_1",
          clientIp: OTHER,
          requestUri: "/files/report.pdf",
          ruleSetType: "OWASP_CRS",
          ruleSetVersion: "3.2",
          ruleId: "930100",
          message: "Path Traversal Attack (/../)",
          action: "Matched",
          details: {
            message: "Matched Data: /../ found within REQUEST_URI",
            data: "/../",
            file: "x.conf",
            line: "1",
          },
          transactionId: txn(7000 + n),
        },
      };
}

export const jsonl = (rows: Row[]): string => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";
