import { describe, expect, it } from "vitest";
import {
  agwFields,
  agwKindOf,
  field,
  isAppGatewayRecord,
  wafAction,
  wafFamily,
} from "../../src/analysis/appGatewayRecord.js";
import { detectCloudJson, isAzure } from "../../src/analysis/cloudJsonDetect.js";
import { cloudRecordIdentity } from "../../src/analysis/cloudRecordIdentity.js";
import {
  accessRow,
  blobRecord,
  diagAccessRow,
  diagWafRow,
  GW,
  wafRow,
} from "../helpers/appGatewayFixtures.js";

// #3692 — what an App Gateway record is, in each of the three shapes Azure writes.

describe("App Gateway detection (#3692)", () => {
  it("claims access and WAF rows of all three shapes", () => {
    const rows = [
      accessRow(1),
      wafRow(1),
      diagAccessRow(1),
      diagWafRow(1),
      blobRecord("access", 1),
      blobRecord("waf", 1),
    ];
    for (const r of rows) expect(isAppGatewayRecord(r), JSON.stringify(r).slice(0, 80)).toBe(true);
    expect(rows.map((r) => agwKindOf(agwFields(r)))).toEqual([
      "access",
      "waf",
      "access",
      "waf",
      "access",
      "waf",
    ]);
  });

  it("routes them to the azureappgateway kind, ahead of the Activity catch-all", () => {
    // A legacy AzureDiagnostics row carries OperationName + ResourceId, which isAzure claims.
    expect(isAzure(diagAccessRow(1))).toBe(true);
    for (const r of [accessRow(1), wafRow(1), diagAccessRow(1), diagWafRow(1), blobRecord("waf", 1)])
      expect(detectCloudJson([r], r)).toBe("azureappgateway");
  });

  it("a resource-specific row is not Activity today: `_ResourceId` is not `ResourceId`", () => {
    expect(isAzure(accessRow(1))).toBe(false);
  });

  it("does not claim other tables, even with one App Gateway column or a table name alone", () => {
    const negatives: Record<string, unknown>[] = [
      // Azure Activity (REST shape)
      {
        operationName: { value: "Microsoft.Network/applicationGateways/write" },
        caller: "admin@example.com",
        resourceId: GW,
        correlationId: "c-1",
        eventTimestamp: "2026-12-01T00:00:00Z",
      },
      // Azure Activity diagnostic export (PT1H.json)
      {
        time: "2026-12-01T00:00:00Z",
        resourceId: GW,
        operationName: "MICROSOFT.NETWORK/APPLICATIONGATEWAYS/WRITE",
        category: "Administrative",
        callerIpAddress: "203.0.113.1",
      },
      // Entra sign-in (Log Analytics)
      {
        TimeGenerated: "2026-12-01T00:00:00Z",
        OperationName: "Sign-in activity",
        ResultType: "0",
        UserPrincipalName: "u@example.com",
        AppDisplayName: "Portal",
        IPAddress: "203.0.113.1",
      },
      // Another resource's AzureDiagnostics row
      {
        Category: "AzureFirewallNetworkRule",
        OperationName: "AzureFirewallNetworkRuleLog",
        ResourceId: "/x",
        msg_s: "TCP request",
      },
      // An App Gateway performance row
      {
        Category: "ApplicationGatewayPerformanceLog",
        OperationName: "ApplicationGatewayPerformance",
        ResourceId: GW,
        healthyHostCount_d: 2,
      },
      // A table name with no client
      { Type: "AGWAccessLogs", HttpStatus: 200 },
      // A generic SIEM row with a ClientIp
      { "@timestamp": "2026-12-01T00:00:00Z", ClientIp: "203.0.113.1", message: "hello", RuleId: "1" },
    ];
    for (const r of negatives) expect(isAppGatewayRecord(r), JSON.stringify(r).slice(0, 60)).toBe(false);
  });
});

describe("App Gateway field normalisation (#3692)", () => {
  it("reads suffixed, nested and resource-specific names onto one key set", () => {
    const legacy = agwFields(diagWafRow(1));
    expect(field(legacy, "clientip")).toBe("198.51.100.7");
    expect(field(legacy, "ruleid")).toBe("932100");
    expect(field(legacy, "detailedmessage")).toMatch(/;id/);
    const blob = agwFields(blobRecord("waf", 1));
    expect(field(blob, "detaileddata")).toBe("/../");
    expect(field(blob, "linedetails")).toBe("1");
    const table = agwFields(accessRow(1));
    expect(field(table, "resourceid")).toBe(GW);
    expect(field(table, "httpstatus")).toBe("200");
  });

  it("an empty top-level value does not hide the nested one; 0 is a value", () => {
    const f = agwFields({
      category: "ApplicationGatewayAccessLog",
      clientIP: "",
      properties: { clientIP: "203.0.113.9", sentBytes: 0 },
    });
    expect(field(f, "clientip")).toBe("203.0.113.9");
    expect(field(f, "sentbytes")).toBe("0");
  });
});

describe("WAF rule families (#3692)", () => {
  it("grades by rule group, with the rule set as context", () => {
    expect(wafFamily("Microsoft_DefaultRuleSet", "942100")).toEqual({ cls: "attack", label: "SQLi" });
    expect(wafFamily("OWASP_CRS", "932100").label).toBe("RCE");
    expect(wafFamily("OWASP_CRS", "930100").label).toBe("path traversal / LFI");
    expect(wafFamily("Microsoft_DefaultRuleSet", "99031004").label).toBe("SQLi");
    expect(wafFamily("Microsoft_DefaultRuleSet", "99005006").label).toBe("web shell");
    expect(wafFamily("Microsoft_DefaultRuleSet", "949110").cls).toBe("anomaly");
    expect(wafFamily("Microsoft_DefaultRuleSet", "920350").cls).toBe("protocol");
    expect(wafFamily("Microsoft_DefaultRuleSet", "913100").cls).toBe("scanner");
    // A Bot Manager id is not a CRS id, whatever its digits.
    expect(wafFamily("Microsoft_BotManagerRuleSet", "300700").cls).toBe("bot");
    expect(wafFamily("Microsoft_BotManagerRuleSet", "100100").cls).toBe("badbot");
    expect(wafFamily("", "BlockBadCountry").cls).toBe("custom");
  });

  it("keeps the four actions distinct", () => {
    expect(["Blocked", "Allowed", "Matched", "Detected", "Log"].map(wafAction)).toEqual([
      "blocked",
      "allowed",
      "matched",
      "detected",
      "unknown",
    ]);
  });
});

describe("App Gateway record identity (#3692)", () => {
  it("an access record by gateway + transaction; a WAF record by its content", () => {
    const a = cloudRecordIdentity("azure-app-gateway", accessRow(1));
    expect(a.hashIdentified).toBe(false);
    expect(a.key).toContain("|access|");
    // The legacy shape names the same gateway in upper case: one key.
    expect(cloudRecordIdentity("azure-app-gateway", diagAccessRow(1)).key).toContain(GW);
    const w1 = cloudRecordIdentity("azure-app-gateway", wafRow(1));
    const w2 = cloudRecordIdentity("azure-app-gateway", wafRow(1, { RuleId: "942200" }));
    expect(w1.hashIdentified).toBe(true);
    expect(w1.key).not.toBe(w2.key);
  });
});
