import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AZURE_DNS_INFO_GROUPS_MAX,
  boundedLines,
  looksLikeAzureDns,
  parseAzureDns,
  parseAzureDnsFile,
  shannonEntropy,
  tunnelLabel,
} from "../../src/analysis/azureDnsImport.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";

// #3691 — Azure DNS query logs. Synthetic records only (example.com / .test names, RFC 1918 and
// RFC 5737 addresses); the shapes follow the two Log Analytics tables: ASimDnsActivityLogs (numeric
// DnsResponseCode, DnsResponseName as a JSON-array string, a Windows DNS Server response record whose
// source is the server) and DNSQueryLogs (QueryName with the root dot, Answer as a JSON-array string
// of {Type, RData}, ResolverPolicyRuleAction None / BilledNoMatch / Block / Alert).

type Rec = Record<string, unknown>;

function asim(over: Rec = {}): Rec {
  return {
    TenantId: "00000000-0000-0000-0000-000000000000",
    TimeGenerated: "2026-01-02T03:04:05.123456Z",
    EventCount: 1,
    EventType: "Query",
    EventSubType: "request",
    EventResult: "NA",
    EventResultDetails: "NA",
    EventOriginalType: "256",
    EventProduct: "DNS Server",
    EventVendor: "Microsoft",
    DvcIpAddr: "10.0.1.10",
    DvcHostname: "dns01",
    SrcIpAddr: "10.0.2.13",
    DstIpAddr: "10.0.1.10",
    DnsQuery: "www.example.com",
    DnsQueryType: 1,
    DnsQueryTypeName: "A",
    DnsResponseCode: null,
    DnsResponseName: "[]",
    DvcAction: "",
    ThreatCategory: "",
    ThreatName: "",
    Type: "ASimDnsActivityLogs",
    ...over,
  };
}

function qlog(over: Rec = {}): Rec {
  return {
    TenantId: "00000000-0000-0000-0000-000000000000",
    TimeGenerated: "2026-01-02T03:04:05.016Z",
    OperationName: "RESPONSE_SUCCESS",
    Region: "westeurope",
    VirtualNetworkId: "11111111-2222-3333-4444-555555555555",
    QueryName: "app.example.com.",
    QueryType: "A",
    QueryClass: "IN",
    ResponseCode: 0,
    Answer: JSON.stringify([
      { Type: "CNAME", Class: "IN", TTL: 30, RData: "edge.example.net." },
      { Type: "A", Class: "IN", TTL: 10, RData: "192.0.2.10" },
    ]),
    SourceIpAddress: "10.0.4.4",
    SourcePort: 50000,
    DestinationIpAddress: "[]",
    Transport: "UDP",
    ResolverPolicyId:
      "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/dnsResolverPolicies/pol",
    ResolverPolicyRuleAction: "None",
    Type: "DNSQueryLogs",
    ...over,
  };
}

const jsonl = (...rows: Rec[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

describe("detection", () => {
  it("claims both tables by Type, not the SIEM catch-all", () => {
    expect(detectImportKind("ASimDnsActivityLogs.jsonl", jsonl(asim(), asim()))).toBe("azuredns");
    expect(detectImportKind("DNSQueryLogs.jsonl", jsonl(qlog(), qlog()))).toBe("azuredns");
    expect(detectImportKind("export.json", JSON.stringify([qlog(), qlog()]))).toBe("azuredns");
  });

  it("claims the projected shapes without Type", () => {
    const { Type: _a, ...a } = asim();
    const { Type: _q, ...q } = qlog();
    expect(looksLikeAzureDns(a)).toBe(true);
    expect(looksLikeAzureDns(q)).toBe(true);
    expect(looksLikeAzureDns({ DnsQuery: "x.example.com", EventSchema: "Dns" })).toBe(true);
  });

  it("leaves other tables and other DNS records alone", () => {
    expect(looksLikeAzureDns({ ...qlog(), Type: "AzureDiagnostics" })).toBe(false);
    // Sysmon 22: a QueryName but no resolver columns.
    expect(looksLikeAzureDns({ EventID: 22, QueryName: "www.example.com", Image: "C:\\x.exe" })).toBe(false);
    // CrowdStrike DnsRequest.
    expect(looksLikeAzureDns({ event_simpleName: "DnsRequest", DomainName: "www.example.com" })).toBe(false);
  });
});

describe("aggregation", () => {
  it("folds repeated identical lookups into one row with count and first/last time", () => {
    const text = jsonl(
      qlog({ TimeGenerated: "2026-01-02T03:04:07Z" }),
      qlog({ TimeGenerated: "2026-01-02T03:04:05Z" }),
      qlog({ TimeGenerated: "2026-01-02T03:09:00Z" }),
      qlog({ SourceIpAddress: "10.0.4.5" }),
    );
    const p = parseAzureDns(text);
    expect(p.total).toBe(4);
    expect(p.events).toHaveLength(2);
    const row = p.events.find((e) => e.srcIp === "10.0.4.4")!;
    expect(row.count).toBe(3);
    expect(row.timestamp).toBe("2026-01-02T03:04:05.000Z");
    expect(row.endTimestamp).toBe("2026-01-02T03:09:00.000Z");
    expect(row.severity).toBe("Info");
    expect(row.description).toContain("app.example.com");
    expect(row.description).not.toContain("app.example.com.");
    expect(row.description).toContain("NOERROR");
    expect(row.description).toContain("192.0.2.10");
    expect(row.description).toContain("3 records");
  });

  it("keeps changed answers and separate VNets apart from the first record's", () => {
    const vnet2 = "99999999-2222-3333-4444-555555555555";
    const p = parseAzureDns(
      jsonl(
        qlog(),
        qlog({ Answer: JSON.stringify([{ Type: "A", RData: "192.0.2.20" }]) }),
        qlog({ VirtualNetworkId: vnet2 }),
      ),
    );
    expect(p.events).toHaveLength(2);
    const first = p.events.find((e) => e.count === 2)!;
    expect(first.description).toContain("192.0.2.10");
    expect(first.description).toContain("192.0.2.20");
  });

  it("reads ASIM numeric response codes and weights EventCount", () => {
    const p = parseAzureDns(
      jsonl(
        asim({ EventSubType: "response", DnsResponseCode: 3, EventResultDetails: "NXDOMAIN", EventCount: 5 }),
        asim({ EventSubType: "response", DnsResponseCode: 0, DnsResponseName: '["198.51.100.7"]' }),
        asim({ EventSubType: "response", DnsResponseCode: 23 }),
      ),
    );
    const words = p.events.map((e) => e.description).join("\n");
    expect(words).toContain("NXDOMAIN");
    expect(words).toContain("NOERROR");
    expect(words).toContain("RCODE 23");
    expect(words).toContain("198.51.100.7");
    expect(p.events.find((e) => e.description.includes("NXDOMAIN"))!.count).toBe(5);
    expect(words).toContain("response to query");
  });

  it("reads a large string EventCount as the record weight, capped at a million (#3730)", () => {
    const p = parseAzureDns(
      jsonl(
        asim({ DnsQuery: "big.example.com", EventCount: "250000" }),
        asim({ DnsQuery: "huge.example.com", EventCount: "2000000" }),
        asim({ DnsQuery: "bad.example.com", EventCount: "12abc" }),
      ),
    );
    const countFor = (name: string) => p.events.find((e) => e.description.includes(name))!.count ?? 1;
    expect(countFor("big.example.com")).toBe(250000);
    expect(countFor("huge.example.com")).toBe(1_000_000);
    expect(countFor("bad.example.com")).toBe(1);
  });

  it("accepts native answer arrays", () => {
    const p = parseAzureDns(jsonl(qlog({ Answer: [{ Type: "A", RData: "203.0.113.9" }] })));
    expect(p.events[0].description).toContain("203.0.113.9");
  });

  it("words dynamic updates and zone transfers as what they are", () => {
    const p = parseAzureDns(
      jsonl(asim({ EventType: "Update" }), asim({ EventType: "XFR", DnsQuery: "example.com" })),
    );
    const words = p.events.map((e) => e.description).join("\n");
    expect(words).toContain("dynamic update for www.example.com");
    expect(words).toContain("zone transfer of example.com");
  });

  it("reads rows inside a records / value container, as detection does", () => {
    for (const key of ["records", "value"]) {
      const text = JSON.stringify({ [key]: [qlog(), qlog(), asim()] });
      expect(detectImportKind("export.json", text)).toBe("azuredns");
      const p = parseAzureDns(text);
      expect(p.total).toBe(3);
      expect(p.events).toHaveLength(2);
      expect(p.iocs.map((i) => i.value).sort()).toEqual(["app.example.com", "www.example.com"]);
    }
  });

  it("counts skipped and malformed lines", () => {
    const p = parseAzureDns(
      [JSON.stringify(qlog()), "{not json", JSON.stringify(qlog({ QueryName: "" }))].join("\n"),
    );
    expect(p.events).toHaveLength(1);
    expect(p.malformed).toBe(1);
    expect(p.skipped).toBe(1);
  });
});

describe("grading", () => {
  it("leaves ordinary lookups, NXDOMAIN, REFUSED and no-decision policy rows Info", () => {
    const p = parseAzureDns(
      jsonl(
        qlog(),
        qlog({ ResponseCode: 3, QueryName: "nope.example.com." }),
        qlog({ ResponseCode: 5, QueryName: "refused.example.com." }),
        qlog({ ResolverPolicyRuleAction: "BilledNoMatch", QueryName: "billed.example.com." }),
        qlog({ ResolverPolicyRuleAction: "Allow", QueryName: "allowed.example.com." }),
      ),
    );
    expect(p.events.every((e) => e.severity === "Info")).toBe(true);
    expect(p.events.map((e) => e.description).join("\n")).not.toMatch(/BilledNoMatch|policy None/);
  });

  it("grades a policy block High, a policy alert Medium, and a threat tag High, with no technique", () => {
    const p = parseAzureDns(
      jsonl(
        qlog({ ResolverPolicyRuleAction: "Block", QueryName: "bad.example.org." }),
        qlog({ ResolverPolicyRuleAction: "Alert", QueryName: "watch.example.org." }),
        asim({ ThreatCategory: "Malware", ThreatName: "ExampleC2", DnsQuery: "c2.example.org" }),
        asim({ DvcAction: "Deny", DnsQuery: "denied.example.org" }),
      ),
    );
    const by = (n: string) => p.events.find((e) => e.description.includes(n))!;
    expect(by("bad.example.org").severity).toBe("High");
    expect(by("bad.example.org").description).toContain("blocked by DNS policy");
    expect(by("watch.example.org").severity).toBe("Medium");
    expect(by("c2.example.org").severity).toBe("High");
    expect(by("c2.example.org").description).toContain("Malware / ExampleC2");
    expect(by("denied.example.org").severity).toBe("High");
    for (const e of p.events) expect(e.mitreTechniques).toEqual([]);
  });

  it("grades a long high-entropy label Low with T1071.004 and leaves GUID / host labels alone", () => {
    const tunnel = "4a6f686e2e646f65407375706572736563726574706173737764313233";
    expect(tunnelLabel(`${tunnel}.t.example.net`, true)).toBe(tunnel);
    expect(tunnelLabel("0d6f7f3e-1111-4222-8333-944444444444.ods.example.com", true)).toBe("");
    expect(tunnelLabel("vm3-proxy-general-region01-chi01p-6-abcdefghij.connector.example.net", true)).toBe(
      "",
    );
    expect(tunnelLabel(`${tunnel}.t.example.net`, false)).toBe("");
    // A long run of one hex digit is an identifier, not encoded data.
    expect(tunnelLabel(`${"0".repeat(48)}.t.example.net`, true)).toBe("");
    // A load balancer's generated name: `<32 hex>-<16 hex>` is a host label, not encoded data.
    expect(tunnelLabel("a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5-0f1e2d3c4b5a6978.elb.example.com", true)).toBe("");
    expect(tunnelLabel("mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dzpiysa4k.t.example.net", true)).not.toBe("");
    expect(shannonEntropy("aaaa")).toBe(0);
    const p = parseAzureDns(jsonl(qlog({ QueryName: `${tunnel}.t.example.net.` })));
    expect(p.events[0].severity).toBe("Low");
    expect(p.events[0].mitreTechniques).toEqual(["T1071.004"]);
    expect(p.events[0].description).toContain("possible DNS tunnelling");
  });
});

describe("IOCs", () => {
  it("every valid queried domain is a domain IOC citing its rows; addresses and bad names are not", () => {
    const p = parseAzureDns(
      jsonl(
        qlog(),
        qlog({ SourceIpAddress: "10.0.4.5" }),
        qlog({ QueryName: "bad name with spaces." }),
        qlog({ QueryName: "localhost." }),
      ),
    );
    expect(p.iocs.map((i) => i.value)).toEqual(["app.example.com"]);
    expect(p.iocs[0].type).toBe("domain");
    expect(p.iocs[0].sourceAggKeys).toHaveLength(2);
  });

  it("keeps graded rows and their IOC citations through the event cap", () => {
    const rows = Array.from({ length: 30 }, (_, i) => qlog({ QueryName: `host${i}.example.com.` }));
    rows.push(qlog({ QueryName: "late.example.org.", ResolverPolicyRuleAction: "Block" }));
    const p = parseAzureDns(jsonl(...rows), { maxEvents: 5 });
    expect(p.events).toHaveLength(5);
    expect(p.overCap).toBe(26);
    expect(p.events.some((e) => e.severity === "High")).toBe(true);
    const late = p.iocs.find((i) => i.value === "late.example.org")!;
    expect(late.sourceAggKeys?.length).toBe(1);
    expect(p.iocs).toHaveLength(31);
    expect(p.uncitedDomains).toBe(26);
  });

  it("a domain many clients asked for cites each kept row once, and none the event cap cut (#4032)", () => {
    const rows = Array.from({ length: 120 }, (_, i) => qlog({ SourceIpAddress: `10.0.6.${i}` }));
    const all = parseAzureDns(jsonl(...rows));
    expect(all.iocs[0].sourceAggKeys).toEqual(all.events.map((e) => e.aggKey));
    expect(all.iocs[0].sourceAggKeys).toHaveLength(120);
    const capped = parseAzureDns(jsonl(...rows), { maxEvents: 100 });
    expect(capped.iocs).toHaveLength(1);
    expect(new Set(capped.iocs[0].sourceAggKeys)).toEqual(new Set(capped.events.map((e) => e.aggKey)));
    expect(capped.iocs[0].sourceAggKeys).toHaveLength(100);
  });
});

describe("cap coverage", () => {
  it("keeps one row for every queried name before a second row of a busy one", () => {
    const rows: Rec[] = [];
    for (let c = 0; c < 6; c++)
      for (let i = 0; i < 20; i++) rows.push(qlog({ SourceIpAddress: `10.0.5.${c}` }));
    rows.push(qlog({ QueryName: "rare1.example.com." }), qlog({ QueryName: "rare2.example.com." }));
    const p = parseAzureDns(jsonl(...rows), { maxEvents: 4 });
    const names = p.events.map((e) => e.description);
    expect(names.some((d) => d.includes("rare1.example.com"))).toBe(true);
    expect(names.some((d) => d.includes("rare2.example.com"))).toBe(true);
    expect(p.uncitedDomains).toBe(0);
  });
});

describe("bounds", () => {
  it("stops opening Info groups at the bound and counts what it did not keep", () => {
    const n = AZURE_DNS_INFO_GROUPS_MAX + 3;
    const lines: string[] = [];
    for (let i = 0; i < n; i++) lines.push(JSON.stringify(qlog({ QueryName: `h${i}.example.com.` })));
    lines.push(
      JSON.stringify(qlog({ QueryName: "blocked.example.org.", ResolverPolicyRuleAction: "Block" })),
    );
    const p = parseAzureDns(lines.join("\n"), { maxEvents: 10 });
    expect(p.groups).toBe(AZURE_DNS_INFO_GROUPS_MAX + 1);
    expect(p.overflowInfo).toBe(3);
    expect(p.events.some((e) => e.description.includes("blocked.example.org"))).toBe(true);
  });
});

describe("boundedLines", () => {
  async function* from(...chunks: string[]) {
    yield* chunks;
  }
  const collect = async (it: AsyncIterable<string | null>) => {
    const out: (string | null)[] = [];
    for await (const l of it) out.push(l);
    return out;
  };

  it("drops a line past the bound while splitting and resumes at the next line", async () => {
    expect(await collect(boundedLines(from("ab\ncd", "efghij", "klm\r\nxy\n", "z"), 5))).toEqual([
      "ab",
      null,
      "",
      "xy",
      "z",
    ]);
    expect(await collect(boundedLines(from("a\nbcdefgh"), 3))).toEqual(["a", null]);
  });
});

describe("file parse", () => {
  it("keeps the rows around an oversized middle record", async () => {
    const dir = mkdtempSync(join(tmpdir(), "azdns-"));
    try {
      const path = join(dir, "DNSQueryLogs.jsonl");
      writeFileSync(path, [JSON.stringify(qlog()), "x".repeat(5000), JSON.stringify(qlog())].join("\n"));
      const p = await parseAzureDnsFile(path, { chunkBytes: 256, maxLineChars: 2000 });
      expect(p.malformed).toBe(1);
      expect(p.events).toHaveLength(1);
      expect(p.events[0].count).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads a JSON Lines file line by line to the same result as the text parse", async () => {
    const dir = mkdtempSync(join(tmpdir(), "azdns-"));
    try {
      const text = jsonl(qlog(), qlog(), asim(), asim({ DnsQuery: "other.example.com" }));
      const path = join(dir, "DNSQueryLogs.jsonl");
      writeFileSync(path, text);
      const fromFile = await parseAzureDnsFile(path, { chunkBytes: 64 });
      const fromText = parseAzureDns(text);
      expect(fromFile.events.map((e) => e.description)).toEqual(fromText.events.map((e) => e.description));
      expect(fromFile.iocs).toEqual(fromText.iocs);
      expect(fromFile.events[0].canonical?.evidence.sourceArtifactHash).toBe(
        fromText.events[0].canonical?.evidence.sourceArtifactHash,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
