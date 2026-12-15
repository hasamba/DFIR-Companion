import { describe, it, expect } from "vitest";
import { looksLikeNuclei, parseNuclei, NUCLEI_SOURCE } from "../../src/analysis/nucleiImport.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { keepsVendorGrade } from "../../src/analysis/vendorGrade.js";

// #3637 — Nuclei (ProjectDiscovery) `-jsonl` / JSON-array findings become exposure findings: our
// weakness at scan time, never attacker activity. Synthetic records only (example.com, documentation
// address ranges, CVE-2099-*); the shapes follow real Nuclei output: a bare `host`, `matched-at` as a
// URL or host:port, `ip` missing on dns findings, `cve-id: null` when there is none, an RFC 3339
// timestamp with nanoseconds and a local offset.

type Rec = Record<string, unknown>;

function finding(over: Rec = {}, info: Rec = {}): Rec {
  return {
    "template-id": "CVE-2099-0001",
    "template-path": "nuclei-templates/http/cves/2099/CVE-2099-0001.yaml",
    info: {
      name: "Example Appliance - Remote Code Execution",
      author: ["someone"],
      tags: ["cve", "rce", "kev"],
      description: "Example Appliance before 1.2.4 allows command injection.",
      severity: "critical",
      classification: { "cve-id": ["CVE-2099-0001"], "cwe-id": ["cwe-78"], "cvss-score": 9.8 },
      ...info,
    },
    type: "http",
    host: "vpn.example.com",
    port: "443",
    scheme: "https",
    url: "https://vpn.example.com",
    "matched-at": "https://vpn.example.com/api/v1/status",
    "extracted-results": ["build 1.2.3"],
    "matcher-name": "version",
    request:
      "GET /api/v1/status HTTP/1.1\r\nHost: vpn.example.com\r\nCookie: session=SECRET-SESSION-TOKEN\r\n\r\n",
    response: "HTTP/1.1 200 OK\r\n\r\nRESPONSE-BODY-MARKER",
    "curl-command":
      "curl -X 'GET' -H 'Cookie: session=SECRET-SESSION-TOKEN' 'https://vpn.example.com/api/v1/status'",
    ip: "203.0.113.10",
    timestamp: "2099-01-02T05:04:05.123456789+02:00",
    "matcher-status": true,
    ...over,
  };
}

const jsonl = (...rs: unknown[]) => rs.map((r) => (typeof r === "string" ? r : JSON.stringify(r))).join("\n");

describe("looksLikeNuclei", () => {
  it("protects: a Nuclei finding is recognised; fails_when: template-id + info.severity + target is not enough; no_claim: other importers' signatures", () => {
    expect(looksLikeNuclei(finding())).toBe(true);
    expect(looksLikeNuclei(finding({ host: undefined }))).toBe(true); // matched-at alone is a target
  });
  it("protects: unrelated JSON is not claimed; fails_when: a record without info.severity or a target is claimed", () => {
    expect(looksLikeNuclei({ "template-id": "x", info: { name: "n" }, host: "a.example.com" })).toBe(false);
    expect(looksLikeNuclei({ "template-id": "x", info: { severity: "low" } })).toBe(false);
    expect(looksLikeNuclei({ info: { severity: "low" }, host: "a.example.com" })).toBe(false);
    expect(looksLikeNuclei(null)).toBe(false);
  });
});

describe("detectImportKind — nuclei", () => {
  it("protects: JSONL and array exports both detect as nuclei; fails_when: they fall to the SIEM/network catch-alls; no_claim: every other importer's precedence (covered by importDetect.test.ts)", () => {
    const rows = [finding(), finding({ "template-id": "tls-version", type: "ssl" }, { severity: "info" })];
    expect(detectImportKind("results.jsonl", jsonl(...rows))).toBe("nuclei");
    expect(detectImportKind("output.json", JSON.stringify(rows))).toBe("nuclei");
  });
  it("protects: a malformed first line does not hide the file; fails_when: one bad line sends it elsewhere", () => {
    expect(detectImportKind("results.jsonl", jsonl("{not json", finding()))).toBe("nuclei");
  });
});

describe("parseNuclei — one exposure finding per record", () => {
  it("protects: the event an analyst reads; fails_when: wording implies an attack, the time is not UTC, or the target is wrong; no_claim: merge/demote placement (see server test)", () => {
    const r = parseNuclei(jsonl(finding()));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.description).toBe(
      "Nuclei exposure finding: Example Appliance - Remote Code Execution (CVE-2099-0001) [version] at https://vpn.example.com/api/v1/status",
    );
    expect(e.timestamp).toBe("2099-01-02T03:04:05.123Z");
    expect(e.timeBasis).toBe("scan");
    expect(e.severity).toBe("Critical");
    expect(e.asset).toBe("vpn.example.com");
    expect(e.sources).toEqual([NUCLEI_SOURCE]);
    expect(e.artifactName).toBe("CVE-2099-0001");
    expect(e.mitreTechniques).toEqual([]);
    expect(e.message).toContain("template: CVE-2099-0001");
    expect(e.message).toContain("CWE: CWE-78");
    expect(e.message).toContain("CVSS: 9.8");
    expect(e.message).toContain("extracted: build 1.2.3");
  });

  it("protects: Nuclei severity carries over; fails_when: any mapping differs; no_claim: the content tagger may still raise a row later", () => {
    const sev = (s: unknown) => parseNuclei(jsonl(finding({}, { severity: s }))).events[0]?.severity;
    expect(sev("critical")).toBe("Critical");
    expect(sev("high")).toBe("High");
    expect(sev("medium")).toBe("Medium");
    expect(sev("low")).toBe("Info");
    expect(sev("info")).toBe("Info");
    expect(sev("unknown")).toBe("Info");
    expect(sev("CRITICAL")).toBe("Critical");
  });

  it("protects: request, response and curl command never reach the case; fails_when: any stored field contains them", () => {
    const r = parseNuclei(jsonl(finding()));
    const stored = JSON.stringify(r);
    expect(stored).not.toContain("SECRET-SESSION-TOKEN");
    expect(stored).not.toContain("RESPONSE-BODY-MARKER");
  });

  it("protects: IOCs are the scanned assets only; fails_when: extracted values become IOCs or host==ip is counted twice", () => {
    const r = parseNuclei(jsonl(finding({ "extracted-results": ["198.51.100.99", "evil.example.net"] })));
    expect(r.iocs.map((i) => `${i.type}:${i.value}`).sort()).toEqual([
      "domain:vpn.example.com",
      "ip:203.0.113.10",
    ]);
    const same = parseNuclei(jsonl(finding({ host: "203.0.113.10", "matched-at": "203.0.113.10:443" })));
    expect(same.iocs.map((i) => `${i.type}:${i.value}`)).toEqual(["ip:203.0.113.10"]);
  });

  it("protects: findings with no CVE or no IP still import; fails_when: cve-id null or a dns finding breaks the row", () => {
    const dns = finding(
      {
        "template-id": "dns-caa",
        type: "dns",
        "matched-at": "mail.example.com",
        host: "mail.example.com",
        ip: undefined,
        "matcher-name": undefined,
      },
      { name: "DNS CAA Record", severity: "info", classification: { "cve-id": null, "cwe-id": ["cwe-200"] } },
    );
    const r = parseNuclei(jsonl(dns));
    expect(r.events[0].description).toBe("Nuclei exposure finding: DNS CAA Record at mail.example.com");
    expect(r.events[0].severity).toBe("Info");
    expect(r.iocs.map((i) => i.value)).toEqual(["mail.example.com"]);
  });

  it("protects: the target is normalised to a host; fails_when: scheme, port, path, userinfo or IPv6 brackets leak into the asset", () => {
    const asset = (host: unknown, at?: string) =>
      parseNuclei(jsonl(finding({ host, ip: undefined, ...(at ? { "matched-at": at } : {}) }))).events[0]
        ?.asset;
    expect(asset("https://vpn.example.com:8443/x")).toBe("vpn.example.com");
    expect(asset("vpn.example.com:443")).toBe("vpn.example.com");
    expect(asset("[2001:db8::1]:443")).toBe("2001:db8::1");
    expect(asset(undefined, "https://admin:hunter2@portal.example.com/login")).toBe("portal.example.com"); // trufflehog:ignore
    const ipOnly = parseNuclei(
      jsonl(finding({ host: undefined, "matched-at": undefined, ip: "203.0.113.20" })),
    );
    expect(ipOnly.events[0].asset).toBe("203.0.113.20");
    expect(ipOnly.events[0].description).toMatch(/ at 203\.0\.113\.20$/);
  });

  it("protects: credentials in a matched URL are not stored; fails_when: user:pass@ survives in description or message", () => {
    const r = parseNuclei(jsonl(finding({ "matched-at": "https://admin:hunter2@portal.example.com/login" }))); // trufflehog:ignore
    expect(JSON.stringify(r.events)).not.toContain("hunter2");
    expect(r.events[0].description).toContain("at https://portal.example.com/login");
  });

  it("protects: credentials in a URL anywhere in extracted values or the template text are not stored; fails_when: user:pass@ survives in the message", () => {
    const r = parseNuclei(
      jsonl(
        finding(
          { "extracted-results": ["endpoint=https://svc:s3cr3tpw@api.example.com/v2"] }, // trufflehog:ignore
          { description: "Reachable at ftp://anon:t0psecret@files.example.com/pub." }, // trufflehog:ignore
        ),
      ),
    );
    const stored = JSON.stringify(r.events);
    expect(stored).not.toContain("s3cr3tpw");
    expect(stored).not.toContain("t0psecret");
    expect(r.events[0].message).toContain("endpoint=https://api.example.com/v2");
  });

  it("protects: the content tagger cannot regrade an exposure as attacker activity; fails_when: a Nuclei row is not vendor-graded; no_claim: the tagger's own honouring of keepsVendorGrade (its tests)", () => {
    const r = parseNuclei(
      jsonl(finding({ "matched-at": "https://files.example.com/backup/ntds.dit" }, { severity: "info" })),
    );
    expect(keepsVendorGrade(r.events[0])).toBe(true);
  });

  it("protects: distinct matchers on one target stay distinct; fails_when: two matchers render one identical row", () => {
    const r = parseNuclei(
      jsonl(finding({ "matcher-name": "version" }), finding({ "matcher-name": "banner" })),
    );
    expect(new Set(r.events.map((e) => e.description)).size).toBe(2);
  });

  it("protects: bad records are skipped and counted, the rest import; fails_when: one bad line aborts the file or vanishes silently", () => {
    const r = parseNuclei(
      jsonl(
        finding(),
        "{not json",
        finding({ "template-id": undefined }),
        finding({ timestamp: "not a time" }),
        finding({ timestamp: undefined }),
        finding({ host: undefined, "matched-at": undefined, ip: undefined }),
        "",
        finding({ "template-id": "second" }),
      ),
    );
    expect(r.events).toHaveLength(2);
    expect(r.total).toBe(7);
    expect(r.skipped).toBe(5);
    expect(r.dropped).toBe(5);
  });

  it("protects: the JSON-array export gives the same events as JSONL; fails_when: counts or fields differ; non-object elements are counted as skipped", () => {
    const rows = [
      finding(),
      finding(
        { "template-id": "tls-version", type: "ssl", "matched-at": "vpn.example.com:443" },
        { severity: "info", classification: { "cve-id": null } },
      ),
    ];
    const a = parseNuclei(jsonl(...rows));
    const b = parseNuclei(JSON.stringify(rows));
    expect(b.events).toEqual(a.events);
    expect(b.iocs).toEqual(a.iocs);
    const withJunk = parseNuclei(JSON.stringify([...rows, 7, null]));
    expect(withJunk.events).toHaveLength(2);
    expect(withJunk.skipped).toBe(2);
  });

  it("protects: only well-formed CVE ids enter the description; fails_when: junk in cve-id is printed", () => {
    const r = parseNuclei(
      jsonl(
        finding({}, { classification: { "cve-id": ["CVE-2099-0001", "cve-2099-0002", "not-a-cve", 5] } }),
      ),
    );
    expect(r.events[0].description).toContain("(CVE-2099-0001, CVE-2099-0002)");
    expect(r.events[0].description).not.toContain("not-a-cve");
  });

  it("protects: hostile strings are kept verbatim for the report renderers to escape; fails_when: the parser mangles them; no_claim: renderer escaping (reports' own tests)", () => {
    const r = parseNuclei(
      jsonl(finding({ "matched-at": "https://vpn.example.com/=cmd|'/c calc'!A1|<script>x</script>" })),
    );
    expect(r.events[0].description).toContain("=cmd|'/c calc'!A1|<script>x</script>");
  });

  it("protects: long values are capped; fails_when: a huge name, target or extracted list inflates the row", () => {
    const big = "A".repeat(10_000);
    const r = parseNuclei(
      jsonl(
        finding(
          { "matched-at": `https://vpn.example.com/${big}`, "extracted-results": Array(500).fill(big) },
          { name: big, description: big },
        ),
      ),
    );
    expect(r.events[0].description.length).toBeLessThan(700);
    expect((r.events[0].message ?? "").length).toBeLessThan(6000);
  });

  it("protects: an empty file is not an error; fails_when: it throws", () => {
    expect(parseNuclei("").events).toEqual([]);
    expect(parseNuclei("[]").total).toBe(0);
  });
});
