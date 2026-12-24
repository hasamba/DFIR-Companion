import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger, applyToForensicEvent } from "../../src/analysis/tagger.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { accessRow, jsonl } from "../helpers/appGatewayFixtures.js";

// A website that hands out a database backup, a settings file or a private key: an ordinary 200 in the
// access log, so it stayed Info. Real importers, shipped ruleset, synthetic lines (RFC 5737, .test).

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const RULE = "web_sensitive_file_served";

function grade(row: SiemEvent): { hit: boolean; severity: string; mitre: string[] } {
  const event = {
    ...row,
    id: "e1",
    relatedFindingIds: [],
    sourceScreenshots: [],
  } as unknown as ForensicEvent;
  const found = runTagger([event], RULES).perEvent[0];
  const after = found ? applyToForensicEvent(event, found) : event;
  return {
    hit: !!found?.ruleIds.includes(RULE),
    severity: after.severity,
    mitre: after.mitreTechniques ?? [],
  };
}

interface Req {
  method?: string;
  target: string;
  status?: number;
  bytes?: number | "-";
}
const apache = (r: Req) =>
  grade(
    parseCombinedLog(
      `203.0.113.5 - - [01/Mar/2026:08:00:00 +0000] "${r.method ?? "GET"} ${r.target} HTTP/1.1" ${r.status ?? 200} ${r.bytes ?? 5120} "-" "curl/8.0"`,
    ).events[0],
  );
const iis = (r: Req) =>
  grade(
    parseCombinedLog(
      [
        "#Software: Microsoft Internet Information Services 10.0",
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken",
        `2026-03-01 08:00:00 192.0.2.10 ${r.method ?? "GET"} ${r.target} - 443 - 198.51.100.4 curl/8.0 - ${r.status ?? 200} 0 0 5`,
      ].join("\r\n"),
    ).events[0],
  );
const gateway = (r: Req) =>
  grade(
    parseAppGateway(
      jsonl([
        accessRow(1, { HttpMethod: r.method ?? "GET", RequestUri: r.target, HttpStatus: r.status ?? 200 }),
      ]),
    ).events[0],
  );

describe("a website that hands out a backup, settings or key file", () => {
  it.each([
    ["Apache or nginx", apache],
    ["IIS", iis],
    ["Azure Application Gateway", gateway],
  ])("is Medium in an %s log", (_n, read) => {
    for (const target of ["/backups/shop_2026-01-31.sql", "/appsettings.Production.json"]) {
      expect(read({ target })).toMatchObject({ hit: true, severity: "Medium" });
      expect(read({ target, status: 404 }).hit).toBe(false);
    }
  });

  it.each([
    "/db.sql.gz",
    "/old/site.bak",
    "/data/shop.bacpac",
    "/.env",
    "/%2eenv",
    "/app/.env.production",
    "/web.config",
    "/web.config.bak",
    "/wp-config.php.old",
    "/wp-config.php~",
    "/.aws/credentials",
    "/.ssh/id_rsa",
    "/.htpasswd",
    "/certs/shop.pfx",
    "/keys/admin.ppk",
    "/vault.kdbx",
    "/terraform.tfstate",
    "/.kube/config",
    "/BACKUPS/SHOP.SQL",
    "/backup/site-2026.zip",
    "/shop.sql?download=1",
  ])("covers %s", (target) => {
    expect(apache({ target })).toMatchObject({ hit: true, severity: "Medium" });
  });

  it("covers a file fetched in parts", () => {
    expect(apache({ target: "/shop.sql", status: 206 }).hit).toBe(true);
  });

  it.each<[string, Req]>([
    ["a refused request", { target: "/.env", status: 403 }],
    ["a redirect", { target: "/.env", status: 301 }],
    ["an unchanged file", { target: "/shop.sql", status: 304 }],
    ["an empty answer", { target: "/.env", bytes: 0 }],
    ["a check that sends no content", { target: "/shop.sql", method: "HEAD" }],
    ["an upload", { target: "/shop.sql", method: "PUT" }],
    ["a name in the query only", { target: "/search?q=/backup/shop.sql" }],
    ["a page about backups", { target: "/docs/backup/index.html" }],
    ["a page that starts the same", { target: "/.environment/help" }],
    ["the settings file every Blazor page loads", { target: "/appsettings.json" }],
    ["the configuration page itself, which runs", { target: "/wp-config.php" }],
    ["a public certificate", { target: "/ca/root.pem" }],
    ["an ordinary download", { target: "/files/manual.zip" }],
    ["a download from another site through a proxy", { target: "http://files.example.test/shop.sql" }],
  ])("stays silent for %s", (_n, req) => {
    expect(apache(req).hit).toBe(false);
  });

  it("does not trust a long gateway address that was cut for display", () => {
    const target = `/${"x".repeat(295)}.sql.html`; // the row shows the first 300 characters: "….sql"
    expect(gateway({ target }).hit).toBe(false);
  });

  it("does not read a file name in the browser name or the referring page", () => {
    const line = `203.0.113.5 - - [01/Mar/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 12 "https://a.test/x.sql -> 200" "GET /x.sql -> 200"`;
    expect(grade(parseCombinedLog(line).events[0]).hit).toBe(false);
  });
});
