import { describe, it, expect } from "vitest";
import { createAnonymizer } from "../../src/analysis/anonymize.js";
import { maskForCut } from "../../src/analysis/cutMasked.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { parseNetworkLogs } from "../../src/analysis/networkImport.js";
import {
  decodeRequestTarget,
  inspectRequestFields,
  webAttackSignal,
} from "../../src/analysis/webRequestDecode.js";
import { shownMatch } from "../../src/analysis/webShownMatch.js";

// Synthetic requests only (#4295): RFC 5737 addresses and example hosts.

const SQL = `1; DELETE FROM t_out; COPY t_out FROM PROGRAM 'sh -c "curl -s -m6 http://127.0.0.1/api/items?ref=AB100; echo ; curl -s -m6 http://127.0.0.1/api/items?ref=AB101; echo ; curl -s \\"http://127.0.0.1/api/items?ref=x'' OR 1=1--\\""'; --`;
const QUERY = encodeURIComponent(SQL);
const TARGET = `/shop/item.php?id=${QUERY}`;
const START = "GET /page.aspx (host shop.example.com) (ua 'probe')";

const signal = (target: string) => webAttackSignal(decodeRequestTarget(target).decoded)!;
const excerpt = (target: string, family: string): string =>
  signal(target).matches.find((m) => m.family === family)!.excerpt;
const even = (text: string, quote: string): boolean => text.split(quote).length % 2 === 1;

function balanced(row: string): void {
  let depth = 0;
  for (const c of row) {
    depth += c === "[" ? 1 : c === "]" ? -1 : 0;
    expect(depth === 0 || depth === 1, row).toBe(true);
  }
  expect(depth, row).toBe(0);
}

const combined = (target: string, over = ""): string =>
  parseCombinedLog(
    over ||
      `203.0.113.7 - - [14/May/2024:19:00:00 +0000] "GET ${target} HTTP/1.1" 200 3417 "-" "Mozilla/5.0"`,
  ).events[0].description;

const squid = (target: string): string =>
  parseCombinedLog(
    `203.0.113.7 - svc.account@corp.example.com [14/May/2024:19:00:00 +0000] "GET http://app.example.com${target} HTTP/1.1" 503 - "http://ref.example.com/${"r".repeat(80)}" "${"u".repeat(300)}" TCP_MISS:HIER_DIRECT "${"x".repeat(80)}" 0.123 ${"y".repeat(60)}`,
    { trailerProfile: { squidSlot: 0 } },
  ).events[0].description;

const iis = (query: string): string =>
  parseCombinedLog(
    [
      "#Software: Microsoft Internet Information Services 10.0",
      "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status",
      `2024-05-14 19:00:00 10.0.0.5 GET /shop/item.php ${query} 80 - 203.0.113.7 Mozilla/5.0 200`,
    ].join("\n"),
  ).events[0].description;

const chain = (target: string): string =>
  parseNetworkLogs(
    JSON.stringify({
      ts: 1512115200,
      _path: "http",
      uid: "C1",
      "id.orig_h": "203.0.113.7",
      "id.resp_h": "10.0.0.5",
      "id.resp_p": 80,
      trans_depth: 1,
      method: "GET",
      host: "www.example.com",
      uri: target,
      version: "1.1",
      status_code: 200,
    }),
  ).events[0].description;

describe("the shown match of a long request keeps what fired (#4295)", () => {
  it("shows both SQL shapes and the command, each within 60 characters", () => {
    const sqli = excerpt(TARGET, "sqli");
    expect(sqli).toContain("; DELETE FROM");
    expect(sqli).toContain("' OR 1=1");
    expect(sqli.length).toBeLessThanOrEqual(60);
    const cmd = excerpt(TARGET, "cmd");
    expect(cmd).toContain("; curl");
    expect(cmd.length).toBeLessThanOrEqual(60);
  });

  it("leaves the identity of the evidence as it was", () => {
    expect(inspectRequestFields({ target: TARGET, referer: "", ua: "" }).inspection?.digest).toBe(
      "9f5b2ea6ded52cb7",
    );
    // The identity mark is a digest of the aggregation key: this is the one the base commit writes.
    expect(combined(TARGET).endsWith(" #1NlIF5JM15Fs8uLVkIvPxA")).toBe(true);
  });

  it("keeps a hit that stands in the middle", () => {
    const set = `UPDATE t SET ${"a=1, ".repeat(20)}b=2`;
    const shown = excerpt(`/x?id=1;${set};SELECT 1' OR 1=1 ${"AND b=2 ".repeat(20)}`, "sqli");
    expect(shown).toContain("' OR 1=1");
    expect(shown.startsWith(";UPDATE t SET")).toBe(true);
    expect(shown.length).toBeLessThanOrEqual(60);
  });

  it("shows the target of a deep traversal", () => {
    const shown = excerpt(`/dl?f=${"../".repeat(22)}etc/passwd`, "traversal");
    expect(shown).toContain("etc/passwd");
    expect(shown.startsWith("../")).toBe(true);
    expect(shown.length).toBeLessThanOrEqual(60);
  });

  it.each([
    [`/d?f=${"..\\".repeat(20)}windows\\win.ini`, "traversal", "win.ini"],
    ["/up.aspx?cmd=cmd /c type C:\\inetpub\\wwwroot\\shop\\App_Data\\config\\db.config", "cmd", "db.config"],
  ])("shows the end of a long Windows path: %s", (target, family, end) => {
    const shown = excerpt(target, family);
    expect(shown).toContain(end);
    expect(shown.length).toBeLessThanOrEqual(60);
  });

  it("keeps a long last file name whole when it fits", () => {
    const evtx = "Microsoft-Windows-Diagnostics-Performance.evtx";
    const windows = excerpt(`/x.aspx?cmd=type C:\\Windows\\System32\\winevt\\Logs\\${evtx}`, "cmd");
    expect(windows).toMatch(/^type C:/);
    expect(windows).toContain(evtx);
    const dump = "customer-database-export-2026-05-14.sql.gz";
    const linux = excerpt(`/x.aspx?a=1;cat /var/backups/site/${dump}`, "cmd");
    expect(linux).toContain("cat /");
    expect(linux).toContain(dump);
    const chained = excerpt(`/x.aspx?a=1;type C:\\Windows\\System32\\winevt\\Logs\\${evtx}`, "cmd");
    expect(chained).toMatch(/^;type C:/);
    expect(chained).toContain(evtx);
    for (const shown of [windows, linux, chained]) expect(shown.length).toBeLessThanOrEqual(60);
  });

  it("never parts a domain from its account, or an account from its profile folder", () => {
    // The end of the command moves over the value one character at a time, so the tail cut meets each place.
    for (const value of ["CORP\\jdoe", "C:\\Users\\jdoe"]) {
      for (let pad = 0; pad <= 20; pad++) {
        const target = `/x?cmd=cmd /c ${"n".repeat(60)} type C:\\win.ini ${value} ${"z".repeat(pad)}`;
        const shown = excerpt(target, "cmd");
        for (const at of shown.matchAll(/jdoe|doe\b/g)) {
          expect(shown.slice(0, at.index), shown).toMatch(/(CORP|Users)\\j?$/);
        }
      }
    }
  });

  it("keeps the fired part and the end of a chain joined by newlines", () => {
    const lines = ["id", ..."abcdefgh".split("").map((c) => `echo ${c}${c}${c}${c}`), "cat /tmp/out.txt"];
    const shown = excerpt(`/x?q=a%0Acurl%20http://192.0.2.7/x%0A${lines.join("%0A")}`, "cmd");
    expect(shown).toContain("curl");
    expect(shown.endsWith("out.txt")).toBe(true);
    expect(shown.length).toBeLessThanOrEqual(60);
  });

  it.each([
    ["combined log", () => combined(TARGET)],
    ["combined log with a proxy trailer and long headers", () => squid(TARGET)],
    ["IIS", () => iis(QUERY)],
    ["network chain", () => chain(TARGET)],
  ])("%s: both labels stay visible in a bounded, balanced row", (_name, make) => {
    const row = make();
    expect(row).toContain("; curl");
    expect(row).toContain("; DELETE FROM");
    expect(row).toContain("' OR 1=1");
    expect(row.length).toBeLessThanOrEqual(600);
    balanced(row);
  });

  it("keeps the status and the proxy tags beside the longer match", () => {
    const row = squid(TARGET);
    expect(row).toContain("[status: 503]");
    expect(row).toContain("[proxy:");
  });

  it("holds its width and its quotes at every width", () => {
    const text = decodeRequestTarget(TARGET).decoded.slice(TARGET.indexOf("?") + 1);
    const at = text.indexOf("' OR");
    for (let width = 8; width <= 120; width++) {
      const shown = shownMatch(text, [[at, at + 8]], width);
      expect(shown.length, shown).toBeLessThanOrEqual(width);
      expect(even(shown, "'") && even(shown, '"'), shown).toBe(true);
      expect(shown.replace(/[…'"]+$/, ""), shown).not.toMatch(/[=:]$/);
    }
  });

  it("never shows a password that a cut would part, and keeps the rest of the row", () => {
    for (let pad = 0; pad <= 70; pad++) {
      for (const set of [`password='${"Zq7".repeat(8)}'`, `k=1 -password ${"Zq7".repeat(8)}`]) {
        const target = `/x?id=1;UPDATE users SET ${"n".repeat(pad)}, ${set}, ${"m=1, ".repeat(10)}z=2`;
        const shown = excerpt(target, "sqli");
        expect(shown.length, shown).toBeLessThanOrEqual(60);
        const row = maskForCut(`[match: "${shown}"] ${START}`);
        expect(row, shown).not.toContain("Zq7");
        expect(row, shown).toContain(START);
      }
    }
  });

  it("closes a value's quote in its own piece, not by the count over the whole cut", () => {
    for (let pad = 0; pad <= 70; pad++) {
      const target = `/x?id=1' OR 1=1;UPDATE users SET ${"n".repeat(pad)}, password='${"Zq7".repeat(8)}', ${"m=1, ".repeat(10)}z=2`;
      const shown = excerpt(target, "sqli");
      expect(shown.length, shown).toBeLessThanOrEqual(60);
      const row = maskForCut(`[match: "${shown}"] ${START}`);
      expect(row, shown).not.toContain("Zq7");
      expect(row, shown).toContain(START);
    }
  });

  it("never shows a clear piece of a case host, address or account", () => {
    const anonymizer = createAnonymizer(
      {
        enabled: true,
        redactSecrets: true,
        maskPublicIps: true,
        categories: { IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true, CARD: true },
      } as never,
      { hosts: ["websrv01.corp.example.com"], accounts: ["jdoe"], internalDomains: ["corp.example.com"] },
    );
    for (let pad = 0; pad <= 60; pad++) {
      for (const value of ["websrv01.corp.example.com", "10.20.30.40", "jdoe@corp.example.com"]) {
        const n = "n".repeat(pad);
        for (const target of [
          `/x?cmd=cmd /c ${n} http://${value}/a & type C:\\win.ini`,
          `/x?id=1;DELETE FROM t WHERE ${n} h='${value}' AND ${"m=1 AND ".repeat(8)}k='${value}'`,
        ]) {
          for (const m of signal(target).matches) {
            expect(anonymizer.apply(m.excerpt), m.excerpt).not.toMatch(
              /srv01|0\.30|30\.40|jdoe|\bjdo|corp\.ex/i,
            );
          }
        }
      }
    }
  });
});
