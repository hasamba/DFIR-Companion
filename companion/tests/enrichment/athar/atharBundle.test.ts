import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import { parseDocument } from "yaml";
import { bundledAtharDir, loadAtharRules } from "../../../src/enrichment/athar/ruleLoader.js";
import { evaluateRule, runExtract } from "../../../src/enrichment/athar/evaluate.js";
import { shodanServiceFields } from "../../../src/enrichment/athar/shodanFields.js";
import { fingerprintShodanServices, fingerprintVerdict } from "../../../src/enrichment/athar/fingerprint.js";
import { SHODAN_SUPPLIED } from "../../../src/enrichment/athar/fields.js";
import type { AtharRule, AtharRuleSet } from "../../../src/enrichment/athar/types.js";
import { attributesOf, buildCert, sha256Of } from "./buildCert.js";
import { caseToBanner } from "./bundleFixtures.js";
import { CA_ISSUED_PEM, SELF_SIGNED_PEM } from "./certFixtures.js";

function onlyUnsuppliedFields(rule: AtharRule): boolean {
  const fields = [...rule.selections.values()].flat(2).map((t) => t.field);
  return fields.length > 0 && fields.every((f) => !SHODAN_SUPPLIED.has(f) && !f.startsWith("http.headers."));
}

let set: AtharRuleSet;
beforeAll(() => {
  set = loadAtharRules({}, { warn: () => undefined });
});

describe("every bundled Athar rule's own tests, fed as Shodan records (#3168, AC2)", () => {
  it("passes every case whose fields Shodan can carry, and reports the counts", () => {
    const root = join(bundledAtharDir()!, "rules");
    const failures: string[] = [];
    const skipReasons = new Map<string, number>();
    let ran = 0;
    let rulesRun = 0;
    let extractedChecked = 0;
    for (const rule of set.rules) {
      const doc = parseDocument(readFileSync(join(root, rule.path), "utf8"), {
        schema: "failsafe",
      }).toJS() as {
        tests?: Array<Record<string, unknown>>;
      };
      let any = false;
      for (const c of doc.tests ?? []) {
        const built = caseToBanner(c);
        if ("skip" in built) {
          skipReasons.set(
            built.skip.replace(/field \S+/, "field"),
            (skipReasons.get(built.skip.replace(/field \S+/, "field")) ?? 0) + 1,
          );
          continue;
        }
        any = true;
        ran++;
        const f = shodanServiceFields(built.banner);
        const got = evaluateRule(rule, f);
        const want = c.expect === "match";
        // Shodan cannot record that a service has NO favicon or body: the fixture's "absent" stays
        // unknown there, by design. Such a case is counted, and must match once the absence is given.
        if (want && got === "unknown" && f.unknown.size) {
          const recorded = { ...f, unknown: new Set<string>() };
          if (evaluateRule(rule, recorded) === true) {
            skipReasons.set(
              "needs a recorded absence",
              (skipReasons.get("needs a recorded absence") ?? 0) + 1,
            );
            continue;
          }
        }
        // A rule decided only by fields Shodan never publishes (a body SHA-256: Shodan's body can be
        // cut, so it cannot prove a hash) stays unknown on Shodan data by design (#3168 AC3).
        if (want && got === "unknown" && onlyUnsuppliedFields(rule)) {
          const reason = "decidable only by a field Shodan does not supply";
          skipReasons.set(reason, (skipReasons.get(reason) ?? 0) + 1);
          continue;
        }
        if ((got === true) !== want)
          failures.push(
            `${rule.path} :: ${String(c.name)} — expected ${String(c.expect)}, got ${String(got)}`,
          );
        if (want && got === true && c.extracted && typeof c.extracted === "object") {
          extractedChecked++;
          const ex = runExtract(rule, f);
          for (const [k, v] of Object.entries(c.extracted as Record<string, unknown>))
            if (ex[k] !== String(v))
              failures.push(`${rule.path} :: ${String(c.name)} — extracted ${k}=${ex[k]} want ${String(v)}`);
        }
      }
      if (any) rulesRun++;
    }
    console.log(
      `[athar] rules loaded ${set.rules.length}, active-only ${set.activeOnly.length}, skipped ${set.skipped.length}; ` +
        `rules with a runnable case ${rulesRun}; cases run ${ran}; extracted checked ${extractedChecked}; ` +
        `cases skipped ${[...skipReasons].map(([r, n]) => `${r}: ${n}`).join(", ")}`,
    );
    expect(failures).toEqual([]);
    expect(rulesRun).toBeGreaterThan(150);
    expect(ran).toBeGreaterThan(400);
    expect(extractedChecked).toBeGreaterThan(20);
  });

  it("pins the files skipped at load and the rules left out as active-only", () => {
    expect(set.skipped.map((s) => s.path).sort()).toEqual([
      "c2/sectoprat_http_dec26.yml",
      "offensive-tool/interactsh_body_nov26.yml",
    ]);
    expect(set.activeOnly.length).toBe(30);
    expect(set.rules.length).toBe(368);
  });

  it("a rule whose only selection is a body SHA-256 produces no match and no error (AC3)", () => {
    const viper = set.rules.find((r) => r.path === "c2/viper_hashes_dec26.yml")!;
    expect(viper).toBeDefined();
    const f = shodanServiceFields({
      port: 443,
      http: { title: "VIPER", html: "<html></html>", headers: {} },
    });
    expect(evaluateRule(viper, f)).not.toBe(true);
  });

  it("names an ARTEX console from a Shodan title with the rule author (AC1)", () => {
    const fps = fingerprintShodanServices(set, [
      {
        port: 443,
        transport: "tcp",
        timestamp: "2026-11-25T08:00:00.000000",
        http: { title: "ARTEX — Autonomous Penetration Testing Console", headers: {} },
      },
    ]);
    const artex = fps.find((f) => f.family === "artex")!;
    expect(artex).toBeDefined();
    expect(artex.author).toBeTruthy();
    expect(artex.ruleUrl).toMatch(
      /^https:\/\/github\.com\/Athar-HQ\/Athar\/blob\/8bcad6ddab8547c045b692050753219f1b14f83b\/rules\//,
    );
    expect(artex.licence).toBe("Detection Rule License 1.1");
  });

  it("names a Virga C2 web UI from a Shodan title, credits the author and calls it suspicious (#3628)", () => {
    const fps = fingerprintShodanServices(set, [
      {
        port: 8080,
        transport: "tcp",
        timestamp: "2026-12-12T08:00:00.000000",
        http: { title: "Virga C2 - Web UI", headers: {} },
      },
    ]);
    const virga = fps.find((f) => f.family === "virga")!;
    expect(virga).toBeDefined();
    expect(virga.category).toBe("c2");
    expect(virga.confidence).toBe("high");
    expect(virga.author).toBe("Gameel Ali (@MalGamy12)");
    expect(virga.ruleUrl).toBe(
      "https://github.com/Athar-HQ/Athar/blob/8bcad6ddab8547c045b692050753219f1b14f83b/rules/c2/virga_title_dec26.yml",
    );
    expect(fingerprintVerdict(fps)).toBe("suspicious");
  });

  it("names a ROOFDECK certificate issuer as a medium c2 match that does not make the host suspicious (#3628)", () => {
    // The issuer CN is read from the bundled rule, not restated here.
    const rule = set.rules.find((r) => r.path === "c2/roofdeck_mkcert_issuer_dec26.yml")!;
    expect(rule).toBeDefined();
    const term = [...rule.selections.values()].flat(2).find((t) => t.field === "tls.cert.issuer.cn")!;
    const fps = fingerprintShodanServices(set, [
      {
        port: 443,
        transport: "tcp",
        timestamp: "2026-12-12T08:00:00.000000",
        ssl: { cert: { issuer: { CN: term.values[0] }, subject: { CN: "example.test" } } },
      },
    ]);
    const roofdeck = fps.find((f) => f.family === "roofdeck")!;
    expect(roofdeck).toBeDefined();
    expect(roofdeck.confidence).toBe("medium");
    expect(fingerprintVerdict(fps)).toBe("unknown");
  });

  it("names a console that only the #4336 re-sync knows, and calls it suspicious", () => {
    const fps = fingerprintShodanServices(set, [
      {
        port: 443,
        transport: "tcp",
        timestamp: "2026-12-26T08:00:00.000000",
        http: {
          title: "ENDGAME C2",
          html: "<style>#agents-table-wrap{} #console-prompt-label{}</style>",
          headers: {},
        },
      },
    ]);
    expect(fps.map((f) => f.family)).toContain("endgame");
    expect(fingerprintVerdict(fps)).toBe("suspicious");
  });

  // The re-synced rule also asks for a self-signed certificate. Without that field from Shodan's
  // chain it could never match, and a server found before the re-sync would be lost.
  it("still names a public C2 profile certificate, only when it is self-signed (#4336)", () => {
    const profile = (pem: string) => {
      const cert = new X509Certificate(pem);
      const names = (dn: string) =>
        Object.fromEntries(dn.split("\n").map((l) => l.split("=", 2) as [string, string]));
      return fingerprintShodanServices(set, [
        {
          port: 443,
          transport: "tcp",
          timestamp: "2026-12-26T08:00:00.000000",
          ssl: {
            cert: {
              subject: names(cert.subject),
              issuer: names(cert.issuer),
              fingerprint: { sha256: cert.fingerprint256.replace(/:/g, "").toLowerCase() },
            },
            chain: [pem],
          },
        },
      ]).filter((f) => f.ruleUrl?.endsWith("/c2/cobaltstrike_profile_certs_dec26.yml"));
    };
    const found = profile(SELF_SIGNED_PEM);
    expect(found.map((f) => [f.category, f.confidence])).toEqual([["c2", "medium"]]);
    expect(fingerprintVerdict(found)).toBe("unknown"); // upstream lowered it from high to medium
    expect(profile(CA_ISSUED_PEM)).toEqual([]);
  });

  it("names a C2 server whose rule reads the full certificate name, and calls it suspicious", () => {
    const pem = buildCert({ subject: attributesOf("OU=Tuoni,O=ShellDot,L=Tallinn,C=Estonia") });
    const fps = fingerprintShodanServices(set, [
      {
        port: 443,
        transport: "tcp",
        timestamp: "2026-12-26T08:00:00.000000",
        ssl: {
          cert: { subject: { OU: "Tuoni", O: "ShellDot" }, fingerprint: { sha256: sha256Of(pem) } },
          chain: [pem],
        },
      },
    ]);
    expect(fps.map((f) => f.family)).toContain("tuoni");
    expect(fingerprintVerdict(fps)).toBe("suspicious");
  });
});
