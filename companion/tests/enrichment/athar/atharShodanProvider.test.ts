import { beforeAll, describe, expect, it } from "vitest";
import { fetchMock, jsonResponse } from "../../helpers/fetchMock.js";
import { ShodanProvider } from "../../../src/enrichment/shodan.js";
import { enrichIocs } from "../../../src/enrichment/enrichService.js";
import { loadAtharRules } from "../../../src/enrichment/athar/ruleLoader.js";
import type { AtharRuleSet } from "../../../src/enrichment/athar/types.js";
import type { EnrichmentResult } from "../../../src/enrichment/provider.js";
import { fingerprintOf } from "../../../src/analysis/intelHistory.js";
import { fingerprintShodanServices } from "../../../src/enrichment/athar/fingerprint.js";
import type { IOC } from "../../../src/analysis/stateTypes.js";

let rules: AtharRuleSet;
beforeAll(() => {
  rules = loadAtharRules({}, { warn: () => undefined });
});

const ARTEX_HOST = {
  ip_str: "203.0.113.7",
  ports: [443],
  data: [
    {
      port: 443,
      transport: "tcp",
      timestamp: "2026-11-25T08:00:00.000000",
      product: "nginx",
      http: {
        status: 200,
        title: "ARTEX — Autonomous Penetration Testing Console",
        headers: { server: "nginx" },
      },
    },
  ],
};
const SLIVER_HOST = {
  ip_str: "203.0.113.8",
  data: [
    {
      port: 31337,
      transport: "tcp",
      timestamp: "2026-11-26T08:00:00.000000",
      data: "",
      ssl: { cert: { subject: { CN: "multiplayer" }, issuer: { CN: "operators" } } },
    },
  ],
};

const asList = (r: EnrichmentResult | EnrichmentResult[] | null): EnrichmentResult[] =>
  Array.isArray(r) ? r : r ? [r] : [];

describe("Shodan lookup with Athar fingerprinting (#3168)", () => {
  it("adds an Athar (via Shodan) row next to the Shodan row from the one host record (AC1)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(ARTEX_HOST));
    const sh = new ShodanProvider({ apiKey: "k", fetchFn, atharRules: () => rules });
    const rows = asList(await sh.lookup("ip", "203.0.113.7"));
    expect(rows.map((r) => r.source)).toEqual(["Shodan", "Athar (via Shodan)"]);
    const athar = rows[1];
    expect(athar.verdict).toBe("unknown"); // offensive-tool: context only
    const fp = athar.fingerprints!.find((f) => f.family === "artex")!;
    expect(fp.author).toBeTruthy();
    expect(athar.score).toContain(fp.author!);
    expect(fp.ruleUrl).toMatch(/^https:\/\/github\.com\/Athar-HQ\/Athar\/blob\/[0-9a-f]{40}\/rules\//);
    expect(fp.licence).toBe("Detection Rule License 1.1");
    expect(athar.note).toMatch(/not a live check/);
  });

  it("makes exactly one outbound request: the Shodan host call (AC10)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(SLIVER_HOST));
    const sh = new ShodanProvider({ apiKey: "k", fetchFn, atharRules: () => rules });
    const rows = asList(await sh.lookup("ip", "203.0.113.8"));
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(new URL(fetchFn.mock.calls[0][0]).pathname).toBe("/shodan/host/203.0.113.8");
    // A Sliver multiplayer certificate is a high-confidence C2 match.
    expect(rows.find((r) => r.source === "Athar (via Shodan)")?.verdict).toBe("suspicious");
  });

  it("returns the Athar row alone when the record holds nothing else (title-only service)", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({
        data: [{ port: 80, http: { title: "ARTEX — Autonomous Penetration Testing Console" } }],
      }),
    );
    const rows = asList(
      await new ShodanProvider({ apiKey: "k", fetchFn, atharRules: () => rules }).lookup("ip", "203.0.113.9"),
    );
    expect(rows.map((r) => r.source)).toEqual(["Athar (via Shodan)"]);
  });

  it("keeps the plain Shodan result when nothing matches, and a 404 stays a miss", async () => {
    const plain = fetchMock(async () =>
      jsonResponse({ ports: [22], data: [{ port: 22, product: "OpenSSH", data: "SSH-2.0-OpenSSH_9.6" }] }),
    );
    const r = await new ShodanProvider({ apiKey: "k", fetchFn: plain, atharRules: () => rules }).lookup(
      "ip",
      "203.0.113.10",
    );
    expect(Array.isArray(r)).toBe(false);
    expect((r as EnrichmentResult).source).toBe("Shodan");
    const missing = fetchMock(async () => jsonResponse({ error: "No information available" }, 404));
    expect(
      await new ShodanProvider({ apiKey: "k", fetchFn: missing, atharRules: () => rules }).lookup(
        "ip",
        "203.0.113.11",
      ),
    ).toBeNull();
  });

  it("stores both rows through enrichment, with the Athar row owned by Shodan; a re-check changes nothing", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(SLIVER_HOST));
    const sh = new ShodanProvider({ apiKey: "k", fetchFn, atharRules: () => rules });
    const ioc: IOC = { id: "i1", type: "ip", value: "203.0.113.8", firstSeen: "2026-11-27T00:00:00Z" };
    const noSleep = async () => undefined;
    const first = await enrichIocs([ioc], {
      providers: [sh],
      sleep: noSleep,
      now: () => "2026-12-01T00:00:00Z",
    });
    const stored = first.iocs[0].enrichments!.find((e) => e.source === "Athar (via Shodan)")!;
    expect(stored).toMatchObject({ provider: "Shodan", verdict: "suspicious", status: "live" });
    expect(stored.fingerprints?.[0]).toMatchObject({ family: "sliver", port: 31337 });
    expect(first.iocs[0].enrichedBy).toContain("Shodan");
    // Already checked: no second request, no second row.
    const second = await enrichIocs(first.iocs, {
      providers: [sh],
      sleep: noSleep,
      now: () => "2026-12-02T00:00:00Z",
    });
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(second.iocs[0].enrichments!.filter((e) => e.source === "Athar (via Shodan)")).toHaveLength(1);
    // A forced re-check (the way an older Shodan row picks up fingerprints) adds the row and
    // coalesces onto the same history record when nothing changed.
    const forced = await enrichIocs(second.iocs, {
      providers: [sh],
      sleep: noSleep,
      force: true,
      now: () => "2026-12-03T00:00:00Z",
    });
    expect(forced.iocs[0].enrichments!.filter((e) => e.source === "Athar (via Shodan)")).toHaveLength(1);
    const hist = forced.iocs[0].intelHistory!.filter((h) => h.source === "Athar (via Shodan)");
    expect(hist).toHaveLength(1);
    expect(hist[0].checkCount).toBe(2);
  });

  it("treats a change in the fingerprints as a new history state", () => {
    const base = { source: "Athar (via Shodan)", verdict: "unknown" as const, fetchedAt: "x" };
    const a = fingerprintOf({
      ...base,
      fingerprints: [
        { ruleId: "r", ruleTitle: "t", rulePath: "p", category: "c2", confidence: "high", port: 443 },
      ],
    });
    const b = fingerprintOf({
      ...base,
      fingerprints: [
        { ruleId: "r", ruleTitle: "t", rulePath: "p", category: "c2", confidence: "high", port: 8443 },
      ],
    });
    expect(a).not.toBe(b);
    // A row without fingerprints keeps the fingerprint it always had.
    expect(fingerprintOf(base)).toBe(fingerprintOf({ ...base, fingerprints: [] }));
  });
});

describe("degraded Shodan records (#3168)", () => {
  it("an empty or half-empty service matches no bundled rule", () => {
    const degraded = [
      {},
      { port: 80 },
      { port: 80, http: null },
      { port: 80, http: {} },
      { port: 80, http: { title: "", headers: {} } },
      { port: 80, http: { status: 404, headers: {} } },
      { port: 443, ssl: {} },
      { port: 443, ssl: { cert: {} } },
      { port: 22, data: "" },
    ];
    const fps = fingerprintShodanServices(rules, degraded);
    expect(fps.map((f) => `${f.port}: ${f.rulePath}`)).toEqual([]);
  });

  it("a failure inside the rules keeps the Shodan row and reports the error", async () => {
    const errors: unknown[] = [];
    const sh = new ShodanProvider({
      apiKey: "k",
      fetchFn: fetchMock(async () => jsonResponse(ARTEX_HOST)),
      atharRules: () => {
        throw new Error("rules broke");
      },
      onAtharError: (e) => errors.push(e),
    });
    const rows = asList(await sh.lookup("ip", "203.0.113.7"));
    expect(rows.map((r) => r.source)).toEqual(["Shodan"]);
    expect(errors).toHaveLength(1);
  });
});
