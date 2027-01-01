import { describe, expect, it } from "vitest";
import {
  countEnrichableWork,
  enrichIocs,
  hasEnrichableWork,
  hasUnmarkedInternalName,
} from "../../src/enrichment/enrichService.js";
import { INTERNAL_NAME_CHECK, internalNameCheck } from "../../src/enrichment/internalName.js";
import type { EnrichmentProvider } from "../../src/enrichment/provider.js";
import type { IOC } from "../../src/analysis/stateTypes.js";

const ioc = (value: string, type: IOC["type"] = "domain", over: Partial<IOC> = {}): IOC => ({
  id: value,
  firstSeen: "t0",
  value,
  type,
  ...over,
});
const provider = (name: string, scope: "external" | "local", asked: string[]): EnrichmentProvider => ({
  name,
  scope,
  supports: (kind) => kind === "domain" || kind === "url",
  lookup: async (_kind, value) => {
    asked.push(`${name} ${value}`);
    return null;
  },
});
const HOSTS = ["ACME-WS01.acme.example", "10.0.0.5", "ACME-DC01"];
const run = (iocs: IOC[], providers: EnrichmentProvider[]) =>
  enrichIocs(iocs, {
    providers,
    isInternalName: internalNameCheck(HOSTS),
    sleep: async () => {},
    now: () => "2027-01-01T00:00:00Z",
  });

describe("internalNameCheck", () => {
  const internal = internalNameCheck(HOSTS);
  it.each([
    ["ACME-WKS-01.initech.local", "domain"],
    ["intranet.corp", "domain"],
    ["ACME-DC01", "domain"],
    ["acme-ws01.acme.example.", "domain"],
    ["files.acme.example", "domain"],
    ["acme.example", "domain"],
    ["https://files.acme.example/share", "url"],
    ["http://ACME-DC01/admin", "url"],
  ] as const)("holds %s", (value, type) => expect(internal({ value, type })).toBe(true));

  it.each([
    ["c2.evil.example", "domain"],
    ["notacme.example", "domain"],
    ["acme.example.evil.example", "domain"],
    ["https://c2.evil.example/acme.example", "url"],
    ["http://203.0.113.9/a", "url"],
    ["ACME-DC01", "process"],
  ] as const)("does not hold %s (%s)", (value, type) => expect(internal({ value, type })).toBe(false));

  it("learns nothing about neighbours from a shared host or a public suffix", () => {
    const check = internalNameCheck(["acme.azurewebsites.net", "acme.co.uk", "contoso.example"]);
    expect(check(ioc("acme.azurewebsites.net"))).toBe(true);
    expect(check(ioc("evil.azurewebsites.net"))).toBe(false);
    expect(check(ioc("evil.co.uk"))).toBe(false);
    expect(check(ioc("evil.example"))).toBe(false);
  });
});

describe("enrichment of internal names", () => {
  it("asks outside services about the public name only, and the customer's own service about both", async () => {
    const asked: string[] = [];
    await run(
      [ioc("files.acme.example"), ioc("c2.evil.example")],
      [provider("Outside", "external", asked), provider("MISP", "local", asked)],
    );
    expect(asked.sort()).toEqual([
      "MISP c2.evil.example",
      "MISP files.acme.example",
      "Outside c2.evil.example",
    ]);
  });

  it("says on the indicator why it was not looked up, and does not take a slot of the cap", async () => {
    const asked: string[] = [];
    const { iocs, summary } = await run(
      [ioc("files.acme.example"), ioc("c2.evil.example")],
      [provider("Outside", "external", asked)],
    );
    expect(iocs[0].intelChecks?.[INTERNAL_NAME_CHECK]?.outcome).toBe("not-queried");
    expect(iocs[0].enrichedBy).toBeUndefined();
    expect(iocs[1].intelChecks?.[INTERNAL_NAME_CHECK]).toBeUndefined();
    expect(summary.queried).toBe(1);
  });

  it("holds an internal name back under force and without a host list", async () => {
    const asked: string[] = [];
    await enrichIocs([ioc("dc.initech.local")], {
      providers: [provider("Outside", "external", asked)],
      force: true,
      sleep: async () => {},
    });
    expect(asked).toEqual([]);
  });

  it("drops the note once the name no longer counts as internal and is looked up", async () => {
    const marked = ioc("c2.evil.example", "domain", {
      intelChecks: { [INTERNAL_NAME_CHECK]: { outcome: "not-queried", at: "t0" } },
    });
    const { iocs } = await run([marked], [provider("Outside", "external", [])]);
    expect(iocs[0].intelChecks?.[INTERNAL_NAME_CHECK]).toBeUndefined();
    expect(iocs[0].enrichedBy).toEqual(["Outside"]);
  });

  it("counts no work for it, and asks for one run to write the note", () => {
    const outside = [provider("Outside", "external", [])];
    const check = internalNameCheck(HOSTS);
    const name = ioc("files.acme.example");
    expect(countEnrichableWork([name], outside, check)).toBe(0);
    expect(hasEnrichableWork([name], outside, check)).toBe(false);
    expect(hasUnmarkedInternalName([name], outside, check)).toBe(true);
    const noted = { ...name, intelChecks: { [INTERNAL_NAME_CHECK]: { outcome: "not-queried", at: "t" } } };
    expect(hasUnmarkedInternalName([noted as IOC], outside, check)).toBe(false);
    expect(hasUnmarkedInternalName([name], [provider("MISP", "local", [])], check)).toBe(false);
  });
});
