import { afterEach, describe, expect, it } from "vitest";
import {
  buildEnrichmentProviders,
  buildEnrichProviderDelayMap,
} from "../../src/composition/enrichmentProviders.js";
import { ALL_KNOWN_PROVIDERS } from "../../src/enrichment/providerCatalog.js";

const KEYS = ["DFIR_VPNDETECTION_KEY", "DFIR_ENRICH_DELAY_MS_VPNDETECTION"];
const saved = Object.fromEntries(KEYS.map((k) => [k, process.env[k]]));

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

describe("VPNDetection wiring", () => {
  const built = () => buildEnrichmentProviders().find((p) => p.name === "VPNDetection");

  it("is built only with a key, in external scope (off until enabled for a case)", () => {
    for (const k of KEYS) delete process.env[k];
    expect(built()).toBeUndefined();
    process.env.DFIR_VPNDETECTION_KEY = "  ";
    expect(built()).toBeUndefined();
    process.env.DFIR_VPNDETECTION_KEY = "test-key";
    expect(built()?.scope).toBe("external");
  });

  it("is in the picker's catalogue with the setting to add", () => {
    expect(ALL_KNOWN_PROVIDERS).toContainEqual({
      name: "VPNDetection",
      scope: "external",
      keyHint: "DFIR_VPNDETECTION_KEY",
    });
  });

  it("waits 1 s between lookups by default, and an explicit delay wins", () => {
    for (const k of KEYS) delete process.env[k];
    expect(buildEnrichProviderDelayMap()?.["VPNDetection"]).toBe(1000);
    process.env.DFIR_ENRICH_DELAY_MS_VPNDETECTION = "4000";
    expect(buildEnrichProviderDelayMap()?.["VPNDetection"]).toBe(4000);
  });
});
