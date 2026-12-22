import { afterEach, describe, expect, it } from "vitest";
import {
  buildEnrichmentProviders,
  buildEnrichProviderDelayMap,
} from "../../src/composition/enrichmentProviders.js";

const KEYS = [
  "DFIR_NETAPI_KEY",
  "DFIR_NETAPI_URL",
  "DFIR_NETAPI_VALIDITY_HOURS",
  "DFIR_ENRICH_DELAY_MS_NETAPI",
];
const saved = Object.fromEntries(KEYS.map((k) => [k, process.env[k]]));

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

describe("NetAPI wiring", () => {
  it("paces NetAPI below its limits: 2.5 s keyless, 1.5 s with a key, an explicit delay wins", () => {
    for (const k of KEYS) delete process.env[k];
    expect(buildEnrichProviderDelayMap()?.["NetAPI"]).toBe(2500);
    process.env.DFIR_NETAPI_KEY = "nk_test";
    expect(buildEnrichProviderDelayMap()?.["NetAPI"]).toBe(1500);
    process.env.DFIR_ENRICH_DELAY_MS_NETAPI = "4000";
    expect(buildEnrichProviderDelayMap()?.["NetAPI"]).toBe(4000);
  });

  it("builds the keyless provider by default, in external scope (off until enabled for a case)", () => {
    for (const k of KEYS) delete process.env[k];
    const netapi = buildEnrichmentProviders().find((p) => p.name === "NetAPI");
    expect(netapi?.scope).toBe("external");
    expect(netapi?.pausedReason?.()).toBeUndefined();
  });
});
