import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildEnrichmentProviders,
  buildEnrichProviderDelayMap,
} from "../../src/composition/enrichmentProviders.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { NetApiProvider } from "../../src/enrichment/netapi.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { fetchMock } from "../helpers/fetchMock.js";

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
    expect(netapi?.probeSendsNoRequest).toBe(true);
  });
});

// #4019: NetAPI's probe() sends no request, so /enrich-health must not report it as probed.
describe("NetAPI in /enrich-health", () => {
  afterEach(() => NetApiProvider.clearPauses());

  const health = async (netapi: NetApiProvider) => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-netapi-health-")));
    const app = createApp(store, { stateStore: new StateStore(store), enrichmentProviders: [netapi] });
    const res = await request(app).get("/enrich-health");
    expect(res.status).toBe(200);
    return res.body.providers[0];
  };

  it("reports a running NetAPI as up but not probed, with no request", async () => {
    const fetchFn = fetchMock(async () => new Response("{}"));
    expect(await health(new NetApiProvider({ fetchFn }))).toMatchObject({
      name: "NetAPI",
      probed: false,
      ok: true,
    });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("reports a paused NetAPI as down with the reason, still not probed", async () => {
    const fetchFn = fetchMock(
      async () => new Response("", { status: 429, headers: { "retry-after": "3600" } }),
    );
    const netapi = new NetApiProvider({ fetchFn });
    await expect(netapi.lookup("ip", "203.0.113.7")).rejects.toThrow(/daily limit/);
    const h = await health(netapi);
    expect(h).toMatchObject({ probed: false, ok: false });
    expect(h.detail).toContain("NetAPI daily limit reached");
    expect(fetchFn).toHaveBeenCalledTimes(1); // the lookup only
  });
});
