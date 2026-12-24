import { beforeEach, describe, expect, it, vi } from "vitest";
import { ProviderPausedError, RateLimitError } from "../../src/enrichment/provider.js";
import { VpnDetectionProvider } from "../../src/enrichment/vpndetection.js";
import { fetchMock, jsonResponse, type FetchMock } from "../helpers/fetchMock.js";

// Shape of a real answer on a free key; the address is a documentation one.
const VPN = {
  ip: "203.0.113.7",
  is_bogon: false,
  is_vpn: true,
  is_relay: false,
  is_tor: false,
  is_anycast: false,
  relay: {},
  tor: {},
  location: { country: "SE", country_name: "Sweden" },
  asn: { asn: 64500, name: "Example Net", prefix: "203.0.113.0/24" },
  hostname: "vpn.example.net",
};
const IP = "203.0.113.7";
const KEY = "test-key-123";
const NOW = Date.UTC(2026, 11, 23, 10, 0, 0);
const HOUR = 3_600_000;
const WINDOW_END = Date.UTC(2027, 0, 4, 7, 0, 0);

const quota429 = () => jsonResponse({ error: "this organization's quota is used until it resets" }, 429);
const entitlement = (usage: Record<string, unknown> = {}) =>
  jsonResponse({
    plan: { key: "free" },
    usage: {
      requests: 50_000,
      quota: 50_000,
      hard_limit: 50_000,
      window_start: "2026-12-04T07:00:00Z",
      window_end: "2027-01-04T07:00:00Z",
      ...usage,
    },
  });

// Answers the lookup and the Entitlement endpoint apart, and counts each.
function api(lookup: () => Response, ent: () => Response = entitlement): FetchMock {
  return fetchMock(async (url) => (url.endsWith("/api/v1/entitlement") ? ent() : lookup()));
}
const calls = (f: FetchMock, path: string) => f.mock.calls.filter(([url]) => url.endsWith(path)).length;
const make = (fetchFn: FetchMock, now: () => number = () => NOW) =>
  new VpnDetectionProvider({ apiKey: KEY, fetchFn, now });

describe("VpnDetectionProvider", () => {
  beforeEach(() => VpnDetectionProvider.clearPauses());

  it("supports IP addresses only, external scope", () => {
    const p = make(api(() => jsonResponse(VPN)));
    expect((["ip", "domain", "url", "hash", "process"] as const).filter((k) => p.supports(k))).toEqual([
      "ip",
    ]);
    expect(p.scope).toBe("external");
  });

  it("shows only the true flags, dated, in the summary text and never as a tag", async () => {
    const r = await make(api(() => jsonResponse(VPN))).lookup("ip", IP);
    expect(r).toEqual({
      source: "VPNDetection",
      verdict: "unknown",
      score: "VPNDetection reports: VPN (checked 2026-12-23)",
      validity: { from: "2026-12-23T10:00:00.000Z", until: "2026-12-24T10:00:00.000Z" },
    });
  });

  it("stays context when every flag is true", async () => {
    const all = { ...VPN, is_tor: true, is_relay: true };
    const r = await make(api(() => jsonResponse(all))).lookup("ip", IP);
    expect(r).toMatchObject({
      verdict: "unknown",
      score: "VPNDetection reports: VPN, Tor, relay (checked 2026-12-23)",
    });
  });

  it("asks for a fresh check once a hit's validity has ended", () => {
    expect(make(api(() => jsonResponse(VPN))).refreshOnValidityEnd).toBe(true);
  });

  it("finds nothing when all three flags are false", async () => {
    const none = { ...VPN, is_vpn: false };
    expect(await make(api(() => jsonResponse(none))).lookup("ip", IP)).toBeNull();
  });

  it.each(["is_vpn", "is_tor", "is_relay"])(
    "is an error, not a miss, when %s is missing or not a boolean",
    async (flag) => {
      const missing: Record<string, unknown> = { ...VPN, is_vpn: false };
      delete missing[flag];
      for (const body of [missing, { ...VPN, [flag]: "false" }, { ...VPN, [flag]: null }])
        await expect(make(api(() => jsonResponse(body))).lookup("ip", IP)).rejects.toThrow(/not checked/);
    },
  );

  it("sends nothing for a value that is not an IP address or another kind", async () => {
    const f = api(() => jsonResponse(VPN));
    expect(await make(f).lookup("ip", "203.0.113.7/24")).toBeNull();
    expect(await make(f).lookup("domain", "example.com")).toBeNull();
    expect(f).not.toHaveBeenCalled();
  });

  describe("quota", () => {
    it("pauses until the window end Entitlement gives, then resumes, with no lookup in between", async () => {
      let now = NOW;
      const f = api(quota429);
      const p = make(f, () => now);
      const err = await p.lookup("ip", IP).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ProviderPausedError);
      expect((err as ProviderPausedError).resumeAt).toBe("2027-01-04T07:00:00.000Z");
      expect(p.pausedReason()).toBe(
        "VPNDetection quota used: not checked, VPNDetection resumes at 2027-01-04 07:00 UTC",
      );
      await expect(p.lookup("ip", IP)).rejects.toBeInstanceOf(ProviderPausedError);
      await expect(p.probe()).rejects.toBeInstanceOf(ProviderPausedError);
      expect([calls(f, IP), calls(f, "/api/v1/entitlement")]).toEqual([1, 1]);
      now = WINDOW_END;
      expect(p.pausedReason()).toBeUndefined();
      await expect(p.probe()).resolves.toBeUndefined();
      expect(f).toHaveBeenCalledTimes(2);
    });

    it("keeps the pause across a rebuild with the same key, and not for another key", async () => {
      const f = api(quota429);
      await expect(make(f).lookup("ip", IP)).rejects.toBeInstanceOf(ProviderPausedError);
      expect(make(f).pausedReason()).toContain("quota used");
      const other = new VpnDetectionProvider({ apiKey: "another-key", fetchFn: f, now: () => NOW });
      expect(other.pausedReason()).toBeUndefined();
    });

    it.each([
      ["answers 503", () => new Response("", { status: 503 })],
      ["answers something else", () => jsonResponse({ usage: { window_end: "soon" } })],
      [
        "cannot be reached",
        () => {
          throw new TypeError("fetch failed");
        },
      ],
    ])("stays paused while Entitlement %s, and asks again an hour later", async (_, broken) => {
      let now = NOW;
      let ent: () => Response = broken;
      const f = api(quota429, () => ent());
      const p = make(f, () => now);
      await expect(p.lookup("ip", IP)).rejects.toBeInstanceOf(ProviderPausedError);
      expect(p.pausedReason()).toContain("reset time is not known yet");
      now += HOUR - 1;
      await expect(p.probe()).rejects.toBeInstanceOf(ProviderPausedError);
      expect(calls(f, "/api/v1/entitlement")).toBe(1);
      now += 1;
      ent = entitlement;
      await expect(p.probe()).rejects.toThrow(/resumes at 2027-01-04 07:00 UTC/);
      expect([calls(f, IP), calls(f, "/api/v1/entitlement")]).toEqual([1, 2]);
    });

    it("keeps the known window end when a later Entitlement request fails", async () => {
      let now = NOW;
      let ent: () => Response = entitlement;
      const p = make(
        api(quota429, () => ent()),
        () => now,
      );
      await expect(p.lookup("ip", IP)).rejects.toBeInstanceOf(ProviderPausedError);
      now += HOUR;
      ent = () => new Response("", { status: 503 });
      await expect(p.probe()).rejects.toThrow(/resumes at 2027-01-04 07:00 UTC/);
    });

    it("resumes early when Entitlement says lookups are left (a plan changed mid-window)", async () => {
      let now = NOW;
      let ent: () => Response = entitlement;
      const p = make(
        api(quota429, () => ent()),
        () => now,
      );
      await expect(p.lookup("ip", IP)).rejects.toBeInstanceOf(ProviderPausedError);
      now += HOUR;
      ent = () => entitlement({ hard_limit: null });
      await expect(p.probe()).resolves.toBeUndefined();
      expect(p.pausedReason()).toBeUndefined();
    });

    it("never pauses for a whole new window when the old one ended during the lookup", async () => {
      const rolled = () => entitlement({ requests: 0, window_end: "2027-02-04T07:00:00Z" });
      const p = make(api(quota429, rolled));
      const err = await p.lookup("ip", IP).catch((e: unknown) => e);
      expect((err as ProviderPausedError).resumeAt).toBe(new Date(NOW + HOUR).toISOString());
    });

    it("treats a 429 with Retry-After as a normal rate limit", async () => {
      const f = api(() => new Response("{}", { status: 429, headers: { "retry-after": "7" } }));
      const p = make(f);
      const err = await p.lookup("ip", IP).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(RateLimitError);
      expect((err as RateLimitError).retryAfterMs).toBe(7000);
      expect(p.pausedReason()).toBeUndefined();
      expect(calls(f, "/api/v1/entitlement")).toBe(0);
    });

    it("probe() sends no request while the provider runs, and says so", async () => {
      const f = api(() => jsonResponse(VPN));
      const p = make(f);
      await p.probe();
      expect(p.probeSendsNoRequest).toBe(true);
      expect(f).not.toHaveBeenCalled();
    });
  });

  describe("key", () => {
    it("goes in the header only, on both endpoints, and redirects are refused", async () => {
      const f = api(quota429);
      await expect(make(f).lookup("ip", IP)).rejects.toThrow();
      expect(f).toHaveBeenCalledTimes(2);
      for (const [url, init] of f.mock.calls) {
        expect(url).not.toContain(KEY);
        expect(init?.headers).toMatchObject({ Authorization: `Bearer ${KEY}` });
        expect(init?.redirect).toBe("error");
      }
    });

    it("is never in an error: a refusal, a server error, a transport error that quotes the headers", async () => {
      const quoting = () => {
        throw new TypeError(`Headers.append: "Bearer ${KEY}" is an invalid header value`);
      };
      for (const [answer, text] of [
        [() => new Response(KEY, { status: 401 }), /HTTP 401\): check DFIR_VPNDETECTION_KEY/],
        [() => new Response(KEY, { status: 500 }), /HTTP 500/],
        [quoting, /network error or redirect/],
      ] as const) {
        const err = await make(api(answer))
          .lookup("ip", IP)
          .catch((e: unknown) => e as Error);
        expect((err as Error).message).toMatch(text);
        expect((err as Error).message).not.toContain(KEY);
      }
    });

    it("sends nothing with a key that is not a token, and names the setting, never the value", async () => {
      const fetchFn = vi.fn();
      const p = new VpnDetectionProvider({ apiKey: "bad\nkey", fetchFn });
      await expect(p.lookup("ip", IP)).rejects.toThrow("DFIR_VPNDETECTION_KEY is not valid");
      expect(fetchFn).not.toHaveBeenCalled();
    });
  });
});
