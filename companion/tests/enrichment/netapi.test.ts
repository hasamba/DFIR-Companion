import { describe, it, expect, vi, beforeEach } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { NetApiProvider } from "../../src/enrichment/netapi.js";
import { ProviderPausedError, RateLimitError } from "../../src/enrichment/provider.js";

// Shape of a real compromised-check answer; values are documentation addresses / names.
const LISTED_IP = {
  value: "203.0.113.7",
  type: "ip",
  listed_now: true,
  listed_ever: true,
  matched_value: "203.0.113.7",
  first_seen: "2026-12-10",
  last_seen: "2026-12-19 13:55:24 UTC",
  block_reason: "NetAPI network sensors: brute force",
  threat_type: null,
  lists: { page: "https://netapi.com/compromised-ips/" },
};

const CERT_PL_DOMAIN = {
  value: "phish.example",
  type: "domain",
  listed_now: true,
  listed_ever: true,
  matched_value: "phish.example",
  first_seen: "2026-06-26",
  last_seen: "2026-12-20 01:06:56 UTC",
  block_reason: "hole.cert.pl",
  threat_type: "cert-polska",
  lists: { page: "https://netapi.com/compromised-urls/" },
};

const NOT_LISTED = {
  value: "example.com",
  type: "domain",
  listed_now: false,
  listed_ever: false,
  first_seen: null,
  last_seen: null,
  block_reason: null,
  threat_type: null,
};

// 2026-12-21 10:00:00 UTC
const NOW = Date.UTC(2026, 11, 21, 10, 0, 0);
const clock = () => NOW;

function dailyLimit(retryAfter?: string): Response {
  return new Response(
    JSON.stringify({
      error: { code: "rate_limited", message: "Daily limit of 1000 requests reached" },
      limit: { group: "point", tier: "anon", per_minute: 30, per_day: 1000 },
      used: { last_minute: 3, today: 1000 },
    }),
    {
      status: 429,
      headers: { "content-type": "application/json", ...(retryAfter ? { "retry-after": retryAfter } : {}) },
    },
  );
}

describe("NetApiProvider", () => {
  beforeEach(() => NetApiProvider.clearPauses());

  it("supports ip and domain only, external scope", () => {
    const p = new NetApiProvider({ fetchFn: vi.fn() });
    expect(p.supports("ip")).toBe(true);
    expect(p.supports("domain")).toBe(true);
    expect(p.supports("hash")).toBe(false);
    expect(p.supports("url")).toBe(false);
    expect(p.scope).toBe("external");
  });

  it("gives a listed IP as context only (no verdict), with its dates, validity, list page and credit", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(LISTED_IP));
    const r = await new NetApiProvider({ fetchFn, now: clock }).lookup("ip", "203.0.113.7");
    expect(r).toMatchObject({
      source: "NetAPI",
      verdict: "unknown",
      score: "attacked NetAPI sensors in the last 48 h",
      originKind: "first-party",
      origins: ["NetAPI"],
      link: "https://netapi.com/compromised-ips/",
      temporal: { observedFrom: "2026-12-10", observedTo: "2026-12-19T13:55:24Z" },
      validity: { from: "2026-12-21T10:00:00.000Z", until: "2026-12-22T10:00:00.000Z" },
    });
    expect(r!.licence).toMatch(/CC BY 4\.0 \(https:\/\/creativecommons\.org\/licenses\/by\/4\.0\/\)/);
    expect(r!.tags).toContain("NetAPI network sensors: brute force");
    expect(String(fetchFn.mock.calls[0][0])).toBe(
      "https://netapi.com/api-json/?method=compromised-check&value=203.0.113.7",
    );
  });

  it("gives an IP listed in the last 30 days as context too", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ ...LISTED_IP, listed_now: false }));
    const r = await new NetApiProvider({ fetchFn }).lookup("ip", "203.0.113.7");
    expect(r).toMatchObject({ verdict: "unknown", score: "attacked NetAPI sensors in the last 30 days" });
  });

  it("calls a current listing of the exact domain malicious and credits CERT Polska for a relayed one", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(CERT_PL_DOMAIN));
    const r = await new NetApiProvider({ fetchFn }).lookup("domain", "phish.example");
    expect(r).toMatchObject({
      verdict: "malicious",
      score: "listed now",
      originKind: "relay",
      origins: ["CERT Polska"],
    });
    expect(r!.tags).toEqual(["cert-polska", "hole.cert.pl"]);
    expect(r!.licence).toContain("list by CERT Polska");
  });

  it("gives a parent-domain match as context, never a verdict", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({ ...CERT_PL_DOMAIN, value: "login.phish.example", matched_value: "phish.example" }),
    );
    const r = await new NetApiProvider({ fetchFn }).lookup("domain", "login.phish.example");
    expect(r).toMatchObject({ verdict: "unknown", score: "parent domain phish.example listed now" });
  });

  it("gives a domain listed only in the past as context", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ ...CERT_PL_DOMAIN, listed_now: false }));
    const r = await new NetApiProvider({ fetchFn }).lookup("domain", "phish.example");
    expect(r).toMatchObject({ verdict: "unknown", score: "listed in the past" });
  });

  it("returns null when the value is not in the feed", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(NOT_LISTED));
    expect(await new NetApiProvider({ fetchFn }).lookup("domain", "example.com")).toBeNull();
  });

  it("treats a 404 as an error (a wrong base URL), never as a checked miss", async () => {
    const fetchFn = fetchMock(async () => new Response("not found", { status: 404 }));
    await expect(new NetApiProvider({ fetchFn }).lookup("domain", "example.com")).rejects.toThrow(
      /NetAPI HTTP 404/,
    );
  });

  it("never calls a parent listing the queried name, whatever the answer echoes as value", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({ ...CERT_PL_DOMAIN, value: "phish.example", matched_value: "phish.example" }),
    );
    const r = await new NetApiProvider({ fetchFn }).lookup("domain", "login.phish.example");
    expect(r).toMatchObject({ verdict: "unknown", score: "parent domain phish.example listed now" });
  });

  it("returns null on 400 (not a valid IP / domain)", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse(
        { error: { code: "invalid_value", message: "Not a valid domain name or IP address." } },
        400,
      ),
    );
    expect(await new NetApiProvider({ fetchFn }).lookup("domain", "not_a_domain")).toBeNull();
  });

  it("treats a malformed answer as an error, not a verdict", async () => {
    const noFlags = fetchMock(async () => jsonResponse({ value: "203.0.113.7" }));
    await expect(new NetApiProvider({ fetchFn: noFlags }).lookup("ip", "203.0.113.7")).rejects.toThrow(
      /malformed/,
    );
    const html = fetchMock(async () => new Response("<html>maintenance</html>", { status: 200 }));
    await expect(new NetApiProvider({ fetchFn: html }).lookup("ip", "203.0.113.7")).rejects.toThrow(
      /invalid JSON/,
    );
  });

  it("throws a RateLimitError on the per-minute 429 and a plain error on 5xx", async () => {
    const limited = fetchMock(
      async () => new Response("", { status: 429, headers: { "retry-after": "60" } }),
    );
    const p = new NetApiProvider({ fetchFn: limited });
    await expect(p.lookup("ip", "203.0.113.7")).rejects.toBeInstanceOf(RateLimitError);
    expect(p.pausedReason()).toBeUndefined();
    const down = fetchMock(async () => new Response("", { status: 503 }));
    await expect(new NetApiProvider({ fetchFn: down }).lookup("ip", "203.0.113.7")).rejects.toThrow(
      /NetAPI HTTP 503/,
    );
  });

  it("probe() sends no request, and the provider says so (#4019)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(NOT_LISTED));
    const p = new NetApiProvider({ fetchFn, now: clock });
    await p.probe();
    expect(fetchFn).not.toHaveBeenCalled();
    expect(p.probeSendsNoRequest).toBe(true);
  });

  it("pauses on the daily 429 until 00:00 UTC: no more requests, probe() down, then resumes", async () => {
    let now = NOW;
    const fetchFn = fetchMock(async () => dailyLimit());
    const p = new NetApiProvider({ fetchFn, now: () => now });
    const err = await p.lookup("ip", "203.0.113.7").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProviderPausedError);
    expect(err).not.toBeInstanceOf(RateLimitError);
    expect((err as ProviderPausedError).resumeAt).toBe("2026-12-22T00:00:00.000Z");
    expect(p.pausedReason()).toBe(
      "NetAPI daily limit reached: not checked, NetAPI resumes at 2026-12-22 00:00 UTC",
    );
    await expect(p.probe()).rejects.toBeInstanceOf(ProviderPausedError);
    // A rebuilt provider (settings reload) with the same base and key keeps the pause.
    const rebuilt = new NetApiProvider({ fetchFn, now: () => now });
    await expect(rebuilt.lookup("domain", "phish.example")).rejects.toBeInstanceOf(ProviderPausedError);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    // After the reset NetAPI runs again.
    now = Date.UTC(2026, 11, 22, 0, 0, 1);
    expect(p.pausedReason()).toBeUndefined();
    await expect(p.probe()).resolves.toBeUndefined();
  });

  it("never pauses for less than the reset when the body says the daily limit and Retry-After is short", async () => {
    const fetchFn = fetchMock(async () => dailyLimit("60"));
    const p = new NetApiProvider({ fetchFn, now: clock });
    await expect(p.lookup("ip", "203.0.113.7")).rejects.toBeInstanceOf(ProviderPausedError);
    expect(p.pausedReason()).toContain("2026-12-22 00:00 UTC");
  });

  it("pauses until 00:00 UTC when the body says the daily limit, whatever the Retry-After", async () => {
    const fetchFn = fetchMock(async () => dailyLimit("3600"));
    const p = new NetApiProvider({ fetchFn, now: clock });
    await expect(p.lookup("ip", "203.0.113.7")).rejects.toBeInstanceOf(ProviderPausedError);
    expect(p.pausedReason()).toContain("2026-12-22 00:00 UTC");
  });

  it("trusts a body that says the per-minute limit even with a long Retry-After", async () => {
    const perMinute = fetchMock(
      async () =>
        new Response(
          JSON.stringify({ limit: { per_minute: 30, per_day: 1000 }, used: { last_minute: 30, today: 40 } }),
          { status: 429, headers: { "content-type": "application/json", "retry-after": "300" } },
        ),
    );
    const p = new NetApiProvider({ fetchFn: perMinute, now: clock });
    await expect(p.lookup("ip", "203.0.113.7")).rejects.toBeInstanceOf(RateLimitError);
    expect(p.pausedReason()).toBeUndefined();
  });

  it("takes the daily limit from a long Retry-After when the body is unreadable", async () => {
    const fetchFn = fetchMock(
      async () => new Response("busy", { status: 429, headers: { "retry-after": "3600" } }),
    );
    const p = new NetApiProvider({ fetchFn, now: clock });
    await expect(p.lookup("ip", "203.0.113.7")).rejects.toBeInstanceOf(ProviderPausedError);
    expect(p.pausedReason()).toContain("2026-12-21 11:00 UTC");
  });

  it("a keyless pause does not stop a provider with a key", async () => {
    const fetchFn = fetchMock(async () => dailyLimit());
    await expect(
      new NetApiProvider({ fetchFn, now: clock }).lookup("ip", "203.0.113.7"),
    ).rejects.toBeInstanceOf(ProviderPausedError);
    expect(new NetApiProvider({ apiKey: "nk_test", fetchFn, now: clock }).pausedReason()).toBeUndefined();
  });

  it("sends the key as a Bearer header, never in the URL, and never echoes it in an error", async () => {
    const ok = fetchMock(async () => jsonResponse(NOT_LISTED));
    await new NetApiProvider({ apiKey: "nk_secret_123", fetchFn: ok }).lookup("domain", "example.com");
    expect(String(ok.mock.calls[0][0])).not.toContain("nk_secret_123");
    expect((ok.mock.calls[0][1] as RequestInit).headers).toMatchObject({
      Authorization: "Bearer nk_secret_123",
    });
    const refused = fetchMock(async () => jsonResponse({ error: { code: "invalid_token" } }, 403));
    const err = await new NetApiProvider({ apiKey: "nk_secret_123", fetchFn: refused })
      .lookup("domain", "example.com")
      .catch((e: unknown) => e as Error);
    expect(String((err as Error).message)).toMatch(/DFIR_NETAPI_KEY/);
    expect(String((err as Error).message)).not.toContain("nk_secret_123");
  });

  it("sends no Authorization header without a key", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(NOT_LISTED));
    await new NetApiProvider({ fetchFn }).lookup("domain", "example.com");
    expect((fetchFn.mock.calls[0][1] as RequestInit).headers).not.toHaveProperty("Authorization");
  });

  it("does not call the API for an unsupported kind or an empty value", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(LISTED_IP));
    const p = new NetApiProvider({ fetchFn });
    expect(await p.lookup("hash", "d41d8cd98f00b204e9800998ecf8427e")).toBeNull();
    expect(await p.lookup("ip", "  ")).toBeNull();
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("honors a custom base URL and validity, and encodes the value", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({ ...CERT_PL_DOMAIN, value: "a.example&x=1", matched_value: "a.example&x=1" }),
    );
    const r = await new NetApiProvider({
      baseUrl: "https://mirror.lab/",
      validityHours: 6,
      fetchFn,
      now: clock,
    }).lookup("domain", "a.example&x=1");
    expect(String(fetchFn.mock.calls[0][0])).toBe(
      "https://mirror.lab/api-json/?method=compromised-check&value=a.example%26x%3D1",
    );
    expect(r!.validity!.until).toBe("2026-12-21T16:00:00.000Z");
  });

  it("drops a key with a control character, sends nothing and names the setting, never the value", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(LISTED_IP));
    const err = await new NetApiProvider({ apiKey: "abc\ndef", fetchFn })
      .lookup("ip", "203.0.113.7")
      .catch((e: Error) => e);
    expect(String(err)).toMatch(/DFIR_NETAPI_KEY is not valid/);
    expect(String(err)).not.toMatch(/abc|def/);
    expect(fetchFn).not.toHaveBeenCalled();
    // a space inside the key is not a token either
    const spaced = await new NetApiProvider({ apiKey: "nk test", fetchFn })
      .lookup("ip", "203.0.113.7")
      .catch((e: Error) => e);
    expect(String(spaced)).toMatch(/DFIR_NETAPI_KEY is not valid/);
  });

  it("never passes a transport error's own text on (it can quote the headers)", async () => {
    const fetchFn = fetchMock(async () => {
      throw new TypeError('Headers.append: "Bearer nk_secret_123" is an invalid header value');
    });
    const err = await new NetApiProvider({ apiKey: "nk_secret_123", fetchFn })
      .lookup("domain", "example.com")
      .catch((e: Error) => e);
    expect(String(err)).toMatch(/NetAPI request failed/);
    expect(String(err)).not.toMatch(/nk_secret_123|Bearer/);
    const timeout = fetchMock(async () => {
      throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
    });
    const t = await new NetApiProvider({ fetchFn: timeout })
      .lookup("ip", "203.0.113.7")
      .catch((e: Error) => e);
    expect(String(t)).toMatch(/NetAPI request timed out/);
  });

  it("asks fetch to refuse redirects, so the key never follows one", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(NOT_LISTED));
    await new NetApiProvider({ apiKey: "nk_test", fetchFn }).lookup("domain", "example.com");
    expect((fetchFn.mock.calls[0][1] as RequestInit).redirect).toBe("error");
  });

  it("requires https:// for DFIR_NETAPI_URL except on loopback", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(NOT_LISTED));
    const plain = await new NetApiProvider({ baseUrl: "http://netapi.example", fetchFn })
      .lookup("domain", "example.com")
      .catch((e: Error) => e);
    expect(String(plain)).toMatch(/DFIR_NETAPI_URL must use https/);
    const bad = await new NetApiProvider({ baseUrl: "not a url", fetchFn })
      .lookup("domain", "example.com")
      .catch((e: Error) => e);
    expect(String(bad)).toMatch(/DFIR_NETAPI_URL is not a valid URL/);
    expect(fetchFn).not.toHaveBeenCalled();
    for (const local of ["http://localhost:8080", "http://127.0.0.1:9000/", "http://[::1]:8000"]) {
      await new NetApiProvider({ baseUrl: local, fetchFn }).lookup("domain", "example.com");
    }
    expect(fetchFn).toHaveBeenCalledTimes(3);
  });

  it("treats a contradictory or incomplete listing as a malformed answer, never a verdict", async () => {
    for (const body of [
      { ...CERT_PL_DOMAIN, listed_now: true, listed_ever: false },
      { ...CERT_PL_DOMAIN, matched_value: null },
      { ...CERT_PL_DOMAIN, matched_value: "" },
      { ...LISTED_IP, listed_now: false, matched_value: undefined },
    ]) {
      const fetchFn = fetchMock(async () => jsonResponse(body));
      const kind = body.type === "ip" ? "ip" : "domain";
      await expect(new NetApiProvider({ fetchFn }).lookup(kind, String(body.value))).rejects.toThrow(
        /malformed response/,
      );
    }
  });
});
