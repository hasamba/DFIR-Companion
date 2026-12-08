import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

// The mobile and presentation pages under an expired team session, and the mobile service worker's
// offline shell (#2260). Neither page has a DOM harness, so the mobile fetch helper and the service
// worker are run for real in a vm with stubbed globals; present.html is pinned at source level.

const read = (rel: string): string => readFileSync(new URL(rel, import.meta.url), "utf8");

interface FakeResponse {
  ok: boolean;
  status: number;
  redirected: boolean;
  type: string;
  clone: () => FakeResponse;
  json: () => Promise<unknown>;
}

function response(over: Partial<FakeResponse> = {}): FakeResponse {
  const r: FakeResponse = {
    ok: true,
    status: 200,
    redirected: false,
    type: "basic",
    clone: () => r,
    json: async () => ({}),
    ...over,
  };
  return r;
}

describe("public/sw.js — the offline shell (#2260)", () => {
  async function navigate(res: FakeResponse): Promise<string[]> {
    const puts: string[] = [];
    const listeners: Record<string, (e: unknown) => void> = {};
    const cache = { put: async (url: string) => void puts.push(url), add: async () => undefined };
    const sandbox = {
      self: {
        addEventListener: (type: string, fn: (e: unknown) => void) => (listeners[type] = fn),
        skipWaiting: () => undefined,
        clients: { claim: () => undefined },
      },
      caches: {
        open: async () => cache,
        keys: async () => [],
        match: async () => undefined,
        delete: async () => true,
      },
      fetch: async () => res,
      Response: { error: () => null },
      Promise,
    };
    runInNewContext(read("../../../public/sw.js"), sandbox);
    let responded: Promise<unknown> = Promise.resolve();
    listeners.fetch({
      request: { method: "GET", mode: "navigate" },
      respondWith: (p: Promise<unknown>) => (responded = p),
    });
    await responded;
    await new Promise((r) => setTimeout(r, 0)); // let the fire-and-forget cache.put settle
    return puts;
  }

  it("caches a real 200 shell", async () => {
    expect(await navigate(response())).toEqual(["/mobile"]);
  });

  it("never caches the login page a redirected navigation lands on", async () => {
    expect(await navigate(response({ redirected: true }))).toEqual([]);
  });

  it("never caches an error page or an opaque response", async () => {
    expect(await navigate(response({ ok: false, status: 500 }))).toEqual([]);
    expect(await navigate(response({ type: "opaque" }))).toEqual([]);
  });
});

// The shell hides its body until /js/safe-dom.js runs, and its inline renderer needs the Trusted
// Types policies that script creates, so offline the worker must serve that one script too (#3414).
describe("public/sw.js — safe-dom.js travels with the offline shell (#3414)", () => {
  const ORIGIN = "https://companion.example";
  const SAFE_DOM = "/js/safe-dom.js";
  const CACHED = { cached: true };

  function worker(
    fetchImpl: () => Promise<unknown>,
    keys: string[] = [],
    gate: Promise<void> = Promise.resolve(),
  ) {
    const listeners: Record<string, (e: unknown) => void> = {};
    const log = {
      addAll: [] as string[][],
      puts: [] as string[],
      matched: [] as string[],
      deleted: [] as string[],
    };
    const cache = {
      put: async (url: string) => {
        await gate;
        log.puts.push(url);
      },
      add: async (url: string) => void log.addAll.push([url]),
      addAll: async (urls: string[]) => void log.addAll.push([...urls]),
    };
    const sandbox = {
      self: {
        addEventListener: (type: string, fn: (e: unknown) => void) => (listeners[type] = fn),
        skipWaiting: () => undefined,
        clients: { claim: () => undefined },
        location: { origin: ORIGIN, href: `${ORIGIN}/sw.js` },
      },
      caches: {
        open: async () => cache,
        keys: async () => keys,
        match: async (url: string) => (log.matched.push(url), CACHED),
        delete: async (k: string) => (log.deleted.push(k), true),
      },
      fetch: fetchImpl,
      Response: { error: () => null },
      URL,
      Promise,
    };
    runInNewContext(read("../../../public/sw.js"), sandbox);
    return { listeners, log };
  }

  async function dispatch(
    listeners: Record<string, (e: unknown) => void>,
    request: { method: string; mode: string; url: string },
  ): Promise<{ responded: boolean; value: unknown }> {
    let p: Promise<unknown> | undefined;
    listeners.fetch({ request, respondWith: (x: Promise<unknown>) => (p = x) });
    const value = p ? await p : undefined;
    await new Promise((r) => setTimeout(r, 0));
    return { responded: p !== undefined, value };
  }

  const script = (url: string) => ({ method: "GET", mode: "no-cors", url });

  it("precaches both the shell and safe-dom.js at install", async () => {
    const { listeners, log } = worker(async () => response());
    let done: Promise<unknown> = Promise.resolve();
    listeners.install({ waitUntil: (p: Promise<unknown>) => (done = p) });
    await done;
    expect(log.addAll.flat().sort()).toEqual([SAFE_DOM, "/mobile"].sort());
  });

  it("serves safe-dom.js from the network when online and stores a copy", async () => {
    const res = response();
    const { listeners, log } = worker(async () => res);
    const out = await dispatch(listeners, script(`${ORIGIN}${SAFE_DOM}`));
    expect(out.responded).toBe(true);
    expect(out.value).toBe(res);
    expect(log.puts).toEqual([SAFE_DOM]);
  });

  it("never stores a redirected, error or opaque safe-dom.js response", async () => {
    for (const over of [{ redirected: true }, { ok: false, status: 500 }, { type: "opaque" }]) {
      const { listeners, log } = worker(async () => response(over));
      const out = await dispatch(listeners, script(`${ORIGIN}${SAFE_DOM}`));
      expect(out.responded).toBe(true);
      expect(log.puts).toEqual([]);
    }
  });

  it("keeps the worker alive until the refreshed copy is stored", async () => {
    // respondWith settles with the network response; without waitUntil the browser may stop the
    // worker before the pending cache write lands, leaving an old sanitizer for the next offline launch.
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => (release = r));
    const { listeners, log } = worker(async () => response(), [], gate);
    const kept: Promise<unknown>[] = [];
    let p: Promise<unknown> | undefined;
    listeners.fetch({
      request: script(`${ORIGIN}${SAFE_DOM}`),
      respondWith: (x: Promise<unknown>) => (p = x),
      waitUntil: (x: Promise<unknown>) => void kept.push(x),
    });
    await p;
    expect(kept).toHaveLength(1);
    expect(log.puts).toEqual([]);
    release();
    await kept[0];
    expect(log.puts).toEqual([SAFE_DOM]);
  });

  it("answers safe-dom.js from the cache when the network is down", async () => {
    const { listeners, log } = worker(async () => {
      throw new TypeError("offline");
    });
    const out = await dispatch(listeners, script(`${ORIGIN}${SAFE_DOM}`));
    expect(out.value).toBe(CACHED);
    expect(log.matched).toEqual([SAFE_DOM]);
  });

  it("leaves every other request untouched, so evidence and API data are never cached", async () => {
    const { listeners, log } = worker(async () => response());
    for (const url of [
      `${ORIGIN}/cases/abc/state`,
      `${ORIGIN}/js/other.js`,
      `${ORIGIN}${SAFE_DOM}x`,
      `https://elsewhere.example${SAFE_DOM}`,
    ]) {
      expect((await dispatch(listeners, script(url))).responded).toBe(false);
    }
    expect(
      (await dispatch(listeners, { method: "POST", mode: "cors", url: `${ORIGIN}${SAFE_DOM}` })).responded,
    ).toBe(false);
    expect(log.puts).toEqual([]);
  });

  it("drops the old v1 shell cache on activate", async () => {
    const { listeners, log } = worker(
      async () => response(),
      ["dfir-mobile-shell-v1", "dfir-mobile-shell-v2"],
    );
    let done: Promise<unknown> = Promise.resolve();
    listeners.activate({ waitUntil: (p: Promise<unknown>) => (done = p) });
    await done;
    expect(log.deleted).toEqual(["dfir-mobile-shell-v1"]);
  });
});

describe("public/mobile.html — getJson on an expired session (#2260)", () => {
  function loadGetJson(res: FakeResponse) {
    const html = read("../../../public/mobile.html");
    const start = html.indexOf("    function redirectToLogin()");
    const end = html.indexOf("    function setHeader(");
    expect(start, "redirectToLogin() must sit next to getJson()").toBeGreaterThan(-1);
    const assigned: string[] = [];
    const sandbox: Record<string, unknown> = {
      fetch: async () => res,
      location: {
        pathname: "/mobile",
        search: "",
        hash: "#/case/c1",
        assign: (u: string) => assigned.push(u),
      },
      encodeURIComponent,
      Error,
    };
    runInNewContext(html.slice(start, end) + "\nthis.getJson = getJson;", sandbox);
    return { getJson: sandbox.getJson as (u: string) => Promise<unknown>, assigned };
  }

  it("sends a 401 to /login with the page (hash route included) as returnTo", async () => {
    const { getJson, assigned } = loadGetJson(response({ ok: false, status: 401 }));
    await expect(getJson("/cases")).rejects.toMatchObject({ status: 401 });
    expect(assigned).toEqual(["/login?returnTo=" + encodeURIComponent("/mobile#/case/c1")]);
  });

  it("a password-locked case is reported as such, not sent to /login (#3129)", async () => {
    const { getJson, assigned } = loadGetJson(
      response({ ok: false, status: 401, json: async () => ({ error: "locked", caseId: "c1" }) }),
    );
    await expect(getJson("/cases/c1/state")).rejects.toMatchObject({
      status: 401,
      message: expect.stringMatching(/password-protected/),
    });
    expect(assigned).toEqual([]);
  });

  it("does not redirect on any other failure", async () => {
    const { getJson, assigned } = loadGetJson(response({ ok: false, status: 500 }));
    await expect(getJson("/cases")).rejects.toMatchObject({ status: 500 });
    expect(assigned).toEqual([]);
  });
});

describe("public/present.html — load() on an expired session (#2260)", () => {
  const html = read("../../../public/present.html");
  const load = html.slice(html.indexOf("  function load()"), html.indexOf("  // Auto-advance."));

  it("redirects a 401 to /login instead of asking whether the server is running", () => {
    expect(load).toMatch(/r\.status === 401/);
    expect(load).toContain(
      'location.assign("/login?returnTo=" + encodeURIComponent(location.pathname + location.search + location.hash))',
    );
  });

  it("does not send a password-locked case to /login (#3129)", () => {
    const lockedAt = load.indexOf('"locked"');
    const redirectAt = load.indexOf('location.assign("/login');
    expect(lockedAt, "the locked check must run before the /login redirect").toBeGreaterThan(-1);
    expect(lockedAt).toBeLessThan(redirectAt);
    expect(load).toMatch(/password-protected/);
  });

  it("keeps 'is the server running?' for server errors and network failures only", () => {
    expect(load).toMatch(
      /r\.status >= 500\) throw new Error\("HTTP " \+ r\.status \+ " — is the companion server running\?"\)/,
    );
    expect(load).toMatch(/if \(!r\.ok\) throw new Error\("HTTP " \+ r\.status\);/);
  });
});
