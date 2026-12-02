import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

// /mobile keeps the last loaded case list and case summaries for offline glances. That copy may only
// stand in when the companion cannot be reached — never when the server refused the case (#3224).

const read = (rel: string): string => readFileSync(new URL(rel, import.meta.url), "utf8");
const mobile = read("../../../public/mobile.html");

function memoryStorage(initial: Record<string, string>) {
  const map = new Map(Object.entries(initial));
  return {
    map,
    get length() {
      return map.size;
    },
    key: (i: number) => [...map.keys()][i] ?? null,
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => void map.set(k, v),
    removeItem: (k: string) => void map.delete(k),
  };
}

type Helpers = {
  isConnectionFailure: (e: unknown) => boolean;
  clearMobileCache: (id?: string) => void;
  pruneCachedSummaries: (ids: string[]) => void;
};

function loadHelpers(localStorage: unknown): Helpers {
  const start = mobile.indexOf("    function redirectToLogin()");
  const end = mobile.indexOf("    function setHeader(");
  expect(start).toBeGreaterThan(-1);
  const sandbox: Record<string, unknown> = { localStorage, encodeURIComponent, Error };
  runInNewContext(
    mobile.slice(start, end) +
      "\nthis.isConnectionFailure = isConnectionFailure; this.clearMobileCache = clearMobileCache;" +
      " this.pruneCachedSummaries = pruneCachedSummaries;",
    sandbox,
  );
  return sandbox as unknown as Helpers;
}

const seeded = () =>
  memoryStorage({
    "dfir-mobile:cases": "[]",
    "dfir-mobile:summary:c1": "{}",
    "dfir-mobile:summary:c2": "{}",
    "dfir-mobile:tab": '"iocs"',
    "dfir-other": "keep",
  });

describe("public/mobile.html — offline cache helpers (#3224)", () => {
  it("treats only a network failure or a 5xx as a connection failure", () => {
    const { isConnectionFailure } = loadHelpers(seeded());
    expect(isConnectionFailure(new TypeError("Failed to fetch"))).toBe(true);
    expect(isConnectionFailure(Object.assign(new Error("x"), { status: 502 }))).toBe(true);
    expect(isConnectionFailure(Object.assign(new Error("x"), { status: 503 }))).toBe(true);
    for (const status of [400, 401, 403, 404, 409]) {
      expect(isConnectionFailure(Object.assign(new Error("x"), { status }))).toBe(false);
    }
  });

  it("drops one case's copy when given an id", () => {
    const ls = seeded();
    loadHelpers(ls).clearMobileCache("c1");
    expect([...ls.map.keys()].sort()).toEqual([
      "dfir-mobile:cases",
      "dfir-mobile:summary:c2",
      "dfir-mobile:tab",
      "dfir-other",
    ]);
  });

  it("drops every cached case and the list without an id, keeping the tab preference", () => {
    const ls = seeded();
    loadHelpers(ls).clearMobileCache();
    expect([...ls.map.keys()].sort()).toEqual(["dfir-mobile:tab", "dfir-other"]);
  });

  it("prunes summaries for cases no longer in the fresh list", () => {
    const ls = seeded();
    loadHelpers(ls).pruneCachedSummaries(["c2"]);
    expect(ls.map.has("dfir-mobile:summary:c1")).toBe(false);
    expect(ls.map.has("dfir-mobile:summary:c2")).toBe(true);
    expect(ls.map.has("dfir-mobile:tab")).toBe(true);
  });

  it("never throws when storage throws (private mode)", () => {
    const broken = {
      get length(): number {
        throw new Error("denied");
      },
      key: () => {
        throw new Error("denied");
      },
      removeItem: () => {
        throw new Error("denied");
      },
    };
    const h = loadHelpers(broken);
    expect(() => h.clearMobileCache()).not.toThrow();
    expect(() => h.clearMobileCache("c1")).not.toThrow();
    expect(() => h.pruneCachedSummaries(["c1"])).not.toThrow();
  });
});

describe("public/mobile.html — the cache is read only on a connection failure (#3224)", () => {
  const listCatch = mobile.slice(
    mobile.indexOf("    async function loadCaseList()"),
    mobile.indexOf("    // ── Case detail"),
  );
  const caseCatch = mobile.slice(
    mobile.indexOf("    async function loadCase(id)"),
    mobile.indexOf("    function footer()"),
  );

  it("loadCaseList reads LS_CASES only behind isConnectionFailure and prunes after a fresh list", () => {
    const body = listCatch.slice(listCatch.indexOf("catch (e)"));
    expect(body.indexOf("isConnectionFailure(e)")).toBeGreaterThan(-1);
    expect(body.indexOf("isConnectionFailure(e)")).toBeLessThan(body.indexOf("lsGet(LS_CASES)"));
    expect(body).toMatch(/clearMobileCache\(\)/);
    expect(listCatch.slice(0, listCatch.indexOf("catch (e)"))).toMatch(/pruneCachedSummaries\(/);
  });

  it("loadCase reads LS_SUMMARY only behind isConnectionFailure and drops a refused case", () => {
    const body = caseCatch.slice(caseCatch.indexOf("catch (e)"));
    expect(body.indexOf("isConnectionFailure(e)")).toBeGreaterThan(-1);
    expect(body.indexOf("isConnectionFailure(e)")).toBeLessThan(body.indexOf("lsGet(LS_SUMMARY(id))"));
    expect(body).toMatch(/clearMobileCache\(id\)/);
    expect(body).toMatch(/sessionExpired/);
  });

  it("getJson marks the session-expired 401, not the locked-case 401", () => {
    const getJson = mobile.slice(
      mobile.indexOf("    async function getJson("),
      mobile.indexOf("    function setHeader("),
    );
    expect(getJson).toMatch(
      /redirectToLogin\(\);\s*const err = new Error\("Signing in again…"\); err\.status = 401; err\.sessionExpired = true;/,
    );
  });
});

describe("sign-out clears the mobile case cache (#3224)", () => {
  function runClear(ls: unknown) {
    const sandbox: Record<string, unknown> = { localStorage: ls };
    runInNewContext(
      read("../../../public/js/mobile-cache-signout.js") + "\nthis.run = clearMobileCaseCache;",
      sandbox,
    );
    (sandbox.run as () => void)();
  }

  it("removes dfir-mobile: keys except the tab preference", () => {
    const ls = seeded();
    runClear(ls);
    expect([...ls.map.keys()].sort()).toEqual(["dfir-mobile:tab", "dfir-other"]);
  });

  it("never throws when storage throws", () => {
    const broken = {
      get length(): number {
        throw new Error("denied");
      },
    };
    expect(() => runClear(broken)).not.toThrow();
  });

  for (const page of ["dashboard.html", "admin.html"]) {
    it(`${page} loads the helper and calls it after logout, before going to /login`, () => {
      const html = read(`../../../public/${page}`);
      expect(html).toContain('<script src="/js/mobile-cache-signout.js"></script>');
      const logoutAt = html.indexOf("/auth/logout");
      const logout = html.slice(logoutAt, html.indexOf("location.assign('/login')", logoutAt));
      expect(logout).toMatch(/clearMobileCaseCache\(\)/);
    });
  }
});
