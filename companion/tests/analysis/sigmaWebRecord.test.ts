import { describe, expect, it } from "vitest";
import { buildWebSigmaRecord, chooseWebPack, webSigmaMayGrade } from "../../src/analysis/sigmaWebRecord.js";
import type { SigmaRuleRef } from "../../src/analysis/sigmaRuleSet.js";

// The synthetic Sigma record one access-log line becomes (#2203), in Sigma's own field names.

const base = {
  method: "GET",
  target: "/index.php",
  referer: "-",
  ua: "Mozilla/5.0",
  user: "",
  host: "",
  client: "198.51.100.7",
  status: 200,
  clipped: new Set<string>(),
};

describe("buildWebSigmaRecord — webserver", () => {
  it("maps the request with raw and decoded URI values and splits path from query on the raw text", () => {
    const r = buildWebSigmaRecord({ ...base, target: "/a%2e%2e%2fetc/passwd?x=%27a%27+b" }, "webserver");
    expect(r["cs-uri-query"]).toEqual(["/a%2e%2e%2fetc/passwd?x=%27a%27+b", "/a../etc/passwd?x='a' b"]);
    expect(r["cs-uri-stem"]).toEqual(["/a%2e%2e%2fetc/passwd", "/a../etc/passwd"]);
    expect(r["cs-method"]).toBe("GET");
    expect(r["sc-status"]).toBe("200");
    expect(r["c-ip"]).toBe("198.51.100.7");
  });

  it("omits a field the log wrote as '-', keeps a logged empty string", () => {
    const r = buildWebSigmaRecord({ ...base, referer: "-", ua: "" }, "webserver");
    expect("cs-referer" in r).toBe(false);
    expect(r["cs-user-agent"]).toBe("");
  });

  it("lists clipped fields as incomplete", () => {
    const r = buildWebSigmaRecord({ ...base, clipped: new Set(["target", "ua"]) }, "webserver");
    expect(r.__sigmaIncomplete).toEqual(["cs-uri-query", "cs-uri-stem", "cs-user-agent"]);
  });
});

// #3719 AC 6: the record the combined log builds is unchanged by the App Gateway work. Pinned from
// the output at master 47b850562 for one fixed parts object, both packs.
// protects=the combined log's Sigma record; fails_when=a new option leaks into callers that pass
// nothing; no_claim=that every combined-log line shape is covered (sigmaWebImport.test.ts is).
describe("buildWebSigmaRecord — combined-log output pinned (#3719)", () => {
  const parts = {
    method: "POST",
    target: "/a%2e%2e/b.php?x=%27y",
    referer: "http://r.test/%41",
    ua: "curl/8",
    user: "alice",
    host: "www.example.test",
    client: "203.0.113.9",
    status: 200,
    clipped: new Set(["referer"]),
  };

  it("deep-equals the master output for the webserver and the proxy pack", () => {
    expect(buildWebSigmaRecord(parts, "webserver")).toEqual({
      "cs-uri-query": ["/a%2e%2e/b.php?x=%27y", "/a../b.php?x='y"],
      "cs-uri-stem": ["/a%2e%2e/b.php", "/a../b.php"],
      "cs-referer": ["http://r.test/%41", "http://r.test/A"],
      "cs-method": "POST",
      "sc-status": "200",
      "cs-user-agent": "curl/8",
      "cs-username": "alice",
      "cs-host": "www.example.test",
      "c-ip": "203.0.113.9",
      __sigmaIncomplete: ["cs-referer"],
    });
    expect(buildWebSigmaRecord({ ...parts, target: "http://h.test/p.ps1?q=1" }, "proxy")).toEqual({
      "c-uri": "http://h.test/p.ps1?q=1",
      "cs-uri": "/p.ps1?q=1",
      "c-uri-stem": "/p.ps1",
      "cs-uri-stem": "/p.ps1",
      "c-uri-query": "q=1",
      "c-uri-extension": "ps1",
      "cs-referer": "http://r.test/%41",
      "cs-method": "POST",
      "sc-status": "200",
      "c-useragent": "curl/8",
      "cs-username": "alice",
      "cs-host": "www.example.test",
      "c-ip": "203.0.113.9",
      __sigmaIncomplete: ["cs-referer"],
    });
  });

  it("keeps a passed empty referer and drops an empty user when nothing is marked not recorded", () => {
    const r = buildWebSigmaRecord({ ...parts, referer: "", user: "", ua: "-" }, "webserver");
    expect(r["cs-referer"]).toBe("");
    expect("cs-username" in r).toBe(false);
    expect("cs-user-agent" in r).toBe(false);
    expect(r.__sigmaIncomplete).toEqual(["cs-referer"]);
  });
});

// #3719: a field the log format never records (App Gateway: referer, authenticated user) is
// UNKNOWN, not absent — no value is set even when "" is passed, and its keys are incomplete.
// protects=a `field: null` rule cannot match on evidence the log never recorded; fails_when=the
// field is omitted as "not logged" or set to ""; no_claim=which importers pass it (appGatewaySigma).
describe("buildWebSigmaRecord — notRecorded (#3719)", () => {
  it("sets no referer or user and lists their Sigma keys as incomplete", () => {
    const r = buildWebSigmaRecord(
      { ...base, referer: "", user: "", notRecorded: ["referer", "user"] },
      "webserver",
    );
    expect("cs-referer" in r).toBe(false);
    expect("cs-username" in r).toBe(false);
    expect(r.__sigmaIncomplete).toEqual(["cs-referer", "cs-username"]);
  });

  it("wins over a passed value, and joins the clipped keys", () => {
    const r = buildWebSigmaRecord(
      {
        ...base,
        referer: "http://r.test/",
        user: "bob",
        clipped: new Set(["target"]),
        notRecorded: ["referer", "user"],
      },
      "webserver",
    );
    expect("cs-referer" in r).toBe(false);
    expect("cs-username" in r).toBe(false);
    expect(r.__sigmaIncomplete).toEqual(["cs-uri-query", "cs-uri-stem", "cs-referer", "cs-username"]);
  });
});

describe("buildWebSigmaRecord — proxy", () => {
  it("gives the full URL to c-uri and the origin form to cs-uri", () => {
    const r = buildWebSigmaRecord(
      { ...base, method: "POST", target: "http://example.test/admin/get.php?a=1", host: "example.test" },
      "proxy",
    );
    expect(r["c-uri"]).toBe("http://example.test/admin/get.php?a=1");
    expect(r["cs-uri"]).toBe("/admin/get.php?a=1");
    expect(r["c-uri-stem"]).toBe("/admin/get.php");
    expect(r["c-uri-query"]).toBe("a=1");
    expect(r["c-uri-extension"]).toBe("php");
    expect(r["cs-host"]).toBe("example.test");
    expect(r["c-useragent"]).toBe("Mozilla/5.0");
  });

  it("gives a CONNECT tunnel no path, query or extension", () => {
    const r = buildWebSigmaRecord(
      { ...base, method: "CONNECT", target: "vault.example.test:443", host: "vault.example.test" },
      "proxy",
    );
    expect(r["c-uri"]).toBe("vault.example.test:443");
    for (const k of ["cs-uri", "c-uri-stem", "c-uri-query", "c-uri-extension"]) expect(k in r).toBe(false);
  });
});

describe("chooseWebPack", () => {
  const line = (target: string, method = "GET") => ({ method, target });
  it("uses the declared Squid profile", () => {
    expect(chooseWebPack([line("/x")], true)).toMatchObject({
      sourceId: "web-proxy",
      reason: "declared Squid log",
    });
  });
  it("infers a proxy log only when most requests are absolute-form or CONNECT", () => {
    expect(
      chooseWebPack([line("http://a.test/"), line("b.test:443", "CONNECT"), line("/x")], false).sourceId,
    ).toBe("web-proxy");
    expect(chooseWebPack([line("http://a.test/"), line("/x"), line("/y")], false).sourceId).toBe(
      "web-server",
    );
  });
});

describe("webSigmaMayGrade", () => {
  const ref = (o: Partial<SigmaRuleRef>): SigmaRuleRef => ({
    id: "r",
    title: "R",
    level: "high",
    status: "test",
    path: "p",
    url: "u",
    release: "x",
    mitre: [],
    huntingOnly: false,
    fields: [],
    ...o,
  });
  it("lets only answered requests raise severity on a webserver", () => {
    expect(webSigmaMayGrade("web-server", 200)(ref({}))).toBe(true);
    expect(webSigmaMayGrade("web-server", 302)(ref({}))).toBe(true);
    expect(webSigmaMayGrade("web-server", 404)(ref({}))).toBe(false);
  });
  it("exempts web-shell rules and rules that constrain the status themselves", () => {
    expect(webSigmaMayGrade("web-server", 404)(ref({ mitre: ["T1505.003"] }))).toBe(true);
    expect(webSigmaMayGrade("web-server", 500)(ref({ fields: ["sc-status"] }))).toBe(true);
  });
  it("never vetoes a proxy rule", () => {
    expect(webSigmaMayGrade("web-proxy", 404)(ref({}))).toBe(true);
  });
});
