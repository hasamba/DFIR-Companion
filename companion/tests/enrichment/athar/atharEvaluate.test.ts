import { describe, expect, it } from "vitest";
import { evaluateRule, runExtract } from "../../../src/enrichment/athar/evaluate.js";
import { parseRule } from "../../../src/enrichment/athar/ruleParse.js";
import { fields, rule, ruleWith } from "./helpers.js";

describe("Athar modifiers and case rules (#3168)", () => {
  it("matches a bare value exactly, ignoring case", () => {
    const r = rule(ruleWith("  sel:\n    http.title: 'ARTEX Console'\n  condition: sel"));
    expect(evaluateRule(r, fields({ "http.title": "artex console" }))).toBe(true);
    expect(evaluateRule(r, fields({ "http.title": "artex console 2" }))).toBe(false);
  });

  it("supports contains / startswith / endswith", () => {
    const c = rule(ruleWith("  sel:\n    http.body|contains: 'Cobalt'\n  condition: sel"));
    const s = rule(ruleWith("  sel:\n    http.title|startswith: 'ARTEX'\n  condition: sel"));
    const e = rule(ruleWith("  sel:\n    http.title|endswith: 'Console'\n  condition: sel"));
    expect(evaluateRule(c, fields({ "http.body": "<p>cobalt strike</p>" }))).toBe(true);
    expect(evaluateRule(s, fields({ "http.title": "artex — x" }))).toBe(true);
    expect(evaluateRule(s, fields({ "http.title": "x artex" }))).toBe(false);
    expect(evaluateRule(e, fields({ "http.title": "My CONSOLE" }))).toBe(true);
  });

  it("honours `cased`", () => {
    const r = rule(ruleWith("  sel:\n    http.body|contains|cased: 'Viper'\n  condition: sel"));
    expect(evaluateRule(r, fields({ "http.body": "Viper" }))).toBe(true);
    expect(evaluateRule(r, fields({ "http.body": "viper" }))).toBe(false);
  });

  it("treats a value list as OR, and `all` as AND", () => {
    const any = rule(
      ruleWith("  sel:\n    http.body|contains:\n      - 'aaa'\n      - 'bbb'\n  condition: sel"),
    );
    const all = rule(
      ruleWith("  sel:\n    http.body|contains|all:\n      - 'aaa'\n      - 'bbb'\n  condition: sel"),
    );
    expect(evaluateRule(any, fields({ "http.body": "xx bbb" }))).toBe(true);
    expect(evaluateRule(all, fields({ "http.body": "xx bbb" }))).toBe(false);
    expect(evaluateRule(all, fields({ "http.body": "aaa bbb" }))).toBe(true);
  });

  it("supports Sigma wildcards and their escapes", () => {
    const w = rule(ruleWith("  sel:\n    http.title: 'Admin*Panel'\n  condition: sel"));
    expect(evaluateRule(w, fields({ "http.title": "admin - panel" }))).toBe(true);
    const lit = rule(ruleWith("  sel:\n    http.headers.host|startswith: '\\*:'\n  condition: sel"));
    expect(evaluateRule(lit, fields({ "http.headers.host": "*:9000" }))).toBe(true);
    expect(evaluateRule(lit, fields({ "http.headers.host": "a:9000" }))).toBe(false);
    const q = rule(ruleWith("  sel:\n    http.headers.location: '/login\\?next=%2F'\n  condition: sel"));
    expect(evaluateRule(q, fields({ "http.headers.location": "/login?next=%2F" }))).toBe(true);
    expect(evaluateRule(q, fields({ "http.headers.location": "/loginXnext=%2F" }))).toBe(false);
  });

  it("supports exists, numeric comparisons and integer equality", () => {
    const ex = rule(ruleWith("  sel:\n    http.headers.x-havoc|exists: true\n  condition: sel"));
    expect(evaluateRule(ex, fields({ "http.headers.x-havoc": "1" }))).toBe(true);
    expect(evaluateRule(ex, fields({}))).toBe(false);
    const gt = rule(ruleWith("  sel:\n    http.status_code|gte: 400\n  condition: sel"));
    expect(evaluateRule(gt, fields({ "http.status_code": "404" }))).toBe(true);
    expect(evaluateRule(gt, fields({ "http.status_code": "200" }))).toBe(false);
    const fav = rule(ruleWith("  sel:\n    http.favicon.mmh3: -576220750\n  condition: sel"));
    expect(evaluateRule(fav, fields({ "http.favicon.mmh3": "-576220750" }))).toBe(true);
  });

  it("keeps a string value as written even where YAML would read a number", () => {
    const r = rule(ruleWith("  sel:\n    http.headers.x-test: 0100\n  condition: sel"));
    expect(evaluateRule(r, fields({ "http.headers.x-test": "0100" }))).toBe(true);
    expect(evaluateRule(r, fields({ "http.headers.x-test": "100" }))).toBe(false);
  });

  it("matches a list field when any element matches", () => {
    const r = rule(ruleWith("  sel:\n    http.headers.set-cookie|startswith: 'sid='\n  condition: sel"));
    expect(evaluateRule(r, fields({ "http.headers.set-cookie": ["a=1", "sid=2"] }))).toBe(true);
  });

  it("runs re as written (case-sensitive unless (?i))", () => {
    const r = rule(ruleWith("  sel:\n    http.title|re: '^.*Matanbuchus - .*Login.*$'\n  condition: sel"));
    expect(evaluateRule(r, fields({ "http.title": "Matanbuchus - Login" }))).toBe(true);
    expect(evaluateRule(r, fields({ "http.title": "matanbuchus - login" }))).toBe(false);
  });

  it("refuses an unsupported modifier, a keywords selection, and an unsafe regex at load", () => {
    const load = (y: string) => parseRule(y, "x.yml", { bundled: false });
    expect(load(ruleWith("  sel:\n    service.banner|hex: '00'\n  condition: sel"))).toMatchObject({
      kind: "skip",
      reason: expect.stringMatching(/hex/),
    });
    expect(load(ruleWith("  keywords:\n    - 'x'\n  condition: keywords"))).toMatchObject({ kind: "skip" });
    expect(load(ruleWith("  sel:\n    http.body|re: '(a+)+$'\n  condition: sel"))).toMatchObject({
      kind: "skip",
      reason: expect.stringMatching(/regex/),
    });
  });

  it("leaves a rule with custom probes out as active-only", () => {
    const y = ruleWith(
      "  sel:\n    probe: api\n    http.status_code: 200\n  condition: sel",
      "probes:\n  api:\n    protocol: http\n    request:\n      path: /api\n",
    );
    expect(parseRule(y, "x.yml", { bundled: false }).kind).toBe("active");
  });
});

describe("Athar three-valued logic on missing fields (#3168)", () => {
  it("a selection on a field Shodan never supplies is unknown, not false", () => {
    const r = rule(ruleWith("  sel:\n    http.body.sha256: 'abc'\n  condition: sel"));
    expect(evaluateRule(r, fields({ "http.title": "x" }))).toBe("unknown");
  });

  it("`selection and not filter` on an unsupplied filter field does not match (AC4)", () => {
    const r = rule(
      ruleWith(
        "  selection_title:\n    http.title|contains: 'Console'\n  filter_x:\n    http.favicon.sha256: 'abc'\n  condition: selection_title and not filter_x",
      ),
    );
    expect(evaluateRule(r, fields({ "http.title": "Console" }))).toBe("unknown");
  });

  it("a suppliable field this service lacks is absent: the filter is false and the rule matches", () => {
    const r = rule(
      ruleWith(
        "  selection_title:\n    http.title|contains: 'Console'\n  filter_icon:\n    http.favicon.mmh3: 1\n  condition: selection_title and not filter_icon",
      ),
    );
    expect(evaluateRule(r, fields({ "http.title": "Console" }))).toBe(true);
  });

  it("headers are unknown when no complete header block was available", () => {
    const r = rule(
      ruleWith(
        "  selection_401:\n    http.status_code: 401\n  filter_challenge:\n    http.headers.www-authenticate|exists: true\n  condition: selection_401 and not filter_challenge",
      ),
    );
    expect(evaluateRule(r, fields({ "http.status_code": "401" }, { headersKnown: false }))).toBe("unknown");
    expect(evaluateRule(r, fields({ "http.status_code": "401" }))).toBe(true);
  });

  it("a body cut at the cap cannot prove a negative", () => {
    const r = rule(
      ruleWith(
        "  sel:\n    http.title: 'x'\n  filter_b:\n    http.body|contains: 'tail'\n  condition: sel and not filter_b",
      ),
    );
    expect(
      evaluateRule(
        r,
        fields({ "http.title": "x", "http.body": "head" }, { incomplete: new Set(["http.body"]) }),
      ),
    ).toBe("unknown");
  });

  it("enforces target.tls", () => {
    const req = rule(
      ruleWith("  sel:\n    http.title: 'x'\n  condition: sel").replace(
        "protocol: http",
        "protocol: http\n  tls: required",
      ),
    );
    expect(evaluateRule(req, fields({ "http.title": "x" }, { tls: false }))).toBe(false);
    expect(evaluateRule(req, fields({ "http.title": "x" }, { tls: true }))).toBe(true);
  });
});

describe("Athar extract (#3168)", () => {
  it("runs only after a match, takes the named group, and keeps the match when it finds nothing", () => {
    const r = rule(
      ruleWith(
        "  sel:\n    http.title|contains: 'Console'\n  condition: sel",
        "extract:\n  brand:\n    field: http.title\n    regex: '^(?P<brand>.+?)\\s*[—:]\\s*Console'\n",
      ),
    );
    expect(runExtract(r, fields({ "http.title": "NKW: Console" }))).toEqual({ brand: "NKW" });
    expect(runExtract(r, fields({ "http.title": "Console" }))).toEqual({});
  });
});
