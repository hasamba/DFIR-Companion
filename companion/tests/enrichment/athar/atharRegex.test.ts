import { describe, expect, it } from "vitest";
import { translateRe2 } from "../../../src/enrichment/athar/regex.js";

const compile = (p: string): RegExp => {
  const r = translateRe2(p);
  if (!r.ok) throw new Error(r.reason);
  return r.regex;
};

describe("RE2 → JavaScript regex translation (#3168)", () => {
  it("is case-sensitive as written, like RE2", () => {
    expect(compile("^OK$").test("OK")).toBe(true);
    expect(compile("^OK$").test("ok")).toBe(false);
  });

  it("lifts a leading (?i) into the i flag", () => {
    expect(compile("(?i)^antifox\\..+\\.nip\\.io$").test("ANTIFOX.a.b.NIP.IO")).toBe(true);
  });

  it("renames (?P<name>…) groups", () => {
    const m = compile("Python/(?P<python>[0-9][0-9A-Za-z.+\\-]*)").exec("SimpleHTTP/0.6 Python/3.11.4");
    expect(m?.groups?.python).toBe("3.11.4");
  });

  it("expands a scoped (?i:…) group, including non-ASCII letters, without making the rest case-insensitive", () => {
    const r = compile("^(?i:ttyd)/(?P<version>[0-9][0-9.]*)");
    expect(r.exec("TTYD/1.7.4")?.groups?.version).toBe("1.7.4");
    expect(r.test("ttyd/1.7")).toBe(true);
    const ru = compile("^x(?i:Консоль)$");
    expect(ru.test("xКОНСОЛЬ")).toBe(true);
    expect(ru.test("XКонсоль")).toBe(false);
  });

  it("extracts the ARTEX brand from a multilingual title", () => {
    const r = compile(
      "^(?P<brand>.+?)\\s*[—–\\-:·]\\s*(?:自主渗透测试控制台|자율 침투 테스트 콘솔|(?i:Autonomous Penetration Testing Console))",
    );
    expect(r.exec("NKW: 자율 침투 테스트 콘솔")?.groups?.brand).toBe("NKW");
    expect(r.exec("ARTEX — autonomous penetration testing console")?.groups?.brand).toBe("ARTEX");
  });

  it("translates the full upstream ARTEX brand pattern, whose expanded form passes 512 chars (#3405)", () => {
    const src =
      "^(?P<brand>.+?)\\s*[—–\\-:·]\\s*(?:Agent Security Workbench$|Autonomous security assessment console|" +
      "自律型ペネトレーションテスト管理画面|Bảng điều khiển kiểm thử xâm nhập tự động|自主渗透测试控制台|자율 침투 테스트 콘솔|" +
      "自律型ペネトレーションテストコンソール|(?i:Autonomous Penetration Testing Console|" +
      "Console de teste de penetração autônomo|Консоль автономного пентеста))";
    const r = compile(src);
    expect(r.source.length).toBeGreaterThan(512);
    expect(r.exec("ARTEX — Autonomous Penetration Testing Console")?.groups?.brand).toBe("ARTEX");
    expect(r.exec("LMTex: КОНСОЛЬ АВТОНОМНОГО ПЕНТЕСТА")?.groups?.brand).toBe("LMTex");
    expect(r.exec("ARTEX v2 — Agent Security Workbench")?.groups?.brand).toBe("ARTEX v2");
  });

  it("translates RE2's ASCII POSIX classes inside a bracket expression (#3405)", () => {
    const gw = compile('^Basic[[:space:]]+realm="ARTEX Gateway"([[:space:]]*,|[[:space:]]*$)');
    expect(gw.test('Basic realm="ARTEX Gateway"')).toBe(true);
    expect(gw.test('Basic\trealm="ARTEX Gateway", charset="UTF-8"')).toBe(true);
    expect(gw.test('Basic realm="ARTEX Gateway2"')).toBe(false);
    expect(compile("^[[:alnum:]_]+$").test("ab_09Z")).toBe(true);
    expect(compile("^[[:alnum:]_]+$").test("a-b")).toBe(false);
    expect(compile("^[[:xdigit:]]{4}$").test("0aF9")).toBe(true);
    expect(compile("^[[:xdigit:]]{4}$").test("0aG9")).toBe(false);
    expect(compile("^[^[:digit:]]+$").test("abc")).toBe(true);
    expect(compile("^[^[:digit:]]+$").test("a1")).toBe(false);
    expect(compile("^[[:punct:]]+$").test("!/:@[`{~")).toBe(true);
    expect(compile("^[[:punct:]]+$").test("a")).toBe(false);
    expect(compile("(?i)^[[:upper:]]+$").test("abc")).toBe(true);
  });

  it("keeps a hyphen after a POSIX class literal, as RE2 does, not a range (#3405)", () => {
    const re = compile("^[[:word:]-z]+$");
    expect(re.test("a-b")).toBe(true);
    expect(re.test("`")).toBe(false);
    expect(compile("^[[:digit:]-]+$").test("1-2")).toBe(true);
    expect(compile("(?i)^[[:alpha:]-]+$").test("A-b")).toBe(true);
  });

  it("reads the character after a range dash as the range end, never as a POSIX class (#3421)", () => {
    // RE2 reads `[0-[` as the range 0x30-0x5B and the first `]` closes the class, so the pattern
    // ends in a bare `]`. The translator refuses that rather than narrowing it to `[0-0-9A-Fa-f]`.
    expect(translateRe2("^[0-[:xdigit:]]$").ok).toBe(false);
    const re = compile("^[!-[:]+$");
    expect(re.test("!:[")).toBe(true);
    expect(re.test("5")).toBe(true);
    expect(re.test("a")).toBe(false);
    // RE2 rejects the out-of-order range `a-[` too.
    expect(translateRe2("[a-[:alpha:]]").ok).toBe(false);
    // After a completed range the `-` is a lone item, so `[:digit:]` stays a class.
    const after = compile("^[a-c-[:digit:]]+$");
    expect(after.test("5")).toBe(true);
    expect(after.test("-")).toBe(true);
    expect(after.test("b")).toBe(true);
    expect(after.test("x")).toBe(false);
    // A whole escape is one range endpoint: `\x61-\x63` is a completed range, so the next `-` is lone.
    const hexRange = compile("^[\\x61-\\x63-[:digit:]]+$");
    expect(hexRange.test("5")).toBe(true);
    expect(hexRange.test("-")).toBe(true);
    expect(hexRange.test("b")).toBe(true);
    expect(hexRange.test("x")).toBe(false);
    // `\n` is one character, so RE2 reads `\n-[` as a range and the pattern ends in a bare `]`.
    expect(translateRe2("^[\\n-[:digit:]]$").ok).toBe(false);
    // A dash after a Perl class is refused today (safe), never copied into a JS range.
    expect(translateRe2("^[\\d-[:alpha:]]+$").ok).toBe(false);
    const posixFirst = compile("^[[:digit:]-x]+$");
    expect(posixFirst.test("1-x")).toBe(true);
    expect(posixFirst.test("a")).toBe(false);
  });

  it("refuses the POSIX forms it cannot translate faithfully (#3405)", () => {
    expect(translateRe2("[[:^space:]]").ok).toBe(false);
    expect(translateRe2("[[:foo:]]").ok).toBe(false);
    expect(translateRe2("(?i:[[:upper:]])").ok).toBe(false);
  });

  it("rejects what it cannot translate faithfully or what can backtrack without bound", () => {
    expect(translateRe2("a(?i)b").ok).toBe(false);
    expect(translateRe2("(?s:a.b)").ok).toBe(false);
    expect(translateRe2("(?i:[a-z])").ok).toBe(false);
    expect(translateRe2("(a+)+$").ok).toBe(false);
    expect(translateRe2("(").ok).toBe(false);
  });
});

describe("RE2 \\A and \\z stay text anchors under (?m) (#3800)", () => {
  it("\\A matches only at the start of the text", () => {
    const re = compile("(?m)\\Afoo");
    expect(re.test("bar\nfoo")).toBe(false);
    expect(re.test("foo\nbar")).toBe(true);
  });

  it("\\z matches only at the end of the text", () => {
    const re = compile("(?m)foo\\z");
    expect(re.test("foo\nbar")).toBe(false);
    expect(re.test("bar\nfoo")).toBe(true);
  });

  it("(?m) still makes ^ and $ line anchors", () => {
    expect(compile("(?m)^foo").test("bar\nfoo")).toBe(true);
    expect(compile("(?m)foo$").test("foo\nbar")).toBe(true);
  });

  it("\\A and \\z without flags are unchanged", () => {
    const re = compile("\\Afoo\\z");
    expect(re.test("foo")).toBe(true);
    expect(re.test("xfoo")).toBe(false);
    expect(re.test("foox")).toBe(false);
  });
});

describe("RE2 semantics for `.`, `\\s`, `(?m)` anchors and lookbehind (#3852)", () => {
  it("`.` matches any character but \\n, unless (?s) is set", () => {
    expect(compile("^a.b$").test("a\rb")).toBe(true);
    expect(compile("^a.b$").test("a b")).toBe(true);
    expect(compile("^a.b$").test("a\nb")).toBe(false);
    expect(compile("(?s)^a.b$").test("a\nb")).toBe(true);
  });

  it("`\\s` is RE2's ASCII set [\\t\\n\\f\\r ], outside and inside a class", () => {
    for (const ws of ["\t", "\n", "\f", "\r", " "]) expect(compile("^\\s$").test(ws)).toBe(true);
    for (const u of [" ", "﻿", " ", "\v"]) {
      expect(compile("^\\s$").test(u)).toBe(false);
      expect(compile("^\\S$").test(u)).toBe(true);
      expect(compile("^[\\s]$").test(u)).toBe(false);
      expect(compile("^[^\\s]$").test(u)).toBe(true);
    }
    expect(compile("^\\S$").test(" ")).toBe(false);
    expect(compile("^[a\\s]+$").test("a a\t")).toBe(true);
    // RE2 reads a `-` after `\\s` as a literal, never as the start of a range from the space.
    const dash = compile("^[\\s-a]+$");
    expect(dash.test("- a")).toBe(true);
    expect(dash.test("A")).toBe(false);
  });

  it("refuses `\\S` inside a character class", () => {
    const r = translateRe2("[\\S]");
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/not supported/);
  });

  it("(?m) ^ and $ treat only \\n as a line end", () => {
    expect(compile("(?m)a$").test("a\rb")).toBe(false);
    expect(compile("(?m)a$").test("a\nb")).toBe(true);
    expect(compile("(?m)a$").test("xa")).toBe(true);
    expect(compile("(?m)^b").test("a\rb")).toBe(false);
    expect(compile("(?m)^b").test("a\nb")).toBe(true);
    expect(compile("(?m)^b").test("bx")).toBe(true);
    expect(compile("a$").test("a\n")).toBe(false);
  });

  it("refuses lookbehind, as RE2 does, but keeps named groups", () => {
    for (const p of ["(?<=a)b", "(?<!a)b"]) {
      const r = translateRe2(p);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.reason).toMatch(/not supported/);
    }
    expect(compile("(?<n>x)").exec("x")?.groups?.n).toBe("x");
    expect(compile("(?P<n>x)").exec("x")?.groups?.n).toBe("x");
  });
});
