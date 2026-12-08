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
