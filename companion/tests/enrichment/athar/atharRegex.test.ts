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

  it("rejects what it cannot translate faithfully or what can backtrack without bound", () => {
    expect(translateRe2("a(?i)b").ok).toBe(false);
    expect(translateRe2("(?s:a.b)").ok).toBe(false);
    expect(translateRe2("(?i:[a-z])").ok).toBe(false);
    expect(translateRe2("(a+)+$").ok).toBe(false);
    expect(translateRe2("(").ok).toBe(false);
  });
});
