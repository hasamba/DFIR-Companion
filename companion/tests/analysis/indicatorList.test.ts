import { describe, expect, it } from "vitest";
import {
  IndicatorListRefused,
  MAX_LIST_VALUES,
  MAX_VALUE_CHARS,
  parseIndicatorList,
} from "../../src/analysis/indicatorList.js";

const types = (text: string) => parseIndicatorList(text).values.map((v) => [v.type, v.value]);

describe("parseIndicatorList (#4385)", () => {
  it("recognises each type", () => {
    const sha = "a".repeat(64);
    expect(
      types(
        [
          "192.0.2.1",
          "198.51.100.0/24",
          "2001:db8::1",
          "2001:db8::/32",
          "evil.example",
          sha,
          "tool.exe",
        ].join("\n"),
      ),
    ).toEqual([
      ["ip", "192.0.2.1"],
      ["range", "198.51.100.0/24"],
      ["ip", "2001:db8::1"],
      ["range", "2001:db8::/32"],
      ["domain", "evil.example"],
      ["hash", sha],
      ["file", "tool.exe"],
    ]);
  });

  it("accepts defanged values", () => {
    expect(types("203[.]0[.]113[.]5\nfiles[.]acme(.)example\nhxxps[://]evil{.}example/a")).toEqual([
      ["ip", "203.0.113.5"],
      ["domain", "files.acme.example"],
      ["url", "https://evil.example/a"],
      ["domain", "evil.example"],
    ]);
  });

  it("gives a URL line two values, the URL and its host", () => {
    expect(types("http://192.0.2.7:8080/x?y=1")).toEqual([
      ["url", "http://192.0.2.7:8080/x?y=1"],
      ["ip", "192.0.2.7"],
    ]);
    expect(types("evil.example/login")).toEqual([
      ["url", "evil.example/login"],
      ["domain", "evil.example"],
    ]);
  });

  it("reads vendor CSV cells and words", () => {
    expect(types('192.0.2.1,"evil.example",bad thing')).toEqual([
      ["ip", "192.0.2.1"],
      ["domain", "evil.example"],
    ]);
    expect(types("seen 192.0.2.9 yesterday")).toEqual([["ip", "192.0.2.9"]]);
  });

  it("keeps a path or file name with spaces whole", () => {
    expect(types("C:\\Program Files\\Acme\\bad tool.exe")).toEqual([
      ["file", "C:\\Program Files\\Acme\\bad tool.exe"],
    ]);
  });

  it("marks a name that is as much a domain as a file", () => {
    expect(parseIndicatorList("setup.zip").values[0]).toMatchObject({ type: "file", ambiguous: true });
  });

  it("lists the lines it cannot read, and skips blanks and comments", () => {
    const parsed = parseIndicatorList("# header\n\nnot an indicator\n192.0.2.1\n0.0.0.0/0");
    expect(parsed.unread.map((u) => [u.line, u.text])).toEqual([
      [3, "not an indicator"],
      [5, "0.0.0.0/0"],
    ]);
    expect(parsed.unreadTotal).toBe(2);
  });

  it("de-duplicates without regard to case", () => {
    expect(parseIndicatorList("Evil.Example\nevil.example").values).toHaveLength(1);
  });

  it("refuses a list over a limit and says so", () => {
    const many = Array.from({ length: MAX_LIST_VALUES + 1 }, (_, i) => `h${i}.acme.example`).join("\n");
    expect(() => parseIndicatorList(many)).toThrow(IndicatorListRefused);
    expect(() => parseIndicatorList("x".repeat(1024 * 1024 + 1))).toThrow(/larger than 1 MB/);
    const long = parseIndicatorList(`C:\\${"a".repeat(MAX_VALUE_CHARS)}.exe`);
    expect(long.values).toEqual([]);
    expect(long.unread[0].reason).toMatch(/longer than/);
  });
});
