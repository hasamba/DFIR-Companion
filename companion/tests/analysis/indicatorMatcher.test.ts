import { describe, expect, it } from "vitest";
import { parseIndicatorList } from "../../src/analysis/indicatorList.js";
import { compileMatcher } from "../../src/analysis/indicatorMatcher.js";
import { addressTokens } from "../../src/analysis/indicatorAddresses.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const row = (over: Record<string, unknown>): ForensicEvent =>
  ({
    id: "e1",
    timestamp: "",
    description: "",
    severity: "Info",
    sources: [],
    ...over,
  }) as unknown as ForensicEvent;

/** Which of the list's values one description matches. */
function found(list: string, description: string, over: Record<string, unknown> = {}): string[] {
  const { values } = parseIndicatorList(list);
  return compileMatcher(values)(row({ description, ...over })).map((h) => values[h.index].value);
}

describe("indicator matching boundaries (#4385)", () => {
  it.each([
    ["connect 192.0.2.10", false],
    ["connect 192.0.2.100", false],
    ["connect 1192.0.2.1", false],
    ["version 1.192.0.2.1", false],
    ["version 192.0.2.1.5", false],
    ["connect 192.0.2.1:443", true],
    ["seen at 192.0.2.1.", true],
    ["[192.0.2.1]", true],
    ["connect 192[.]0[.]2[.]1", true],
  ])("192.0.2.1 against %s", (text, hit) => {
    expect(found("192.0.2.1", text).length > 0).toBe(hit);
  });

  it.each([
    ["GET notevil.example", false],
    ["GET evil-acme.evil.example.attacker.test", false],
    ["GET evil.examples", false],
    ["GET evil.example", true],
    ["GET evil.example.", true],
    ["GET http://evil.example/x", true],
    ["GET hxxp://evil[.]example", true],
  ])("evil.example against %s", (text, hit) => {
    expect(found("evil.example", text).length > 0).toBe(hit);
  });

  it.each([
    ["GET https://host.example/login", true],
    ["GET https://host.example/login/", true],
    ["(https://host.example/login).", true],
    ['{"url":"https://host.example/login"}', true],
    ["went to https://host.example/login, then left", true],
    ["is it https://host.example/login?", true],
    ["GET https://host.example/login/reset", false],
    ["GET https://host.example/login.php", false],
    ["GET https://host.example/loginx", false],
    ["GET https://host.example/login?user=a", false],
    ["GET https://host.example/login#top", false],
    ["GET https://host.example/login:8443", false],
  ])("a listed URL against %s", (text, hit) => {
    expect(found("https://host.example/login", text).includes("https://host.example/login")).toBe(hit);
  });

  it("does not take a longer path or a port for a listed bare URL", () => {
    const url = "https://host.example";
    expect(found(url, "GET https://host.example:8443/x")).not.toContain(url);
    expect(found(url, "GET https://host.example/login")).not.toContain(url);
    expect(found(url, "GET https://host.example/")).toContain(url);
  });

  it("matches a schemeless URL after a scheme, but not under another host", () => {
    const url = "evil.example/login";
    expect(found(url, "GET https://evil.example/login")).toContain(url);
    expect(found(url, "GET https://sub.evil.example/login")).not.toContain(url);
    expect(found(url, "GET https://not-evil.example/login")).not.toContain(url);
  });

  it("labels a subdomain match, and an exact one wins", () => {
    const { values } = parseIndicatorList("evil.example");
    const match = compileMatcher(values);
    expect(match(row({ description: "mail.evil.example" }))).toEqual([{ index: 0, subdomain: true }]);
    expect(match(row({ description: "mail.evil.example and evil.example" }))).toEqual([
      { index: 0, subdomain: false },
    ]);
  });

  it("does not match a hash inside a longer hex run, or a longer file name", () => {
    const md5 = "ab".repeat(16);
    expect(found(md5, `${md5}ff`)).toEqual([]);
    expect(found(md5, `MD5=${md5.toUpperCase()}`)).toEqual([md5]);
    expect(found("tool.exe", "ran mytool.exe and tool.exe.bak")).toEqual([]);
    expect(found("tool.exe", "ran C:\\\\Temp\\\\tool.exe /q")).toEqual(["tool.exe"]);
    expect(found("C:\\Temp\\tool.exe", "ran c:/temp/TOOL.EXE")).toEqual(["C:\\Temp\\tool.exe"]);
    expect(found("bad tool.exe", 'cmd "C:\\Temp\\bad tool.exe"')).toEqual(["bad tool.exe"]);
  });

  it("matches ranges and every IPv6 spelling", () => {
    expect(found("198.51.100.0/24", "dst 198.51.100.200")).toEqual(["198.51.100.0/24"]);
    expect(found("198.51.100.0/24", "dst 203.0.113.1")).toEqual([]);
    expect(found("2001:db8::1", "Source:2001:0DB8:0:0:0:0:0:1 port")).toEqual(["2001:db8::1"]);
    expect(found("2001:db8::/32", "[2001:db8:5::9]:443")).toEqual(["2001:db8::/32"]);
    expect(found("192.0.2.5", "from ::ffff:192.0.2.5")).toEqual(["192.0.2.5"]);
  });

  it("finds a value held only in another field, and ignores Companion's own bookkeeping", () => {
    expect(found("evil.example", "x", { commandLine: "curl evil.example" })).toHaveLength(1);
    expect(found("evil.example", "x", { canonical: { a: { b: ["evil.example"] } } })).toHaveLength(1);
    expect(
      found("evil.example", "x", {
        sources: ["evil.example"],
        veloUrl: "https://evil.example",
        provenance: ["evil.example"],
        sourceRecords: { refs: ["log:x|evil.example|#1"] },
        canonical: {
          evidence: { sourceArtifactHash: "evil.example", rawRecords: [{ locator: "evil.example" }] },
          fieldProvenanceDefaults: { derivation: "evil.example" },
        },
      }),
    ).toEqual([]);
  });

  it("skips bookkeeping by place, not by field name", () => {
    expect(found("evil.example", "x", { canonical: { web: { sources: ["evil.example"] } } })).toHaveLength(1);
    expect(found("evil.example", "x", { canonical: { web: { id: "evil.example" } } })).toHaveLength(1);
    expect(found("evil.example", "x", { id: "evil.example", sourceScreenshots: ["evil.example"] })).toEqual(
      [],
    );
  });

  it("reads a hostile dotted or colon run in linear time", () => {
    const started = Date.now();
    addressTokens(`${"1.".repeat(100_000)} ${"a:".repeat(100_000)} ${"1".repeat(100_000)}`);
    found("evil.example\n192.0.2.1", `${"x.".repeat(100_000)}${"[".repeat(50_000)}`);
    expect(Date.now() - started).toBeLessThan(5_000);
  });
});
