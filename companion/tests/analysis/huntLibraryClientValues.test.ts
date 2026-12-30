import { describe, expect, it } from "vitest";
import { huntKnownValues } from "../../src/analysis/huntLibraryClientValues.js";
import {
  libraryVariables,
  replaceWithVariables,
  reviewHunt,
  unseenMarks,
  markKey,
  type HuntMark,
} from "../../src/analysis/huntLibraryRewrite.js";

const known = huntKnownValues({
  known: {
    hosts: ["ACME-DC01"],
    accounts: ["ACME\\alice"],
    usernames: ["alice"],
    internalDomains: ["acme.example"],
  },
  custom: [
    { value: "Fabrikam", category: "OTHER" },
    { value: "198.51.100.0/24", category: "EXTIP", match: "pattern" },
    { value: "acme-ws-*", category: "HOST", match: "pattern" },
  ],
  extraHosts: ["Contoso"],
  extraUsers: [],
  caseId: "CASE-ACME-1",
});

const review = (query: string, extra: Partial<Parameters<typeof reviewHunt>[0]> = {}) =>
  reviewHunt({ query, name: "hunt", description: "", parameters: {}, ...extra }, known);

const summary = (marks: HuntMark[]) =>
  marks.map((m) => [m.text, m.kind, m.client, m.canBeVariable, m.preticked]);

const picksOf = (query: string) =>
  review(query)
    .marks.filter((m) => m.preticked)
    .map((m) => ({ start: m.start, varName: m.suggestedName }));

describe("client values in a hunt (#4388)", () => {
  it("rewrites the proof hunt with one variable per value", () => {
    const query = 'host.name="ACME-DC01" AND description contains "alice@acme.example"';
    expect(summary(review(query).marks)).toEqual([
      ["ACME-DC01", "host", true, true, true],
      ["alice@acme.example", "user", true, true, true],
    ]);
    expect(replaceWithVariables(query, picksOf(query)).query).toBe(
      "host.name=$host AND description contains $user",
    );
  });

  it.each([
    ["field names a client thing", 'user.name="bob"', "bob", "user"],
    ["case-only id", 'related.finding_id="f001"', "f001", "case-id"],
    ["known host inside a path", 'file.path contains "\\\\share\\\\ACME-DC01\\\\x"', "ACME-DC01", "host"],
    ["internal address", "source.ip=192.168.1.10", "192.168.1.10", "address"],
    ["email", 'description contains "carol@globex.example"', "carol@globex.example", "user"],
    ["domain account", 'description contains "GLOBEX\\\\carol"', "GLOBEX\\carol", "user"],
    ["profile folder", 'file.path contains "C:\\\\Users\\\\carol\\\\"', "carol", "user"],
    ["account SID", 'description contains "S-1-5-21-1-2-3-1001"', "S-1-5-21-1-2-3-1001", "user"],
    ["internal suffix", 'description contains "files.acme.local"', "files.acme.local", "host"],
    ["analyst's term", 'description contains "Fabrikam"', "Fabrikam", "client-name"],
    ["client profile name", 'description contains "contoso"', "contoso", "client-name"],
    ["masking range", "source.ip=198.51.100.7", "198.51.100.7", "address"],
  ])("ticks a value: %s", (_name, query, text, kind) => {
    const found = review(query).marks.find((m) => m.text === text);
    expect([found?.kind, found?.client]).toEqual([kind, true]);
  });

  it("marks a public address and domain without ticking them", () => {
    const marks = review('destination.ip=203.0.113.9 OR description contains "evil.example"').marks;
    expect(summary(marks)).toEqual([
      ["203.0.113.9", "address", false, true, false],
      ["evil.example", "domain", false, true, false],
    ]);
  });

  it.each(["event.outcome=failed", "user.name=SYSTEM", "user.name=null", 'description contains "cmd.exe"'])(
    "marks nothing in %s",
    (query) => {
      expect(review(query).marks).toEqual([]);
    },
  );

  it("cannot make a variable of a pattern or of part of a longer text", () => {
    const pattern = review("description matches /alice@acme\\.example/i").marks;
    expect(summary(pattern)).toEqual([["alice@acme.example", "user", true, false, false]]);
    expect(pattern[0].canReplaceWhole).toBe(false);
    const inside = review('process.command_line contains "net user alice /add"').marks;
    expect(summary(inside)).toEqual([["alice", "user", true, false, false]]);
    expect(inside[0].canReplaceWhole).toBe(true);
  });

  it("finds values in every step and without filter of an ordered hunt", () => {
    const query =
      'sequence by user.name within 1h (host.name="ACME-DC01") without (user.name="bob") then (source.ip=192.168.1.10)';
    expect(review(query).marks.map((m) => m.text)).toEqual(["ACME-DC01", "bob", "192.168.1.10"]);
    expect(replaceWithVariables(query, picksOf(query)).query).toBe(
      "sequence by user.name within 1h (host.name=$host) without (user.name=$user) then (source.ip=$address)",
    );
  });

  it("blanks a client value saved in an existing variable and keeps another on request", () => {
    const result = review("host.name=$h AND user.name=$account AND process.pid>$min", {
      parameters: { h: "web01", account: "bob", min: 5 },
    });
    expect(result.variables).toEqual([
      { name: "account", value: "bob", client: true },
      { name: "h", value: "web01", client: true },
      { name: "min", value: 5, client: false },
    ]);
    expect(libraryVariables(result, ["user"], ["account", "h", "min"])).toEqual([
      { name: "account", default: null },
      { name: "h", default: null },
      { name: "min", default: 5 },
      { name: "user", default: null },
    ]);
    expect(libraryVariables(result, [], [])).toContainEqual({ name: "min", default: null });
  });

  it("marks the name and the description, and reports what was not seen", () => {
    const result = review("severity=High", { name: "alice hunt", description: "on ACME-DC01" });
    expect(result.marks.map((m) => [m.where, m.text])).toEqual([
      ["name", "alice"],
      ["description", "ACME-DC01"],
    ]);
    expect(unseenMarks(result, [], [markKey(result.marks[0])]).map((m) => m.text)).toEqual(["ACME-DC01"]);
  });

  it.each([
    ['host.name="ACME-DC01"and severity=High', "host.name=$host and severity=High"],
    ["description contains 'say \"hi\" to alice@acme.example'", "description contains $user"],
    ['user.id="007" AND user.name="a, b"', "user.id=$user AND user.name=$user_2"],
    ['timestamp>"2026-01-01" AND host.name between "a-host" and "b-host"', null],
  ])("replaces whole literals without changing the query: %s", (query, expected) => {
    const marks = review(query).marks.filter((m) => m.canBeVariable || m.canReplaceWhole);
    const picks = marks.map((m) => ({ start: m.start, varName: m.suggestedName }));
    const rewritten = replaceWithVariables(query, picks).query;
    if (expected) expect(rewritten).toBe(expected);
    else expect(rewritten).toBe('timestamp>"2026-01-01" AND host.name between $host and $host_2');
  });

  it("refuses an unquoted leading-zero number, which a typed value would match differently", () => {
    const [mark] = review("user.id=007").marks;
    expect(mark.canBeVariable).toBe(false);
    expect(() => replaceWithVariables("user.id=007", [{ start: mark.start, varName: "user" }])).toThrow(
      /cannot be a variable/,
    );
  });

  it.each([
    ["a bad name", "__proto__"],
    ["a name already used", "account"],
    ["a name with a space", "a b"],
  ])("refuses %s", (_name, varName) => {
    expect(() =>
      replaceWithVariables('user.name="bob" AND user.id=$account', [{ start: 10, varName }]),
    ).toThrow();
  });

  it("refuses a forged pick on a matches pattern", () => {
    expect(() => replaceWithVariables("description matches /alice/", [{ start: 20, varName: "v" }])).toThrow(
      /cannot be a variable/,
    );
  });

  it("refuses one name for two different values", () => {
    const query = 'user.name="bob" OR user.name="carol"';
    const picks = review(query).marks.map((m) => ({ start: m.start, varName: "user" }));
    expect(() => replaceWithVariables(query, picks)).toThrow(/two different values/);
  });

  it("looks for a field's value everywhere else in the hunt, known to the case or not", () => {
    const result = review('host.name="WEB-EDGE9" AND description contains "from web-edge9 to"', {
      name: "hunt on WEB-EDGE9",
    });
    expect(result.marks.map((m) => [m.where, m.text])).toEqual([
      ["query", "WEB-EDGE9"],
      ["query", "web-edge9"],
      ["name", "WEB-EDGE9"],
    ]);
  });

  it("suggests one name per value, and never a name the query already uses", () => {
    const { marks } = review('user.name="bob" OR user.name="carol" OR user.id="bob" OR user.name=$user_2');
    expect(marks.map((m) => [m.text, m.suggestedName])).toEqual([
      ["bob", "user"],
      ["carol", "user_3"],
      ["bob", "user"],
    ]);
  });

  it("stops at 200 marks", () => {
    const query = Array.from({ length: 201 }, (_, i) => `user.name="u${i}x"`).join(" or ");
    const result = review(query);
    expect([result.marks.length, result.tooManyMarks]).toEqual([200, true]);
  });
});
