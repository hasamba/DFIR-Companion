// GUARDRAIL: every finding of the project's own lint rules is one named place, counted.
//
// eslint-suppressions.json counts by file and an `allow` list covers a file whole, so a second fault
// beside a known one passed both. Here a place is a file and the functions and calls around it:
// one fault more in the same place, or the same call moved out of its wrapper, is a new finding.
//
// A plain number in lintSites.json is a place that was there before this list; the totals below keep
// it from growing. A new place needs {"n": 1, "reason": "..."}, and a file an `allow` list covers
// needs its reason under "allowed". An entry that no longer matches fails too.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { serverRules } from "../../eslint-rules/server.mjs";
import { timeBudget } from "../helpers/poll.js";
import { lintSites, type Site } from "./lintSites.js";

interface Ledger {
  allowed: Record<string, string>;
  sites: Record<string, Record<string, number | { n: number; reason: string }>>;
}

const ledger = JSON.parse(readFileSync(join(import.meta.dirname, "lintSites.json"), "utf8")) as Ledger;

/** How many findings each rule had without a reason of its own. Lower these; never raise them. */
const BASELINE: Readonly<Record<string, number>> = {
  "case-answer-needs-guard": 84,
  "no-bare-fetch": 4,
  "no-case-path-join": 16,
  "no-failure-as-empty": 57,
  "no-first-label-split": 30,
  "no-plain-object-map": 103,
  "no-raw-read": 262,
  "no-raw-state-write": 89,
  "no-secret-in-query": 2,
  "no-silent-catch": 571,
  "no-sync-crypto": 4,
  "no-timestamp-text-compare": 28,
  "no-unbounded-spread": 131,
  "no-unguarded-decode": 3,
  "no-zero-swallowing-default": 82,
  "sequenced-load": 48,
  "stale-paint": 0,
};

const countOf = (entry: number | { n: number }) => (typeof entry === "number" ? entry : entry.n);

describe("the project's lint rules, place by place", () => {
  let sites: Site[] = [];

  it(
    "finds exactly the places in the list",
    () => {
      sites = lintSites();
      const now = new Map<string, number>();
      for (const s of sites) now.set(`${s.rule} ${s.key}`, (now.get(`${s.rule} ${s.key}`) ?? 0) + 1);
      const listed = new Map<string, number>();
      for (const [rule, places] of Object.entries(ledger.sites))
        for (const [key, entry] of Object.entries(places)) listed.set(`${rule} ${key}`, countOf(entry));
      const wrong = [...new Set([...now.keys(), ...listed.keys()])]
        .filter((id) => now.get(id) !== listed.get(id))
        .map((id) => `${id}: ${now.get(id) ?? 0} found, ${listed.get(id) ?? 0} listed`);
      expect(wrong).toEqual([]);
      expect(sites.length).toBeGreaterThan(1000);
    },
    timeBudget(120_000),
  );

  it("gives a reason for every new place, and for every file a rule lets through", () => {
    const over = Object.entries(ledger.sites).flatMap(([rule, places]) => {
      const unexplained = Object.values(places).reduce<number>(
        (a, e) => a + (typeof e === "number" ? e : 0),
        0,
      );
      return unexplained === (BASELINE[rule] ?? 0)
        ? []
        : [`${rule}: ${unexplained} without a reason, ${BASELINE[rule] ?? 0} allowed`];
    });
    expect(over).toEqual([]);
    for (const places of Object.values(ledger.sites))
      for (const entry of Object.values(places))
        if (typeof entry !== "number") expect(entry.reason.length).toBeGreaterThan(20);
    const covered = new Set(sites.filter((s) => s.allowed).map((s) => `${s.rule} ${s.key.split("#")[0]}`));
    expect([...covered].sort()).toEqual(Object.keys(ledger.allowed).sort());
  });

  it("counts a second fault beside a listed one, and one moved out of its wrapper", () => {
    const rules = serverRules;
    const of = (text: string) =>
      lintSites([{ file: "companion/src/x.ts", text, rules }]).map((s) => `${s.rule} ${s.key}`);
    const one = of("export function save() { return lock(() => writeFile(a, b)); }");
    expect(one).toEqual(["no-raw-state-write companion/src/x.ts#save>lock()"]);
    expect(
      of("export function save() { return lock(() => { writeFile(a, b); writeFile(c, d); }); }"),
    ).toHaveLength(2);
    expect(of("export function save() { return writeFile(a, b); }")).not.toEqual(one);
    expect(of("// eslint-disable-next-line\nexport const f = () => writeFile(a, b);")).toHaveLength(1);
  });
});
