// #3914: the tight regex budgets of #3903 protect the server from ANALYST-written patterns. A rule
// that ships with the product (bundled tags.yaml, a GitHub-verified rule pack, a bundled or
// GitHub-downloaded Sigma release, the bundled Suzaku rules) gets the generous shipped budget, so
// its grade never depends on how fast the machine is. These tests pin which budget each path
// compiles with; none of them measures time.
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  GUARDED_REGEX_BUDGET_MS,
  GUARDED_SHIPPED_BUDGET_MS,
  GUARDED_SINGLE_REPEAT_BUDGET_MS,
  createGuardedRegex,
} from "../../src/analysis/guardedRegex.js";
import { compileRuleset, type CompiledRule } from "../../src/analysis/taggerRules.js";
import { compileText, TaggerStore } from "../../src/analysis/taggerStore.js";
import { buildSigmaRuleSet, type SigmaRuleFile, type SigmaRuleSet } from "../../src/analysis/sigmaRuleSet.js";
import { compileSigmaRule } from "../../src/analysis/sigmaMatch.js";
import { parseSigmaRule } from "../../src/analysis/sigmaRule.js";

const TWO_REPEATS = "powershell.*-x.*-enc";

/** Budget of every regex condition of a compiled tagger rule. */
function taggerBudgets(rule: CompiledRule | undefined): number[] {
  return [...(rule?.all ?? []), ...(rule?.any ?? []), ...(rule?.none ?? [])].flatMap((c) =>
    c.op.kind === "regex" ? [c.op.re.budgetMs] : [],
  );
}

describe("createGuardedRegex budget (#3914)", () => {
  it("keeps the tight budgets by default and gives a shipped pattern the generous one", () => {
    expect(createGuardedRegex(TWO_REPEATS).budgetMs).toBe(GUARDED_REGEX_BUDGET_MS);
    expect(createGuardedRegex("a.*b").budgetMs).toBe(GUARDED_SINGLE_REPEAT_BUDGET_MS);
    expect(createGuardedRegex(TWO_REPEATS, "i", { shipped: true }).budgetMs).toBe(GUARDED_SHIPPED_BUDGET_MS);
    expect(createGuardedRegex(TWO_REPEATS, "i", { shipped: true, budgetMs: 7 }).budgetMs).toBe(7);
    expect(GUARDED_SHIPPED_BUDGET_MS).toBeGreaterThanOrEqual(1_000);
  });
});

// ── Tagger ──────────────────────────────────────────────────────────────────────────────────────
const SHIPPED_YAML = [
  "shipped_rule:",
  "  any:",
  `    - { field: description, regex: '${TWO_REPEATS}', flags: 'i' }`,
  "  tags: ['shipped']",
  "",
].join("\n");
const CUSTOM_RULE = [
  "custom_rule:",
  "  any:",
  "    - { field: description, regex: 'cmd.*/c.*whoami' }",
  "  tags: ['custom']",
  "",
].join("\n");
// Same pattern as the shipped rule but different flags: not the vetted pattern.
const FLAGS_CHANGED = [
  "flags_changed:",
  "  any:",
  `    - { field: description, regex: '${TWO_REPEATS}' }`,
  "  tags: ['flags']",
  "",
].join("\n");

describe("tagger rules: shipped patterns get the shipped budget (#3914)", () => {
  const dirs: string[] = [];
  afterEach(async () => {
    delete process.env.TAGGER_RULES_FILE;
    await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
  });

  async function setup(userText?: string) {
    const dir = await mkdtemp(join(tmpdir(), "dfir-3914-"));
    dirs.push(dir);
    const bundled = join(dir, "tags.yaml");
    await writeFile(bundled, SHIPPED_YAML);
    const user = join(dir, "tagger-rules.yaml");
    if (userText !== undefined) await writeFile(user, userText);
    return { dir, bundled, user };
  }
  const byId = (rules: CompiledRule[], id: string) => rules.find((r) => r.id === id);

  it("compileRuleset / compileText stay tight unless told which patterns ship", () => {
    const raw = { shipped_rule: { any: [{ field: "description", regex: TWO_REPEATS }], tags: ["x"] } };
    expect(taggerBudgets(compileRuleset(raw).rules[0])).toEqual([GUARDED_REGEX_BUDGET_MS]);
    expect(taggerBudgets(compileText(SHIPPED_YAML).rules[0])).toEqual([GUARDED_REGEX_BUDGET_MS]);
  });

  it("the bundled default source compiles every regex with the shipped budget", async () => {
    const { bundled, user } = await setup();
    const store = new TaggerStore(user, [bundled]);
    expect(taggerBudgets(byId((await store.load()).rules, "shipped_rule"))).toEqual([
      GUARDED_SHIPPED_BUDGET_MS,
    ]);
    // The bundled file edited in place while the server runs: its new pattern ships too.
    await writeFile(bundled, SHIPPED_YAML + CUSTOM_RULE);
    expect(taggerBudgets(byId((await store.load()).rules, "custom_rule"))).toEqual([
      GUARDED_SHIPPED_BUDGET_MS,
    ]);
  });

  it("an edited copy: an untouched shipped rule is generous, an analyst's rule stays tight", async () => {
    const { bundled, user } = await setup(SHIPPED_YAML + CUSTOM_RULE + FLAGS_CHANGED);
    const store = new TaggerStore(user, [bundled]);
    for (const { rules } of [await store.load(), (await store.snapshot()).ruleset]) {
      expect(taggerBudgets(byId(rules, "shipped_rule"))).toEqual([GUARDED_SHIPPED_BUDGET_MS]);
      expect(taggerBudgets(byId(rules, "custom_rule"))).toEqual([GUARDED_REGEX_BUDGET_MS]);
      expect(taggerBudgets(byId(rules, "flags_changed"))).toEqual([GUARDED_REGEX_BUDGET_MS]);
    }
  });

  it("an operator TAGGER_RULES_FILE is judged per pattern the same way", async () => {
    const { dir, bundled, user } = await setup();
    const env = join(dir, "operator.yaml");
    await writeFile(env, SHIPPED_YAML + CUSTOM_RULE);
    process.env.TAGGER_RULES_FILE = env;
    const rules = (await new TaggerStore(user, [bundled]).load()).rules;
    expect(taggerBudgets(byId(rules, "shipped_rule"))).toEqual([GUARDED_SHIPPED_BUDGET_MS]);
    expect(taggerBudgets(byId(rules, "custom_rule"))).toEqual([GUARDED_REGEX_BUDGET_MS]);
  });

  it("a GitHub-verified rule pack ships; a pack chosen from a file does not", async () => {
    const { bundled, user } = await setup();
    const pack = (verified: boolean) => ({
      activeRules: async () => ({ text: CUSTOM_RULE, path: "p", id: "pack", label: "pack", verified }),
    });
    const verified = (await new TaggerStore(user, [bundled], { pack: pack(true) }).load()).rules;
    expect(taggerBudgets(byId(verified, "custom_rule"))).toEqual([GUARDED_SHIPPED_BUDGET_MS]);
    const fromFile = (await new TaggerStore(user, [bundled], { pack: pack(false) }).load()).rules;
    expect(taggerBudgets(byId(fromFile, "custom_rule"))).toEqual([GUARDED_REGEX_BUDGET_MS]);
  });

  it("an edited copy on top of a pack: a pack pattern ships only when the pack is verified", async () => {
    const { bundled, user } = await setup(SHIPPED_YAML + CUSTOM_RULE);
    const pack = (verified: boolean) => ({
      activeRules: async () => ({ text: CUSTOM_RULE, path: "p", id: "pack", label: "pack", verified }),
    });
    const verified = await new TaggerStore(user, [bundled], { pack: pack(true) }).load();
    expect(verified.source).toBe("user");
    expect(taggerBudgets(byId(verified.rules, "custom_rule"))).toEqual([GUARDED_SHIPPED_BUDGET_MS]);
    const fromFile = (await new TaggerStore(user, [bundled], { pack: pack(false) }).load()).rules;
    expect(taggerBudgets(byId(fromFile, "custom_rule"))).toEqual([GUARDED_REGEX_BUDGET_MS]);
    expect(taggerBudgets(byId(fromFile, "shipped_rule"))).toEqual([GUARDED_SHIPPED_BUDGET_MS]);
  });
});

// ── Sigma ───────────────────────────────────────────────────────────────────────────────────────
const META = { release: "r-test", commit: "abc123" };
const sigmaText = (id: string) =>
  [
    `title: Rule ${id}`,
    `id: ${id}`,
    "status: test",
    "logsource:",
    "  product: aws",
    "  service: cloudtrail",
    "detection:",
    "  sel:",
    "    eventName|re: 'Stop.*Log.*ing'",
    "    userAgent|contains: '*curl*x*'",
    "  condition: sel",
    "level: high",
    "",
  ].join("\n");
const sigmaFile = (id: string, origin?: string): SigmaRuleFile => ({
  path: `rules/cloud/aws/cloudtrail/${id}.yml`,
  text: sigmaText(id),
  ...(origin ? { origin } : {}),
});
const SUZAKU = {
  name: "Suzaku",
  release: "s-test",
  commit: "def456",
  urlBase: "https://example.invalid",
  statuses: ["test"],
};

function sigmaBudgets(set: SigmaRuleSet, id: string): readonly number[] {
  const loaded = [...set.sources.values()].flatMap((s) => [
    ...s.always,
    ...[...s.index.values()].flatMap((m) => [...m.values()].flat()),
  ]);
  const rule = loaded.find((r) => r.ref.id === id);
  if (!rule) throw new Error(`rule ${id} did not load`);
  return rule.compiled.regexBudgetsMs;
}

describe("Sigma rules: release rules get the shipped budget (#3914)", () => {
  it("compileSigmaRule alone (dry-run of an analyst's rule) stays tight", () => {
    const parsed = parseSigmaRule(sigmaText("dry"));
    if (!parsed.ok) throw new Error("rule did not parse");
    const budgets = compileSigmaRule(parsed.rule).regexBudgetsMs;
    expect(budgets.length).toBe(2);
    expect(budgets.every((b) => b < GUARDED_SHIPPED_BUDGET_MS)).toBe(true);
  });

  it("a bundled or downloaded release compiles every regex with the shipped budget", () => {
    const set = buildSigmaRuleSet([sigmaFile("hq")], META);
    expect(sigmaBudgets(set, "hq")).toEqual([GUARDED_SHIPPED_BUDGET_MS, GUARDED_SHIPPED_BUDGET_MS]);
  });

  it("an analyst-uploaded release file stays tight, but the bundled Suzaku rules beside it do not", () => {
    const set = buildSigmaRuleSet([sigmaFile("hq"), sigmaFile("suz", "suzaku")], META, {
      analystRelease: true,
      origins: new Map([["suzaku", SUZAKU]]),
    });
    expect(sigmaBudgets(set, "hq").every((b) => b < GUARDED_SHIPPED_BUDGET_MS)).toBe(true);
    expect(sigmaBudgets(set, "suz")).toEqual([GUARDED_SHIPPED_BUDGET_MS, GUARDED_SHIPPED_BUDGET_MS]);
  });
});
