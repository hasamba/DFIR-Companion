// GUARDRAIL: state is read and saved under one lock, and a failed read is never taken for "empty".
//
// The analysis is in raceSweep.ts and works on (path, text). Every .ts file under src/ is read, so a
// new store or route is covered the day it lands. raceSweep.allow.json holds the findings that are
// accepted today, each with its reason. It only shrinks: an entry that no longer fires fails.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { sweepSource, type Finding, type Rule } from "./raceSweep.js";

const SRC = join(import.meta.dirname, "..", "..", "src");
const ALLOWED = JSON.parse(readFileSync(join(import.meta.dirname, "raceSweep.allow.json"), "utf8")) as Record<
  string,
  string
>;

const ADVICE: Record<Rule, string> = {
  "lost-update": "read and save inside one lock callback (StateLock.runExclusive)",
  "stale-write": "read and write inside one lock callback (StateLock.runExclusive)",
  "locked-helper": "call it from inside the lock, or drop the Locked suffix",
  "optional-lock": "take the lock as a required dependency",
  "stale-status": "use runUnfrozenExclusive (routes/importCaseGuard.ts)",
  "empty-on-error": "answer empty only for ENOENT and rethrow the rest (see storage/stateFileCorrupt.ts)",
  "unguarded-start": "register with exclusive: true, or claim the case first and answer 409",
  "late-claim": "claim (set.add) in the same tick as the check, and release in finally",
};

function sources(dir = SRC, prefix = ""): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? sources(join(dir, e.name), `${prefix}${e.name}/`)
      : e.name.endsWith(".ts")
        ? [`${prefix}${e.name}`]
        : [],
  );
}

const one = (text: string, path = "analysis/x.ts"): string[] => sweepSource(path, text).map((f) => f.rule);

describe("the sweep sees each shape", () => {
  const cases: readonly (readonly [string, Rule[], string, string?])[] = [
    [
      "load then save",
      ["lost-update"],
      "async function add(id) { const a = await s.load(id); await s.save(id, a); }",
    ],
    [
      "only the save locked",
      ["lost-update"],
      "async function add(id) { const a = await s.load(id); await lock.runExclusive(id, () => s.save(id, a)); }",
    ],
    [
      "exists then create",
      ["lost-update"],
      "async function mk(id) { if (await s.exists(id)) return; await s.create(id); }",
    ],
    [
      "both locked",
      [],
      "function add(id) { return lock.runExclusive(id, async () => { await s.save(id, await s.load(id)); }); }",
    ],
    ["declared as held", [], "async function addLocked(id) { await s.save(id, await s.load(id)); }"],
    ["a held helper called bare", ["locked-helper"], "function go(id) { return addLocked(id); }"],
    ["a lock that may be none", ["optional-lock"], "const lock = deps.runStateExclusive ?? runUnlocked;"],
    [
      "status checked before the wait",
      ["stale-status"],
      "async function w(id) { if (await isFrozenCase(s, id)) return; await lock.runExclusive(id, () => s.save(id, 1)); }",
    ],
    [
      "a route write behind the gate only",
      ["stale-status"],
      "app.post('/x', async () => { await runStateExclusive(id, () => s.save(id, 1)); });",
      "routes/x.ts",
    ],
    [
      "every error is empty",
      ["empty-on-error"],
      "async function load(p) { try { return await readFile(p); } catch { return []; } } const w = (p) => atomicWrite(p, '');",
    ],
    [
      "ENOENT is told apart",
      [],
      "async function load(p) { try { return await readFile(p); } catch (e) { if (e.code === 'ENOENT') return []; throw e; } } const w = (p) => atomicWrite(p, '');",
    ],
    [
      ".catch to empty",
      ["empty-on-error"],
      "const load = (p) => readFile(p).catch(() => null); const w = (p) => atomicWrite(p, '');",
    ],
    [
      "a job nothing keeps single",
      ["unguarded-start"],
      "app.post('/x', async () => { jobs.register({ caseId, kind: 'x' }); });",
    ],
    [
      "an exclusive job",
      [],
      "app.post('/x', async () => { jobs.register({ caseId, kind: 'x', exclusive: true }); });",
    ],
    [
      "claimed before the job",
      [],
      "app.post('/x', async () => { if (busy.has(id)) return; busy.add(id); jobs.register({ caseId, kind: 'x' }); });",
    ],
    [
      "claimed after a wait",
      ["late-claim"],
      "async function go(id) { if (busy.has(id)) return; await check(id); busy.add(id); }",
    ],
    [
      "a job handed to runAsRouteJob by name",
      ["unguarded-start"],
      'async function go(res, id) { const job = { caseId: id, kind: "x" }; return runAsRouteJob(jobs, res, { ...job, model }, "failed", work); }',
    ],
    [
      "the same behind a running set",
      [],
      'async function go(res, id) { if (busy.has(id)) return; busy.add(id); const job = { caseId: id, kind: "x" }; return runAsRouteJob(jobs, res, job, "failed", work); }',
    ],
  ];
  const rows = cases.map(([name, rules, text, path]) => ({ name, rules, text, path }));
  it.each(rows)("$name", ({ rules, text, path }) => {
    expect(one(text, path)).toEqual(rules);
  });
});

describe("state reads and writes in src/", () => {
  let swept: Finding[] | undefined;
  const findings = (): Finding[] =>
    (swept ??= sources().flatMap((path) => sweepSource(path, readFileSync(join(SRC, path), "utf8"))));

  it("has no finding outside the allow-list", { timeout: timeBudget(120_000) }, () => {
    const added = findings()
      .filter((f) => !Object.hasOwn(ALLOWED, f.key))
      .map((f) => `${f.key} (line ${f.line}): ${f.detail} — ${ADVICE[f.rule]}`);
    expect(added).toEqual([]);
  });

  it("has no allow-list entry that no longer fires", { timeout: timeBudget(60_000) }, () => {
    const live = new Set(findings().map((f) => f.key));
    expect(Object.keys(ALLOWED).filter((k) => !live.has(k))).toEqual([]);
  });
});
