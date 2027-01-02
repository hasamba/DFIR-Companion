// GUARDRAIL: what a case holds comes back, from its store and from its exported archive.
//
// The case state is built from the InvestigationState type with every field filled, and the state
// files are read from the source, so a new field or a new file is covered the day it lands.
import { readdirSync, readFileSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { exportEncryptedCase, importEncryptedCase } from "../../src/analysis/caseExportArchive.js";
import { isCaseSecretPath } from "../../src/analysis/caseSecretPaths.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { timeBudget } from "../helpers/poll.js";
import { filledValue } from "./filledValue.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const SRC = join(ROOT, "src");
const CASE = "round-trip";
const PASSWORD = "x".repeat(12);

/** Every JSON file some code keeps in a case's state folder. */
function stateFiles(): string[] {
  const sources = readdirSync(SRC, { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(".ts"))
    .map((f) => readFileSync(join(SRC, f), "utf8"));
  const constants = new Map(
    sources.flatMap((s) =>
      [...s.matchAll(/const (\w+)(?::\s*\w+)? = "([\w.-]+\.jsonl?)"/g)].map((m) => [m[1], m[2]] as const),
    ),
  );
  const named = sources.flatMap((s) =>
    [...s.matchAll(/stateDir\(\s*[\w.?!]+\s*\)\s*,\s*(?:"([\w.-]+\.jsonl?)"|([A-Z][A-Z0-9_]+))/g)].map(
      (m) => m[1] ?? constants.get(m[2]),
    ),
  );
  return [...new Set(named.filter((n): n is string => !!n))].sort();
}

describe("a case comes back whole", () => {
  let dir: string;
  let cases: CaseStore;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "dfir-roundtrip-"));
    cases = new CaseStore(dir);
    await cases.createCase({ caseId: CASE, name: "n", investigator: "alice", aiProvider: null });
  });
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it(
    "keeps every field of the investigation state through a save and a load",
    async () => {
      const filled = {
        ...(filledValue(ROOT, "src/analysis/stateTypes.ts", "InvestigationState") as InvestigationState),
        caseId: CASE,
      };
      expect(Object.keys(filled).length).toBeGreaterThan(20);
      const store = new StateStore(cases);
      await store.save(filled);
      expect(await store.load(CASE)).toEqual(expect.objectContaining(JSON.parse(JSON.stringify(filled))));
    },
    timeBudget(45_000),
  );

  it(
    "keeps every state file through an export and an import",
    async () => {
      const names = stateFiles().filter((name) => name !== "investigation.json");
      expect(names.length).toBeGreaterThan(60);
      const stateDir = cases.stateDir(CASE);
      await mkdir(stateDir, { recursive: true });
      for (const name of names) await writeFile(join(stateDir, name), JSON.stringify({ file: name }));
      const archive = await exportEncryptedCase(cases, CASE, PASSWORD);
      await importEncryptedCase(cases, archive, PASSWORD, { targetCaseId: "round-trip-copy" });
      const lost: string[] = [];
      for (const name of names) {
        const back = await readFile(join(cases.stateDir("round-trip-copy"), name), "utf8").catch(() => "");
        const secret = isCaseSecretPath(`state/${name}`);
        if (secret ? back !== "" : back !== JSON.stringify({ file: name })) lost.push(name);
      }
      expect(lost).toEqual([]);
    },
    timeBudget(45_000),
  );
});
