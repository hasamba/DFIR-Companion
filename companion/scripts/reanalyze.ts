// Re-run AI analysis over a case's already-captured screenshots, rebuilding the
// investigation state. Use this to recover findings that were missed (e.g. when
// analysis was failing, or to re-process after changing the model).
//
//   npm run reanalyze -- <caseId>                  analyze all non-duplicate screenshots
//   npm run reanalyze -- <caseId> --reset          start from an empty state first
//   npm run reanalyze -- <caseId> --all --reset    include duplicates too (most thorough)
//   npm run reanalyze -- <caseId> --window 3       screenshots per AI call (default 4)
//   npm run reanalyze -- <caseId> --reset --model openai/gpt-4o     re-run with another model
//   npm run reanalyze -- <caseId> --provider gemini --model gemini-1.5-pro --key <k>
//
// Two-tier: a CHEAP model reads each screenshot, a STRONGER model writes the
// findings / attacker-path synthesis (one text-only call):
//   npm run reanalyze -- <caseId> --reset --model openai/gpt-4o-mini --synth-model openai/gpt-4o
import { config as loadDotenv } from "dotenv";
import { resolveEnvFilePath } from "../src/settings/envManager.js";
loadDotenv({ path: resolveEnvFilePath(), quiet: true });

import { readFile } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CaseStore } from "../src/storage/caseStore.js";
import { expandHome } from "../src/storage/expandHome.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { emptyState } from "../src/analysis/stateTypes.js";
import {
  applyCliAiOverrides,
  buildCliAiRuntime,
  buildCliPipeline,
  describeDestination,
} from "../src/composition/cliAiRuntime.js";
import { cliCaseFleetInventory, describeCliFleetRead } from "../src/composition/cliFleetInventory.js";
import { installResetGuard, type ResetGuard } from "../src/composition/cliResetGuard.js";
import type { CaptureMetadata } from "../src/types.js";

function flag(name: string): boolean {
  return process.argv.includes(`--${name}`);
}
function opt(name: string, fallback: number): number {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? Number(process.argv[i + 1]) : fallback;
}
function strOpt(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--")
    ? process.argv[i + 1]
    : undefined;
}

async function main(): Promise<void> {
  const caseId = process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : "test1";
  const includeAll = flag("all");
  const reset = flag("reset");
  const windowSize = Math.max(1, opt("window", 4));

  // CLI flags override .env on a copy of the environment; providers and the OCR decision are then
  // resolved exactly as the server resolves them (#3114), including DFIR_AI_BASE_URL_<PROVIDER>.
  const env = applyCliAiOverrides(process.env, {
    provider: strOpt("provider"),
    model: strOpt("model"),
    key: strOpt("key"),
    baseUrl: strOpt("base-url"),
    synthProvider: strOpt("synth-provider"),
    synthModel: strOpt("synth-model"),
    synthKey: strOpt("synth-key"),
    synthBaseUrl: strOpt("synth-base-url"),
  });
  const runtime = buildCliAiRuntime(env);
  if (!runtime.provider) {
    console.error("No AI provider configured (DFIR_VISION_PROVIDER / --provider). Aborting.");
    process.exit(1);
  }

  const raw = expandHome(process.env.DFIR_CASES_ROOT ?? "cases");
  const companionDir = fileURLToPath(new URL("../", import.meta.url));
  const casesRoot = isAbsolute(raw) ? raw : resolve(companionDir, raw);

  const store = new CaseStore(casesRoot);
  const stateStore = new StateStore(store);
  const logText = await readFile(store.capturesLogPath(caseId), "utf8");
  const all: CaptureMetadata[] = logText
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l));

  // analyzeWindow skips isDuplicate; with --all we force them in by clearing the flag.
  const pool = includeAll
    ? all.map((c) => ({ ...c, isDuplicate: false }))
    : all.filter((c) => !c.isDuplicate);

  if (pool.length === 0) {
    console.log(`Case "${caseId}" has no screenshots to re-analyze — nothing changed.`);
    return;
  }

  const windows = Math.ceil(pool.length / windowSize);
  const { vision, synthesis } = runtime;
  const visionDest = describeDestination(vision);
  const synthDest = describeDestination(synthesis);
  console.log(
    `Case "${caseId}" — extraction: ${vision.provider}/${vision.model} (${visionDest})` +
      (runtime.twoTier || synthDest !== visionDest
        ? `  |  synthesis: ${synthesis.provider}/${synthesis.model} (${synthDest})`
        : ""),
  );
  console.log(
    runtime.visionIsLocal
      ? "Screenshots: the vision endpoint is local — screenshots are sent without OCR redaction."
      : "Screenshots: the vision endpoint is external — OCR redaction is on for cases with " +
          "anonymization on; if OCR cannot read a screenshot, that window is not sent.",
  );
  console.log(
    `Re-analyzing ${pool.length} screenshot(s) in ${windows} window(s) of ${windowSize}` +
      `${includeAll ? " (including duplicates)" : ""}${reset ? " (state reset)" : " (merging into existing state)"}.`,
  );
  console.log(`This makes ~${windows} AI call(s) and will use your API quota.\n`);

  // Keep the prior state so a run where every window fails (e.g. OCR is unavailable) does not leave
  // the case emptied by --reset.
  // Its hosts and users also stay masked during the rebuild, so OCR still redacts them.
  const priorState = reset ? await stateStore.load(caseId) : undefined;
  // An interrupted --reset run (Ctrl-C, SIGTERM, SIGHUP) puts that prior state back too (#3146).
  const guard: ResetGuard | undefined = priorState
    ? installResetGuard({ restore: () => stateStore.save(priorState), log: (m) => console.log(m) })
    : undefined;
  const guarded = <T>(work: () => Promise<T>): Promise<T> => (guard ? guard.run(work) : work());
  if (reset) await guarded(() => stateStore.save(emptyState(caseId)));
  // The case's Velociraptor client list, read as the server reads it (#3126), so the duplicate-host
  // gate before synthesis links a short host name to its FQDN exactly as the dashboard does.
  const fleet = cliCaseFleetInventory(casesRoot);
  const pipeline = buildCliPipeline({ store, stateStore, runtime, priorState, fleet });

  let ok = 0,
    failed = 0;
  for (let i = 0; i < pool.length && !guard?.aborting; i += windowSize) {
    const win = pool.slice(i, i + windowSize);
    const n = Math.floor(i / windowSize) + 1;
    try {
      const state = await guarded(() => pipeline.analyzeWindow(caseId, win));
      ok++;
      console.log(
        `  window ${n}/${windows} ✓  findings=${state.findings.length} timeline=${state.timeline.length} iocs=${state.iocs.length}`,
      );
    } catch (err) {
      failed++;
      console.log(`  window ${n}/${windows} ✗  ${(err as Error).message}`);
    }
    await new Promise((r) => setTimeout(r, 400)); // gentle pacing for rate limits
  }

  // Interrupted: the guard is restoring the prior state and will exit with the signal's code.
  if (guard?.aborting) return;

  // Holistic synthesis: derive findings / MITRE / attacker path from the full
  // forensic timeline (each window only sees a few screenshots and can't do this).
  let synthesisFailed = false;
  if (ok === 0) {
    if (priorState) {
      await guarded(() => stateStore.save(priorState));
      console.log(`\nEvery window failed — restored the state from before --reset.`);
    }
    console.log(`Skipping synthesis: no window was analyzed.`);
  } else if (!flag("no-synthesis")) {
    console.log(`\nSynthesizing conclusions from the full forensic timeline…`);
    try {
      await guarded(() => pipeline.synthesize(caseId));
    } catch (err) {
      synthesisFailed = true;
      console.log(`  synthesis failed: ${(err as Error).message}`);
    }
    const fleetRead = fleet.lastRead();
    if (fleetRead) console.log(`  ${describeCliFleetRead(fleetRead)}`);
  }

  if (guard?.aborting) return; // interrupted during synthesis: the guard owns the exit
  // The run finished: the rebuilt state is now the intended one.
  guard?.dispose();
  const final = await stateStore.load(caseId);
  console.log(`\nDone. ${ok} window(s) ok, ${failed} failed.`);
  if (failed > 0 || synthesisFailed) process.exitCode = 1;
  console.log(
    `Final state: findings=${final.findings.length} iocs=${final.iocs.length} forensicEvents=${final.forensicTimeline.length} techniques=${final.mitreTechniques.length}`,
  );
  console.log(`Attacker path: ${final.attackerPath ? "yes" : "(empty — try a stronger model)"}`);
  console.log(`Open the dashboard and connect to "${caseId}" to view, or run: npm run coverage -- ${caseId}`);
}

main().catch((e) => {
  console.error("reanalyze error:", e);
  process.exitCode = 1;
});
