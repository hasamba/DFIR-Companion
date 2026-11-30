// Holistic synthesis pass: read a case's full forensic timeline and produce
// findings, MITRE mapping, and the attacker-path narrative. One text-only AI call.
// Run after capturing/reanalyzing, or any time to refresh conclusions.
//
//   npm run synthesize -- <caseId>
//   npm run synthesize -- <caseId> --model openai/gpt-4o
//   npm run synthesize -- <caseId> --provider gemini --model gemini-1.5-pro --key <k>
import { config as loadDotenv } from "dotenv";
loadDotenv({ quiet: true });

import { isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CaseStore } from "../src/storage/caseStore.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../src/analysis/pipeline.js";
import { makeImageLoader } from "../src/analysis/imageLoader.js";
import { FalsePositiveStore } from "../src/analysis/falsePositive.js";
import { ScopeStore } from "../src/analysis/scope.js";
import { AnonControlStore } from "../src/analysis/anonControl.js";
import { CustomEntitiesStore } from "../src/analysis/anonEntities.js";
import { DiscoveredEntitiesStore } from "../src/analysis/anonDiscovered.js";
import { SynthMetaStore } from "../src/analysis/synthMeta.js";
import { HypothesisStore } from "../src/analysis/hypothesisStore.js";
import { buildSynthesisProvider } from "../src/server.js";
import { caseMaskingStores } from "../src/composition/caseMaskingStores.js";
import { cliCaseFleetInventory } from "../src/composition/cliFleetInventory.js";
import { cliSynthesisEnv, visionEnv } from "../src/config/aiEnv.js";

function strOpt(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--")
    ? process.argv[i + 1]
    : undefined;
}

async function main(): Promise<void> {
  const caseId = process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : "test1";

  // Synthesis prefers the dedicated synth model. Precedence: CLI flag >
  // DFIR_AI_SYNTH_* > the main extraction model in .env.
  // Same resolution chain as the server (#3123): a flag stands in for the synthesis role's own
  // value, then the provider's saved value, then the vision value; a blank counts as unset.
  const env = cliSynthesisEnv(process.env, {
    provider: strOpt("provider"),
    model: strOpt("model"),
    key: strOpt("key"),
    baseUrl: strOpt("base-url"),
  });
  const provider = buildSynthesisProvider(env);
  const model = env.DFIR_AI_SYNTH_MODEL ?? visionEnv(env, "MODEL"); // for the log line only
  if (!provider) {
    console.error(
      "No AI provider configured (DFIR_AI_SYNTH_PROVIDER / DFIR_VISION_PROVIDER / --provider). Aborting.",
    );
    process.exit(1);
  }
  const raw = process.env.DFIR_CASES_ROOT ?? "cases";
  const companionDir = fileURLToPath(new URL("../", import.meta.url));
  const casesRoot = isAbsolute(raw) ? raw : resolve(companionDir, raw);

  const store = new CaseStore(casesRoot);
  const stateStore = new StateStore(store);
  const pipeline = new AnalysisPipeline({
    provider,
    stateStore,
    falsePositiveStore: new FalsePositiveStore(store),
    scopeStore: new ScopeStore(store),
    imageLoader: makeImageLoader(store),
    anonStore: new AnonControlStore(store),
    customEntitiesStore: new CustomEntitiesStore(store),
    discoveredStore: new DiscoveredEntitiesStore(store),
    synthMetaStore: new SynthMetaStore(store),
    hypothesisStore: new HypothesisStore(store),
    // #3150: the masker's stores, as the server wires them: the client list (a fleet FQDN is known
    // whole), the saved masking map (stable tokens), asset overrides and the roster names.
    ...caseMaskingStores(store),
    velociraptorClientStore: cliCaseFleetInventory(casesRoot).fleet,
  });

  const before = await stateStore.load(caseId);
  console.log(
    `Synthesizing "${caseId}" from ${before.forensicTimeline.length} forensic events (provider=${provider.name} model=${model})…`,
  );
  if (before.forensicTimeline.length === 0) {
    console.log("No forensic timeline yet — run `npm run reanalyze -- " + caseId + "` first.");
    return;
  }

  const state = await pipeline.synthesize(caseId);
  console.log(
    `\nDone. findings=${state.findings.length} iocs=${state.iocs.length} mitreTechniques=${state.mitreTechniques.length}`,
  );
  console.log(`attackerPath: ${state.attackerPath ? state.attackerPath.slice(0, 200) : "(empty)"}`);
  console.log(`Open the dashboard and connect to "${caseId}", or run: npm run coverage -- ${caseId}`);
}

main().catch((e) => console.error("synthesize error:", e));
