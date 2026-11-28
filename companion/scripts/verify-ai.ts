// Diagnostic: confirm the configured AI provider (from .env) returns JSON that passes the schema.
// Sends ONE built-in synthetic test image — it never reads a case or any real screenshot (#3114).
//   Usage:  npm run verify:ai
//           npm run verify:ai -- --provider openrouter --model openai/gpt-4o-mini --key <k>
import { config as loadDotenv } from "dotenv";
import { resolveEnvFilePath } from "../src/settings/envManager.js";
loadDotenv({ path: resolveEnvFilePath(), quiet: true });

import { buildProvider } from "../src/server.js";
import { visionEnv } from "../src/config/aiEnv.js";
import { applyCliAiOverrides } from "../src/composition/cliAiRuntime.js";
import { syntheticVerifyImage } from "../src/analysis/ai/syntheticVerifyImage.js";
import { extractJsonText } from "../src/analysis/extractJson.js";
import { deltaSchema } from "../src/analysis/responseSchema.js";
import { getSystemPrompt } from "../src/analysis/pipeline.js";

function strOpt(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--")
    ? process.argv[i + 1]
    : undefined;
}

async function main(): Promise<void> {
  const env = applyCliAiOverrides(process.env, {
    provider: strOpt("provider"),
    model: strOpt("model"),
    key: strOpt("key"),
    baseUrl: strOpt("base-url"),
  });
  const provider = buildProvider(env);
  if (!provider) {
    console.log("No provider configured (DFIR_VISION_PROVIDER unset).");
    return;
  }
  console.log(`Provider: ${provider.name}, model: ${visionEnv(env, "MODEL")}`);
  if (process.argv[2] && !process.argv[2].startsWith("--")) {
    console.log(`Note: verify:ai no longer reads a case — ignoring "${process.argv[2]}".`);
  }

  const image = await syntheticVerifyImage();
  console.log("Sending 1 built-in synthetic test image to the model (no case data)…");
  const result = await provider.analyze({
    systemPrompt: getSystemPrompt(),
    userPrompt:
      "No findings yet. NEW SCREENSHOTS:\n(one synthetic connection-test image attached)\n\nReturn the JSON delta.",
    images: [image],
  });

  console.log("\n--- RAW model output (first 200 chars) ---");
  console.log(JSON.stringify(result.rawText.slice(0, 200)));
  console.log("\n--- After extractJsonText + schema parse ---");
  try {
    const delta = deltaSchema.parse(JSON.parse(extractJsonText(result.rawText)));
    console.log(
      `PARSE OK ✓  findings=${delta.findings.length} iocs=${delta.iocs.length} forensicEvents=${(delta.forensicEvents ?? []).length}`,
    );
    for (const e of delta.forensicEvents ?? []) {
      console.log(`    [event] ${e.timestamp} — ${e.description}`);
    }
    if (delta.attackerPath) console.log(`    attackerPath: ${delta.attackerPath.slice(0, 160)}`);
    console.log(`    summary: ${delta.summary.slice(0, 120)}`);
  } catch (err) {
    console.log(`PARSE FAILED ✗  ${(err as Error).message}`);
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error("verify-ai error:", e);
  process.exitCode = 1;
});
