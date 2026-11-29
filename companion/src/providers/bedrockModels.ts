// What DFIR Companion knows about Bedrock model IDs (#3112): which take a thinking budget, which think
// adaptively, which read images, and the short list the Settings model picker offers.
//
// A Bedrock model ID is a foundation-model ID ("anthropic.claude-sonnet-4-5-20250929-v1:0"), a
// cross-region inference profile ("us.anthropic.…", "global.anthropic.…") or an ARN. An application
// inference-profile ARN names no model at all, so anything unrecognised gets the conservative answer:
// no thinking fields (the toggle is reported as a no-op) and no claim about images.
// Sources: AWS Bedrock user guide, "Extended thinking" and "Adaptive thinking" (Converse passes both
// through additionalModelRequestFields), and the model cards' input modalities.

// Claude models that take `thinking: {type:"enabled", budget_tokens}`: Claude 3.7 Sonnet and the
// 4.0–4.5 line. Claude 3 / 3.5 have no extended thinking at all.
const BUDGET_THINKING = /anthropic\.claude-(3-7-sonnet|sonnet-4-(5-)?2|opus-4-(1-|5-)?2|haiku-4-5)/;
// Claude models that take adaptive thinking plus an `output_config.effort` tier.
const ADAPTIVE_THINKING = /anthropic\.claude-((opus|sonnet)-4-[6-9]|(opus|sonnet|haiku)-5|fable-5|mythos-5)/;
// Opus 4.6 / Sonnet 4.6 have no `xhigh` effort tier.
const NO_XHIGH = /anthropic\.claude-(opus|sonnet)-4-6/;

export type BedrockThinkingMode = "budget" | "adaptive" | "none";

export function bedrockThinkingMode(model: string): BedrockThinkingMode {
  if (BUDGET_THINKING.test(model)) return "budget";
  if (ADAPTIVE_THINKING.test(model)) return "adaptive";
  return "none";
}

export const bedrockHasXhigh = (model: string): boolean => !NO_XHIGH.test(model);

// Published output-token ceilings for model families in the picker list; Bedrock rejects a larger
// maxTokens with a ValidationException. Claude's ceilings are above the default cap. Unknown: none.
const OUTPUT_CEILINGS: readonly [RegExp, number][] = [
  [/amazon\.nova-(pro|lite|micro)/, 10_000],
  [/amazon\.nova-premier/, 32_000],
  [/meta\.llama/, 8_192],
  [/mistral\.mistral-large/, 8_192],
];

export function bedrockMaxOutput(model: string): number | undefined {
  return OUTPUT_CEILINGS.find(([re]) => re.test(model))?.[1];
}

/** Amazon Nova accepts only type, properties and required at a tool schema's root (AWS Nova guide). */
export const isBedrockNova = (model: string): boolean => /amazon\.nova/.test(model);

interface CatalogEntry {
  id: string;
  vision: boolean;
}

// A starting list, not the account's real one: model access and offered models differ per account and
// region, and listing them needs the separate control-plane API. Cross-region profile IDs are used
// where AWS requires one for on-demand calls. Every entry can be replaced by typing an ID.
const CATALOG: readonly CatalogEntry[] = [
  { id: "us.anthropic.claude-opus-4-6-v1", vision: true },
  { id: "us.anthropic.claude-sonnet-4-6", vision: true },
  { id: "us.anthropic.claude-sonnet-4-5-20250929-v1:0", vision: true },
  { id: "us.anthropic.claude-haiku-4-5-20251001-v1:0", vision: true },
  { id: "global.anthropic.claude-sonnet-4-5-20250929-v1:0", vision: true },
  { id: "eu.anthropic.claude-sonnet-4-5-20250929-v1:0", vision: true },
  { id: "us.amazon.nova-premier-v1:0", vision: true },
  { id: "us.amazon.nova-pro-v1:0", vision: true },
  { id: "us.amazon.nova-lite-v1:0", vision: true },
  { id: "us.meta.llama4-maverick-17b-instruct-v1:0", vision: true },
  { id: "mistral.mistral-large-2407-v1:0", vision: false },
  { id: "us.deepseek.r1-v1:0", vision: false },
];

export const BEDROCK_CATALOG_NOTE =
  "A starting list of common Bedrock model and inference-profile IDs. The models your AWS account can use depend on its model access and region — type any model ID, inference-profile ID or ARN from the Bedrock console.";

/** The picker list for a role: the vision role only lists models that read images. */
export function bedrockCatalog(role: "vision" | "text" | undefined): string[] {
  return CATALOG.filter((m) => role !== "vision" || m.vision)
    .map((m) => m.id)
    .sort((a, b) => a.localeCompare(b));
}
