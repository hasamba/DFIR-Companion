import { ProviderError } from "../../providers/provider.js";
import { aliasPromptEntities } from "./aliasPromptEntities.js";
import type { PromptEntities } from "./maskRequest.js";
import type { SynthesisPromptContext } from "./synthesisPromptBlocks.js";
import {
  buildSynthesisPrompt,
  type SynthesisPromptInput,
  type SynthesisPromptResult,
} from "./synthesisPrompt.js";

/**
 * #4417: a model refused the synthesis prompt as too long. Token numbers are estimates and
 * DFIR_AI_CONTEXT_TOKENS is an approximate size limit, so a prompt can be too big for a model that
 * really has that window. It is rebuilt once at about half the size and sent again; a second refusal
 * fails. The first send is never changed by this.
 */

/** The smaller prompt, with the names it renders that masking must be told about. */
export interface ShrunkPrompt {
  prompt: SynthesisPromptResult;
  promptEntities: PromptEntities | undefined;
}

/** Build the refused prompt again at half the size; undefined when no row could be left out. */
export async function halvedPrompt(
  ctx: SynthesisPromptContext,
  input: SynthesisPromptInput,
): Promise<ShrunkPrompt | undefined> {
  const prompt = await buildSynthesisPrompt(ctx, { ...input, halve: true });
  if (!prompt.coverage.refusedRows) return undefined;
  // Recomputed: the re-selection picks other rows, and every rendered host name must be masked.
  const { aliasIndex } = input;
  return {
    prompt,
    promptEntities: aliasIndex ? aliasPromptEntities(prompt.userPrompt, aliasIndex) : undefined,
  };
}

/** The prompt the accepted answer read, with the provider's own input count when it sent one. */
export function answeredPrompt(
  call: { shrunkTo?: ShrunkPrompt; inputTokens?: number },
  first: SynthesisPromptResult,
): SynthesisPromptResult {
  const prompt = call.shrunkTo?.prompt ?? first;
  if (!call.inputTokens) return prompt;
  return { ...prompt, coverage: { ...prompt.coverage, promptTokensReported: call.inputTokens } };
}

export function stillTooLargeError(): ProviderError {
  return new ProviderError(
    "The model refused the synthesis prompt as too long, even after it was cut down. Lower Context " +
      "tokens (DFIR_AI_CONTEXT_TOKENS) in Settings and restart, lower DFIR_AI_SYNTH_MAX_EVENTS, or " +
      "choose a model with a larger window.",
    "context",
  );
}

const refusedAsTooLong = (err: unknown): err is ProviderError =>
  err instanceof ProviderError && err.kind === "context";

/**
 * Send; on a "too long" refusal shrink once and send again to the SAME model. A later refusal in the
 * same synthesis call (a parse retry, the fallback model) is final.
 */
export async function sendShrinking<T>(
  send: () => Promise<T>,
  o: {
    shrunk: () => boolean;
    shrink: (() => Promise<ShrunkPrompt | undefined>) | undefined;
    keep: (smaller: ShrunkPrompt, err: ProviderError) => void;
    stillWanted: () => void; // throws when the run was cancelled or superseded
  },
): Promise<T> {
  try {
    return await send();
  } catch (err) {
    if (!refusedAsTooLong(err) || !o.shrink) throw err;
    if (o.shrunk()) throw stillTooLargeError();
    o.stillWanted();
    const smaller = await o.shrink();
    o.stillWanted();
    if (!smaller) throw stillTooLargeError();
    o.keep(smaller, err);
    try {
      return await send();
    } catch (again) {
      throw refusedAsTooLong(again) ? stillTooLargeError() : again;
    }
  }
}
