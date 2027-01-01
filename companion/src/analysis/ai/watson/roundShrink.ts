import { ProviderError } from "../../../providers/provider.js";

// #4421: a model refused Watson's prompt as too long. The timeline's size is an estimate, so it can
// be too big for a model that really has the configured window. A round cuts it once and sends
// again; a second refusal, or nothing left to cut, fails with the message below. The first send is
// never changed by this.

export const WATSON_TOO_LARGE_TEXT =
  "The model refused Watson's prompt as too long, even after the timeline was cut down. Lower Context " +
  "tokens (DFIR_AI_CONTEXT_TOKENS) in Settings and restart, lower DFIR_AI_SYNTH_MAX_EVENTS, or choose " +
  "a model with a larger window.";

export const refusedAsTooLong = (err: unknown): err is ProviderError =>
  err instanceof ProviderError && err.kind === "context";

const tooLargeError = (): ProviderError => new ProviderError(WATSON_TOO_LARGE_TEXT, "context");

/**
 * Send; on a "too long" refusal `shrink` and send again. `shrink` returns false when it may not or
 * cannot cut any more, and throws when the round was stopped. `warn` gets the provider's own words
 * for each refusal: the message the analyst sees does not carry them.
 */
export async function sendWatsonShrinking<T>(
  send: () => Promise<T>,
  shrink: () => Promise<boolean>,
  warn: (line: string) => void = () => undefined,
): Promise<T> {
  const note = (err: ProviderError) => warn(`Watson's prompt was refused as too long: ${err.message}`);
  try {
    return await send();
  } catch (err) {
    if (!refusedAsTooLong(err)) throw err;
    note(err);
    if (!(await shrink())) throw tooLargeError();
    try {
      return await send();
    } catch (again) {
      if (!refusedAsTooLong(again)) throw again;
      note(again);
      throw tooLargeError();
    }
  }
}
