import { describe, expect, it } from "vitest";
import { isRetryableError } from "../../src/analysis/ai/retry.js";
import { SendStopped } from "../../src/analysis/ai/sendStop.js";
import { ProviderConfigError, ProviderError } from "../../src/providers/provider.js";
import { WatsonAiOff, WatsonCaseFrozen } from "../../src/analysis/ai/watson/roundContext.js";

// A stop raised right before a send is a wall: a retry would redo masking and Presidio, and could
// send after the stop.
describe("a stop right before the send is never retried", () => {
  it("covers AI off, a closed case and any other SendStopped", () => {
    expect(isRetryableError(new WatsonAiOff())).toBe(false);
    expect(isRetryableError(new WatsonCaseFrozen())).toBe(false);
    expect(isRetryableError(new SendStopped("cancelled"))).toBe(false);
    expect(isRetryableError(new Error("blip"))).toBe(true);
  });
});

// #3170: a configuration error (bad base URL) fails the same way on every attempt.
describe("a provider configuration error is never retried", () => {
  it("keeps the caller's kind and is not retried, while a plain transport error still is", () => {
    const config = new ProviderConfigError("base URL is not a valid URL", "transport");
    expect(config).toBeInstanceOf(ProviderError);
    expect(config.kind).toBe("transport");
    expect(config.name).toBe("ProviderConfigError");
    expect(isRetryableError(config)).toBe(false);
    expect(isRetryableError(new ProviderError("connection reset", "transport"))).toBe(true);
  });
});
