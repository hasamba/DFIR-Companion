// #3796: a 400 for a bad request body names the field in one readable line, never the
// pretty-printed ZodError issue dump.
import { describe, it, expect } from "vitest";
import { z } from "zod";
import { zodErrorText } from "../../src/routes/zodErrorText.js";

function errorFor(schema: z.ZodTypeAny, value: unknown): z.ZodError {
  const parsed = schema.safeParse(value);
  if (parsed.success) throw new Error("expected a validation failure");
  return parsed.error;
}

describe("zodErrorText", () => {
  it("names a single missing field", () => {
    const err = errorFor(z.object({ decision: z.string() }), {});
    expect(zodErrorText(err)).toBe("decision: Required");
  });

  it("joins a nested path with dots", () => {
    const err = errorFor(z.object({ order: z.object({ sequence: z.number() }) }), { order: {} });
    expect(zodErrorText(err)).toBe("order.sequence: Required");
  });

  it("labels an issue with no path as the body", () => {
    const err = errorFor(z.string(), 5);
    expect(zodErrorText(err)).toBe("body: Expected string, received number");
  });

  it("lists every issue on one line", () => {
    const err = errorFor(z.object({ a: z.string(), b: z.string() }), {});
    const text = zodErrorText(err);
    expect(text).toBe("a: Required; b: Required");
    expect(text).not.toContain("\n");
  });

  it("falls back to a generic message when there are no issues", () => {
    expect(zodErrorText(new z.ZodError([]))).toBe("invalid request");
  });
});
