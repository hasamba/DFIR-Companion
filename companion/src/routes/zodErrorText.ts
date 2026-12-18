import type { z } from "zod";

/**
 * One readable line for a 400 response: `field: message` per issue, joined with "; " (#3796).
 * `ZodError.message` is the pretty-printed JSON issue dump, which is not a message an analyst
 * should read. An issue with no path (the whole body failed) is labelled `body`.
 */
export function zodErrorText(err: z.ZodError): string {
  if (err.issues.length === 0) return "invalid request";
  return err.issues.map((i) => `${i.path.join(".") || "body"}: ${i.message}`).join("; ");
}
