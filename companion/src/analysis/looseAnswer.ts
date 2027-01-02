// A model writes null, a number or an object where a text or a list of texts belongs, in one row of
// forty. A strict field then rejects the whole answer: retried, paid again, then failed, and every
// other row is lost with it. These keep the row and empty only the field. A MISSING field stays
// missing, so an answer cut short is still refused where the field is required.
import { z } from "zod";

const text = (v: unknown): unknown => {
  if (v === undefined || typeof v === "string") return v;
  return typeof v === "number" ? String(v) : "";
};

export const answerText = z.preprocess(text, z.string());

export const answerTextList = z.preprocess(
  (v) => (v === undefined ? v : Array.isArray(v) ? v.filter((x) => typeof x === "string") : []),
  z.array(z.string()),
);

/** A request's text field: text or a number. Any other value is no text, never its "[object Object]". */
export const plainText = (v: unknown): string =>
  typeof v === "string" || typeof v === "number" ? String(v) : "";
