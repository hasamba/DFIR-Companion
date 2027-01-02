/**
 * A text field of a request when the client sent text (or a number). A list or an object is no text:
 * String() of one stores "[object Object]", so the route's own default is used.
 */
export const textOr = (value: unknown, fallback: string): string =>
  typeof value === "string" || typeof value === "number" ? String(value) : fallback;

/** A list of ids as a client sent it: texts and numbers only, never "[object Object]" or "null". */
export function idList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map((v) => textOr(v, "").trim()).filter(Boolean);
}
