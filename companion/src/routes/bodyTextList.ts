// Text fields from a request body, refused rather than String()-coerced (#3892, shared by #3907).
// `String(x)` over a body list turned `[1, null, {"a":1}]` into "1", "null" and "[object Object]",
// which were then stored as MITRE techniques, labels, links or server names, or quoted back in an
// error. Pure: no I/O, no request object.

export type TextListResult = { list: string[] } | { problem: string };
export type TextResult = { text: string } | { problem: string };

/** "a number", "an object", "null", "a list" — for a refusal message. */
export const typeName = (v: unknown): string => {
  if (v === null) return "null";
  if (Array.isArray(v)) return "a list";
  const t = typeof v;
  return /^[aeiou]/.test(t) ? `an ${t}` : `a ${t}`;
};

/**
 * One request-body list of text. A missing value is `[]`. An array of strings is trimmed with empty
 * entries dropped. One comma-separated string is split only when `comma` is set. Anything else, or
 * any non-text entry, is a problem naming the field, the entry's 1-based position and its type.
 */
export function bodyTextList(value: unknown, field: string, opts: { comma?: boolean } = {}): TextListResult {
  if (value === undefined || value === null) return { list: [] };
  if (typeof value === "string" && opts.comma)
    return {
      list: value
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    };
  if (!Array.isArray(value))
    return {
      problem: opts.comma
        ? `${field} must be a list of text or one comma-separated string`
        : `${field} must be a list of text`,
    };
  const list: string[] = [];
  for (const [i, entry] of value.entries()) {
    if (typeof entry !== "string")
      return { problem: `${field} entry ${i + 1} must be text, got ${typeName(entry)}` };
    const trimmed = entry.trim();
    if (trimmed) list.push(trimmed);
  }
  return { list };
}

/**
 * An optional request-body list: a non-list (absent, or any other shape) is ignored as `undefined`,
 * as optional PATCH fields always were, but a list with a non-text entry is still a problem.
 */
export function optionalBodyTextList(
  value: unknown,
  field: string,
): { list: string[] | undefined } | { problem: string } {
  return Array.isArray(value) ? bodyTextList(value, field) : { list: undefined };
}

/** One request-body text field: trimmed text, "" when missing, or a problem when not text. */
export function bodyText(value: unknown, field: string): TextResult {
  if (value === undefined || value === null) return { text: "" };
  if (typeof value !== "string") return { problem: `${field} must be text, got ${typeName(value)}` };
  return { text: value.trim() };
}
