// Request-body shape guard for PUT routes that replace a whole saved record (#3841). Checking the
// shape at the route — before any store call — keeps a malformed API client from having its body
// sanitized down to an empty record that silently overwrites what the analyst saved.

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// A bundle's time-scope parameter corrections (#3869): a plain object whose every value is a plain
// object, with `start`/`end` strings when present. Empty strings pass — the store drops them.
export function isTimeScopeParamNamesBody(v: unknown): v is Record<string, { start?: string; end?: string }> {
  if (!isPlainObject(v)) return false;
  return Object.values(v).every(
    (entry) =>
      isPlainObject(entry) &&
      (entry.start === undefined || typeof entry.start === "string") &&
      (entry.end === undefined || typeof entry.end === "string"),
  );
}
