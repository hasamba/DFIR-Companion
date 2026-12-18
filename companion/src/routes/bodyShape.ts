// Request-body shape guard for PUT routes that replace a whole saved record (#3841). Checking the
// shape at the route — before any store call — keeps a malformed API client from having its body
// sanitized down to an empty record that silently overwrites what the analyst saved.

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
