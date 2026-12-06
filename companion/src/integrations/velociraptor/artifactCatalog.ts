// What `artifact_definitions()` reports about one artifact, and how the Companion parses it.
//
// Every parser here is TOLERANT by the same rule: an unexpected shape degrades to empty rather than
// throwing. Velociraptor's own casing and column shapes drift across versions, and none of this is
// evidence — it drives a picker, a time-scope guess and a fallback read. A server that reports
// metadata oddly must still collect normally.
//
// Split out of velociraptorApi.ts, whose file-size ledger entry freezes it (#384). Re-exported from
// there so existing importers are unaffected.
import type { VeloArtifactTool } from "./artifactTools.js";
import { isSafeSourceName } from "./artifactRefs.js";

// One parameter an artifact accepts, as reported by artifact_definitions(). `type` is lowercased
// ("timestamp", "string", "bool", …) because Velociraptor's casing varies across versions — the same
// reason listClientArtifacts normalizes the artifact `type` in TypeScript rather than in VQL.
export interface VeloArtifactParam {
  name: string;
  type?: string; // omitted (never "") when the server reports no type for this parameter
}

// One collectable CLIENT artifact definition on the server (for the bundle builder's picker).
export interface VeloArtifactInfo {
  name: string; // e.g. "Windows.System.Pslist"
  description: string; // one-line summary
  parameters: VeloArtifactParam[]; // [] when the server reports none (older versions / odd shapes)
  tools?: VeloArtifactTool[]; // omitted when the artifact needs none (most of them)
  // The artifact's NAMED sources, when it has any (see artifactRefs.ts for why they matter). Omitted,
  // not [], when every source is unnamed.
  sources?: string[];
  // Set when the definition does not say which named sources it has: the `sources` column is missing
  // or not a list, or a named source was dropped as unusable. Its absent `sources` then proves nothing,
  // so a hunt read of it is "not read", never "empty" (#1635).
  sourcesUnknown?: true;
}

// Tolerant parse of a definition's `parameters` column: anything that isn't an array of named objects
// degrades to []. Never throws — a server that reports parameters in an unexpected shape must not break
// the artifact picker, it just means time-scope auto-detection falls back to the shipped table.
export function parseArtifactParams(raw: unknown): VeloArtifactParam[] {
  if (!Array.isArray(raw)) return [];
  const out: VeloArtifactParam[] = [];
  for (const p of raw) {
    if (!p || typeof p !== "object") continue;
    const r = p as { name?: unknown; type?: unknown };
    const name = String(r.name ?? "").trim();
    if (!name) continue;
    const type = String(r.type ?? "")
      .trim()
      .toLowerCase();
    out.push(type ? { name, type } : { name });
  }
  return out;
}

// A definition's `sources` column as catalog fields: the named sources, plus `sourcesUnknown` when the
// column cannot prove the list complete (#1635). Every artifact has at least one source, so a missing
// or non-list column is version skew or a bad row, not "single-source". An element that is not an
// object, or a named source the parser drops as unsafe, leaves the list incomplete too.
export function catalogSources(raw: unknown): Pick<VeloArtifactInfo, "sources" | "sourcesUnknown"> {
  const sources = parseArtifactSources(raw);
  const incomplete =
    !Array.isArray(raw) ||
    raw.some((s) => {
      if (!s || typeof s !== "object") return true;
      const name = String((s as { name?: unknown }).name ?? "").trim();
      return !!name && !isSafeSourceName(name);
    });
  return { ...(sources.length ? { sources } : {}), ...(incomplete ? { sourcesUnknown: true } : {}) };
}

// Tolerant parse of a definition's `sources` column into its NAMED source names. Unnamed sources (the
// single-source majority) contribute nothing: they ARE the bare artifact name. The names are checked
// HERE rather than at the call site, so an unusable one can never reach a VQL literal and "this
// artifact has named sources" stays honest instead of yielding a ref that cannot run.
export function parseArtifactSources(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const s of raw) {
    if (!s || typeof s !== "object") continue;
    const name = String((s as { name?: unknown }).name ?? "").trim();
    if (isSafeSourceName(name) && !out.includes(name)) out.push(name);
  }
  return out;
}

// The catalog read (#3381). It asks only for the fields the parsers above use. Whole definitions
// carry every parameter default and every source's VQL body: 7.5 MB on a stock 0.77.3 server, which
// is over the velociraptor CLI's default 4 MB gRPC receive limit, so every catalog consumer failed.
// This projection was about 0.85 MB on the same server. The artifact `type` is still normalized in
// TypeScript (casing varies by version).
//
// Sources are sent as three columns so the normalizer can tell a CONFIRMED list from missing or
// malformed metadata (#1635): the column's Go type ("[]..." for a list, "types.Null" when absent), its
// length, and `sources.name` (one entry per source; an unnamed source reads "").
export const ARTIFACT_CATALOG_VQL =
  "SELECT name, description, type, " +
  "{ SELECT name, type FROM foreach(row=parameters) } AS parameters, " +
  "{ SELECT name, url, hash FROM foreach(row=tools) } AS tools, " +
  "typeof(a=sources) AS source_type, len(list=sources) AS source_count, sources.name AS source_names " +
  "FROM artifact_definitions() ORDER BY name";

// VQL collapses a one-row subquery to the bare row (a dict), so one parameter or one tool arrives
// as an object, not a one-element list.
const asList = (v: unknown): unknown => (v && typeof v === "object" && !Array.isArray(v) ? [v] : v);

// The projected source columns as the full `sources` column. When the columns do not prove the list
// complete (not a list, or names that do not account for every source one string each), the usable
// names are kept and a trailing null marks the list incomplete, which catalogSources reads as
// sourcesUnknown exactly as it reads a malformed full row. A column that is not a list stays null.
function projectedSources(type: unknown, count: unknown, names: unknown): unknown {
  if (typeof type !== "string" || !type.startsWith("[]")) return null;
  if (count === 0) return [];
  const list = Array.isArray(names) ? names : [];
  const usable = list.filter((n): n is string => typeof n === "string").map((name) => ({ name }));
  const complete = usable.length === list.length && list.length === count;
  return complete ? usable : [...usable, null];
}

/**
 * A row of ARTIFACT_CATALOG_VQL in the shape the full definition has, so the parsers read both
 * alike. A row without `source_type` (a full-shape row) is returned unchanged.
 */
export function normalizeCatalogRow(row: Record<string, unknown>): Record<string, unknown> {
  if (!("source_type" in row)) return row;
  const { source_type: type, source_count: count, source_names: names, ...rest } = row;
  return {
    ...rest,
    parameters: asList(rest.parameters),
    tools: asList(rest.tools),
    sources: projectedSources(type, count, names),
  };
}
