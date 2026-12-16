// A Velociraptor artifact map, `{ "<Artifact.Name>": [rows], … }` (offline collections and flow
// exports, #3336). Every value being an array is not enough evidence on its own: Azure CLI snapshots
// keyed by resource ID (`{ "/subscriptions/…/nsg-web": [settings] }`) or by VM name
// (`{ "dc01": [extensions] }`) have the same shape (#3695). So a map is claimed only when its keys
// look like artifact names, or when its rows carry Velociraptor's own row fields.

type Row = Record<string, unknown>;

const isObject = (v: unknown): v is Row => typeof v === "object" && v !== null && !Array.isArray(v);

// `Windows.System.Pslist`, `Custom.Thing`, `Generic.Client.Info/BasicInformation`: dotted, the first
// segment capital-led, an optional `/<Source>`. Lowercase-led dotted keys are host or domain names
// (`mail.example`) or Volatility plugins (claimed earlier by isVolatilityMap).
const ARTIFACT_NAME = /^[A-Z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+(?:\/.+)?$/;

/** True when the key reads as a Velociraptor artifact name, not a host name or resource ID. */
export function looksLikeArtifactName(key: string): boolean {
  if (!ARTIFACT_NAME.test(key)) return false;
  // An all-caps dotted key (`WEB01.CORP.EXAMPLE`) is an FQDN; artifact names are mixed case.
  const name = key.split("/", 1)[0] ?? "";
  return /[a-z]/.test(name);
}

// An Azure Resource Manager object (`az … list` output) — its `id` is the resource path.
const isAzureResourceRow = (r: Row): boolean => /^\/subscriptions\//i.test(String(r["id"] ?? ""));

// Each bucket's first object row — one per artifact, so the check never depends on bucket order.
const bucketHeads = (entries: [string, unknown][]): Row[] =>
  entries.flatMap(([, v]) => {
    const hit = (v as unknown[]).find(isObject);
    return hit ? [hit] : [];
  });

/**
 * True for a Velociraptor artifact map. `containerKeys` are wrapper keys (`records`, `results`, …)
 * that make the object something else; `isVeloRow` is the caller's Velociraptor row signature.
 */
export function isVeloArtifactMap(
  root: unknown,
  containerKeys: readonly string[],
  isVeloRow: (row: Row) => boolean,
): boolean {
  if (!isObject(root)) return false;
  const entries = Object.entries(root);
  if (entries.length === 0) return false;
  if (!entries.every(([k, v]) => Array.isArray(v) && !containerKeys.includes(k.toLowerCase()))) return false;
  const heads = bucketHeads(entries);
  if (heads.length === 0) return false;
  if (heads.some(isVeloRow)) return true; // a stamped bucket anywhere proves the collection
  if (heads.some(isAzureResourceRow)) return false;
  return entries.every(([k]) => looksLikeArtifactName(k));
}
