/**
 * What a Velociraptor single-host OFFLINE COLLECTION zip holds, and which of its files to import
 * (#3336). Pure: member names and parsed metadata in, decisions out.
 *
 * Current Velociraptor releases write, at the top of the zip:
 *   - `collection_context.json`, `client_info.json`, `log.json`, `requests.json`, `uploads.json` …
 *   - `results/<Artifact>.json` — the rows, JSON Lines, one file per artifact (or artifact/source,
 *     the `/` written as `%2F`); a `.csv` twin when the collector was built with CSV output;
 *   - `uploads/…` — files the collector copied off the host (not rows; listed as skipped).
 * A password-protected collection is a zip holding one encrypted member, `data.zip` (the layout
 * above, zipped), optionally beside an unencrypted `metadata.json`.
 *
 * A Velociraptor HUNT export (analysis/veloHuntLayout.ts) has `hunt_info.json` and per-client
 * folders instead; it never matches here.
 */

export const COLLECTION_METADATA_FILES = new Set([
  "collection_context.json",
  "client_info.json",
  "log.json",
  "log.json.index",
  "log.csv",
  "requests.json",
  "uploads.json",
  "uploads.csv",
  "uploads.json.index",
]);
export const ENCRYPTED_DATA_MEMBER = "data.zip";
export const ENCRYPTED_METADATA_MEMBER = "metadata.json";
export const UNRECOGNISED_LAYOUT = "Unrecognised Velociraptor collection layout";

export interface CollectionResult {
  /** The member path, `results/<escaped name>.json`. */
  path: string;
  /** The artifact (and source) name, `%xx` decoded: `Windows.EventLogs.Evtx/Security`. */
  artifact: string;
  /** The escaped file stem, safe in a file name: `Windows.EventLogs.Evtx%2FSecurity`. */
  stem: string;
}

export interface PlainCollectionPlan {
  kind: "plain";
  results: CollectionResult[];
  /** Files under `uploads/` — copied off the host, not rows; never imported here. */
  uploads: string[];
  /** Result twins and other files that are not imported, with why. */
  skipped: { path: string; reason: string }[];
}

export interface EncryptedCollectionPlan {
  kind: "encrypted";
  dataZip: string;
  metadata?: string;
}

export type CollectionPlan = PlainCollectionPlan | EncryptedCollectionPlan;

const RESULT = /^results\/([^/]+)\.(json|csv)$/i;

/** Decode `%xx` in a Velociraptor-escaped name; a malformed escape keeps the raw text. */
export function unescapeVeloName(name: string): string {
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
}

/**
 * The plan for a zip whose member names are `names` (files only, `/`-separated), or null when it is
 * not an offline collection. `encryptedNames` are the members flagged encrypted.
 */
export function planOfflineCollection(
  names: readonly string[],
  encryptedNames: ReadonlySet<string> = new Set(),
): CollectionPlan | null {
  const top = new Set(names.filter((n) => !n.includes("/")).map((n) => n.toLowerCase()));
  if (top.has("hunt_info.json")) return null;
  if (encryptedNames.has(ENCRYPTED_DATA_MEMBER) && names.length <= 3) {
    const meta = names.find((n) => n === ENCRYPTED_METADATA_MEMBER);
    return { kind: "encrypted", dataZip: ENCRYPTED_DATA_MEMBER, ...(meta ? { metadata: meta } : {}) };
  }
  const described = top.has("collection_context.json") || top.has("client_info.json");
  const body = names.some((n) => /^(results|uploads)\//i.test(n));
  if (described && body) return planPlain(names);
  return isEmptyCollection(names, top) ? planPlain(names) : null;
}

/**
 * A collection whose artifacts returned nothing: Velociraptor writes no results/ or uploads/ folder
 * at all, only `collection_context.json`, `requests.json`, `client_info.json` and the log
 * (lab-verified). Matched strictly — the context file, one more collection file, and nothing that is
 * not collection metadata — so an unrelated zip that happens to hold one of these names is not taken.
 */
function isEmptyCollection(names: readonly string[], top: ReadonlySet<string>): boolean {
  if (!top.has("collection_context.json")) return false;
  if (!top.has("requests.json") && !top.has("client_info.json")) return false;
  return names.every((n) => COLLECTION_METADATA_FILES.has(n.toLowerCase()));
}

function planPlain(names: readonly string[]): PlainCollectionPlan {
  const json = new Map<string, string>();
  const csv = new Map<string, string>();
  const uploads: string[] = [];
  const skipped: { path: string; reason: string }[] = [];
  for (const n of names) {
    const m = RESULT.exec(n);
    if (m) (m[2].toLowerCase() === "json" ? json : csv).set(m[1], n);
    else if (/^uploads\//i.test(n)) uploads.push(n);
    else if (!COLLECTION_METADATA_FILES.has(n.toLowerCase()))
      skipped.push({ path: n, reason: n.startsWith("results/") ? "result index" : "not a result file" });
  }
  const results: CollectionResult[] = [];
  for (const [stem, path] of json) results.push({ path, stem, artifact: unescapeVeloName(stem) });
  for (const [stem, path] of csv) {
    if (json.has(stem)) skipped.push({ path, reason: "CSV twin of an imported JSON" });
    else skipped.push({ path, reason: "CSV result without a JSON copy (export the collection as JSON)" });
  }
  results.sort((a, b) => a.path.localeCompare(b.path));
  return { kind: "plain", results, uploads: uploads.sort(), skipped };
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** A case-insensitive key lookup, one level, on an object. */
function field(obj: unknown, key: string): unknown {
  if (!isObj(obj)) return undefined;
  const k = Object.keys(obj).find((x) => x.toLowerCase() === key.toLowerCase());
  return k === undefined ? undefined : obj[k];
}

function firstText(obj: unknown, paths: readonly string[][]): string {
  for (const p of paths) {
    let v: unknown = obj;
    for (const k of p) v = field(v, k);
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

const HOST_PATHS: readonly string[][] = [
  ["fqdn"],
  ["hostname"],
  ["os_info", "fqdn"],
  ["os_info", "hostname"],
  ["client_info", "fqdn"],
  ["client_info", "hostname"],
];

/**
 * The host the collection came from: `client_info.json` first, then `collection_context.json`.
 * "" when neither names one. Never the zip's file name (the analyst may have renamed it).
 */
export function collectionHost(clientInfo: unknown, context: unknown): string {
  return firstText(clientInfo, HOST_PATHS) || firstText(context, HOST_PATHS);
}

/** The artifacts the collector was asked to collect, from `collection_context.json`; null when it does not say. */
export function requestedArtifacts(context: unknown): string[] | null {
  for (const p of [["request", "artifacts"], ["artifacts"]]) {
    let v: unknown = context;
    for (const k of p) v = field(v, k);
    if (Array.isArray(v) && v.every((a): a is string => typeof a === "string")) return v;
  }
  return null;
}

/**
 * The encryption scheme `metadata.json` names, lower-cased; "" when it names none (a password
 * collection). An X.509 / PGP collection's password is sealed to a server key the companion does
 * not hold.
 */
export function metadataScheme(metadata: unknown): string {
  const rows = Array.isArray(metadata) ? metadata : [metadata];
  for (const r of rows) {
    const s = firstText(r, [["scheme"], ["encryption_scheme"], ["EncryptionScheme"]]);
    if (s) return s.toLowerCase();
  }
  return "";
}
