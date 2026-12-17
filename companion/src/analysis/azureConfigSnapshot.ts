// Azure configuration snapshots (#3731): `az ... list` / ARM REST output saved next to logs — a list of
// resource objects (diagnostic settings, VM extensions, NSGs, role assignments, …). They describe how a
// subscription was configured, not anything that happened, so they are neither events nor observed state.
// The product decision (#3695): never import them; skip them and say so in plain words.
//
// Deliberately strict, because the answer skips a file:
//   - the WHOLE text must parse as one JSON value (never an NDJSON first line or a truncated head), and
//   - EVERY object in it must be an Azure Resource Manager resource: an `id` under
//     /subscriptions/<sub>/(resourceGroups|providers)/…, a `name` equal to the id's last segment, a
//     `type` Microsoft.<namespace>/…, and none of the fields an activity or resource-log record carries.
// One row that is not a resource and the file is not a snapshot.

const ARM_ID = /^\/subscriptions\/[^/]+\/(resourcegroups|providers)\/.+/i;
const ARM_TYPE = /^microsoft\.[a-z0-9]+\/[a-z0-9/]+$/i;

// Any of these (case-insensitive) marks a record of activity — Activity Log, resource logs, sign-ins.
const EVENT_FIELDS = new Set([
  "time",
  "timegenerated",
  "eventtimestamp",
  "eventtime",
  "timestamp",
  "@timestamp",
  "operationname",
  "operationnamevalue",
  "submissiontimestamp",
  "creationtime",
  "correlationid",
  "caller",
  "resulttype",
  "eventdataid",
]);

const KNOWN_LABELS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\/diagnosticsettings$/i, "diagnostic settings"],
  [/^microsoft\.compute\/virtualmachines\/extensions$/i, "VM extensions"],
  [/^microsoft\.compute\/virtualmachines$/i, "virtual machines"],
  [/^microsoft\.network\/networksecuritygroups$/i, "network security groups"],
  [/^microsoft\.authorization\/roleassignments$/i, "role assignments"],
  [/^microsoft\.authorization\/roledefinitions$/i, "role definitions"],
  [/^microsoft\.resources\/resourcegroups$/i, "resource groups"],
  [/^microsoft\.storage\/storageaccounts$/i, "storage accounts"],
  [/^microsoft\.keyvault\/vaults$/i, "key vaults"],
];

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

function isArmResource(v: unknown): boolean {
  if (!isObj(v)) return false;
  const { id, name, type } = v;
  if (typeof id !== "string" || typeof name !== "string" || typeof type !== "string") return false;
  if (!ARM_ID.test(id) || !ARM_TYPE.test(type)) return false;
  const last = id.replace(/\/+$/, "").split("/").pop() ?? "";
  if (last.toLowerCase() !== name.toLowerCase()) return false;
  return !Object.keys(v).some((k) => EVENT_FIELDS.has(k.toLowerCase()));
}

/** The resource rows of a snapshot-shaped root, or null when any part of it is not a resource. */
function snapshotRows(root: unknown): Obj[] | null {
  if (Array.isArray(root)) return root.length && root.every(isArmResource) ? (root as Obj[]) : null;
  if (!isObj(root)) return null;
  if (isArmResource(root)) return [root];
  const keys = Object.keys(root);
  // The ARM REST list wrapper: { value: [...] } (nextLink allowed beside it).
  if (Array.isArray(root.value) && keys.every((k) => k === "value" || k === "nextLink"))
    return snapshotRows(root.value);
  // An az CLI map keyed by resource ID or VM name (#3695): every value a list of resources.
  const buckets = Object.values(root);
  if (!buckets.length || !buckets.every((b) => Array.isArray(b) && b.every(isArmResource))) return null;
  const rows = (buckets as Obj[][]).flat();
  return rows.length ? rows : null;
}

function labelForType(type: string): string {
  const known = KNOWN_LABELS.find(([re]) => re.test(type));
  if (known) return known[1];
  const last = type.split("/").pop() ?? type;
  return last.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase();
}

/** The most frequent resource type's label (ties: the first seen), e.g. "diagnostic settings". */
function snapshotLabel(rows: readonly Obj[]): string {
  const counts = new Map<string, number>();
  for (const r of rows) {
    const t = String(r.type).toLowerCase();
    counts.set(t, (counts.get(t) ?? 0) + 1);
  }
  let best = "";
  let max = 0;
  for (const [t, n] of counts)
    if (n > max) {
      best = t;
      max = n;
    }
  const original = rows.find((r) => String(r.type).toLowerCase() === best)?.type;
  return labelForType(String(original ?? best));
}

/** The label of an already strictly parsed WHOLE document that is a snapshot, else null. */
export function azureConfigSnapshotRootLabel(root: unknown): string | null {
  const rows = snapshotRows(root);
  return rows ? snapshotLabel(rows) : null;
}

/** The snapshot's label when the whole text is an Azure configuration snapshot, else null. */
export function azureConfigSnapshotLabel(text: string): string | null {
  const t = (text ?? "").trim();
  if (t[0] !== "[" && t[0] !== "{") return null;
  let root: unknown;
  try {
    root = JSON.parse(t);
  } catch {
    return null; // NDJSON, concatenated values or a truncated head: never skipped on a partial read
  }
  return azureConfigSnapshotRootLabel(root);
}

/** The analyst-facing sentence for a skipped snapshot, else undefined. */
export function azureConfigSnapshotSkipReason(text: string): string | undefined {
  const label = azureConfigSnapshotLabel(text);
  return label ? `Skipped: Azure configuration snapshot (${label}), not an activity log.` : undefined;
}
