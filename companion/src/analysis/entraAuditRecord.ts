import { createHash } from "node:crypto";

// Local shape helpers: this module sits in the detect tier and must not import the ingest tier.
const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string =>
  typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "";
const getCI = (row: Record<string, unknown>, key: string): unknown => {
  if (key in row) return row[key];
  const lower = key.toLowerCase();
  for (const k of Object.keys(row)) if (k.toLowerCase() === lower) return row[k];
  return undefined;
};

// One normalised view of an Entra directory-audit record, from either export shape (#931 item 1):
// the Graph `directoryAudits` object (`activityDisplayName`, `initiatedBy`, `targetResources[]` each
// with `modifiedProperties[]`) and the Unified Audit Log's AzureActiveDirectory record (`Operation`,
// `Actor[]`, `Target[]`, top-level `ModifiedProperties[]`). The UAL identity arrays are read by the
// SHAPE of each entry — a GUID is an object id, an address with `@` is a UPN, a type-label word
// (`User`, `ServicePrincipal`, …) types the entries before it — never by the numeric `Type` code,
// which is not documented as stable.
//
// Property values arrive JSON-encoded in the Graph shape (`"[\"a\"]"`, `"\"x\""`, `"true"`) and either
// encoded or plain in UAL; every value is bounded before it is parsed, and an over-bound value is
// unreadable — its digest still identifies the row.

type Row = Record<string, unknown>;

export interface EntraTarget {
  type: string;
  id: string;
  name: string;
  upn: string;
}

export interface EntraProp {
  name: string;
  oldValue: unknown;
  newValue: unknown;
  /** Digest of the bounded raw new value — the row's identity when the value cannot be read. */
  rawDigest: string;
  unreadable: boolean;
  /** Which target the property belonged to (Graph shape); -1 for a top-level property (UAL). */
  targetIndex: number;
}

export interface EntraInitiator {
  kind: "user" | "app" | "unknown";
  id: string;
  upn: string;
  appId: string;
  name: string;
  ip: string;
  /** Every object id the record states for the initiator (UAL spreads one actor over several). */
  objectIds?: string[];
  /** UAL only: the record's UserType (4 = System, Microsoft's own service actors). */
  userType?: number;
  /** UAL only: UserId is `Certificate`, Microsoft's internal certificate-authenticated actor (#2549). */
  internalCertificate?: boolean;
}

export interface EntraAuditRecord {
  shape: "graph" | "ual";
  /** Normalised: dash variants → `-`, whitespace collapsed, trailing period stripped. */
  operation: string;
  /** Graph's four-valued result plus absent: a timeout is not a failure, and unknownFutureValue is not either. */
  outcome: "success" | "failure" | "timeout" | "unknownFutureValue" | "unknown";
  tenant: string;
  recordId: string;
  /** The request id both logs write for one change: `correlationId` (Graph), `InterSystemsId` (UAL). */
  correlationId: string;
  time: string;
  initiator: EntraInitiator;
  targets: EntraTarget[];
  props: EntraProp[];
}

export interface KeyDescription {
  keyId: string;
  keyType: string;
  usage: string;
  displayName: string;
}

export interface ConsentEntry {
  id: string;
  clientId: string;
  principalId: string;
  resourceId: string;
  consentType: string;
  scopes: string[];
}

const VALUE_MAX = 4096;
const DIGEST_HEX = 16;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TYPE_LABELS = new Set([
  "user",
  "serviceprincipal",
  "application",
  "role",
  "group",
  "directory",
  "policy",
  "device",
  "other",
]);
// Flag words that UAL writes as their own Actor/Target pair. They are not identifiers, so they add
// nothing to the identity being built. `NotAgentic` is the value observed in a real UAL directory-
// change export (#2484); add a value here only when a real export shows it.
const FLAG_VALUES = new Set(["notagentic"]);

// Entra's agentType values (Microsoft Graph `microsoft.graph.agentic.agentType`). The UAL writes the
// value as one more identifier pair; it says whether an identity is an AI agent, never what it is
// called, so it is dropped rather than read as a display name.
const AGENT_TYPES = new Set([
  "notagentic",
  "agenticapp",
  "agenticappinstance",
  "agentidentityblueprintprincipal",
  "agentiduser",
  "unknownfuturevalue",
]);

const digest = (s: string): string => createHash("sha256").update(s).digest("hex").slice(0, DIGEST_HEX);
export const isGuid = (s: string): boolean => GUID.test(s.trim());

/** Microsoft's operation literals use an ASCII hyphen; exports vary the dash and the spacing. */
export function normalizeOperation(op: string): string {
  return op
    .replace(/[‐-―−]/g, "-")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/\.$/, "");
}

/** JSON first (the documented encoding), the trimmed text otherwise; bounded before either. */
export function parseAuditValue(v: unknown): { value: unknown; unreadable: boolean; rawDigest: string } {
  const text = typeof v === "string" ? v : v === undefined || v === null ? "" : JSON.stringify(v);
  const rawDigest = digest(text);
  if (text.length > VALUE_MAX) return { value: null, unreadable: true, rawDigest };
  if (typeof v !== "string") return { value: v ?? null, unreadable: false, rawDigest };
  const t = v.trim();
  if (!t) return { value: "", unreadable: false, rawDigest };
  try {
    return { value: JSON.parse(t), unreadable: false, rawDigest };
  } catch {
    return { value: t, unreadable: false, rawDigest };
  }
}

const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : typeof v === "string" ? [v] : [];

// `[KeyIdentifier=…,KeyType=…,KeyUsage=…,DisplayName=…]` — one string per credential. Only the four
// named fields are read; anything else in the bracket is dropped, never rendered, never hashed.
export function parseKeyDescriptions(v: unknown): KeyDescription[] {
  return strings(v)
    .map((s) => {
      const m = /^\s*\[(.*)\]\s*$/s.exec(s);
      if (!m) return null;
      const fields = new Map<string, string>();
      for (const part of m[1].split(/,(?=\s*[A-Za-z]+=)/)) {
        const eq = part.indexOf("=");
        if (eq > 0) fields.set(part.slice(0, eq).trim().toLowerCase(), part.slice(eq + 1).trim());
      }
      const keyId = fields.get("keyidentifier") ?? "";
      if (!keyId) return null;
      return {
        keyId,
        keyType: fields.get("keytype") ?? "",
        usage: fields.get("keyusage") ?? "",
        displayName: fields.get("displayname") ?? "",
      };
    })
    .filter((k): k is KeyDescription => k !== null);
}

// `[] => [[Id: …, ClientId: …, PrincipalId: …, ResourceId: …, ConsentType: …, Scope: a b c, …]]` —
// the composite form of ConsentAction.Permissions. Each `[...]` entry is a list of `Key: value`
// pairs; the Scope value is a space-separated list.
export function parseConsentPermissions(v: unknown): ConsentEntry[] {
  const text = typeof v === "string" ? v : strings(v).join(" ");
  const after = text.includes("=>") ? text.slice(text.lastIndexOf("=>") + 2) : text;
  const entries: ConsentEntry[] = [];
  const re = /\[([^[\]]*)\]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(after)) !== null) {
    const body = m[1];
    if (!/\b(?:Id|ClientId|ResourceId|Scope|ConsentType)\s*:/i.test(body)) continue;
    const fields = new Map<string, string>();
    for (const part of body.split(/,(?=\s*[A-Za-z]+\s*:)/)) {
      const colon = part.indexOf(":");
      if (colon > 0) fields.set(part.slice(0, colon).trim().toLowerCase(), part.slice(colon + 1).trim());
    }
    entries.push({
      id: fields.get("id") ?? "",
      clientId: fields.get("clientid") ?? "",
      principalId: fields.get("principalid") ?? "",
      resourceId: fields.get("resourceid") ?? "",
      consentType: fields.get("consenttype") ?? "",
      scopes: (fields.get("scope") ?? "").split(/\s+/).filter(Boolean),
    });
  }
  return entries;
}

function outcomeOf(result: string): EntraAuditRecord["outcome"] {
  const r = result.trim().toLowerCase();
  if (/^(success|succeeded|successful|ok)$/.test(r)) return "success";
  if (/^(failure|failed)$/.test(r)) return "failure";
  if (r === "timeout") return "timeout";
  if (r === "unknownfuturevalue") return "unknownFutureValue";
  return "unknown";
}

/** The outcome as a word next to the posture: a change that is not a success is an attempt. */
export function outcomeWord(outcome: EntraAuditRecord["outcome"]): string {
  return outcome === "success"
    ? ""
    : outcome === "failure"
      ? "failed"
      : outcome === "timeout"
        ? "timed out"
        : "result unknown";
}

function prop(
  raw: unknown,
  targetIndex: number,
  nameKey: string,
  oldKey: string,
  newKey: string,
): EntraProp | null {
  if (!isObject(raw)) return null;
  const name = str(getCI(raw, nameKey)).trim();
  if (!name) return null;
  const nv = parseAuditValue(getCI(raw, newKey));
  const ov = parseAuditValue(getCI(raw, oldKey));
  return {
    name,
    oldValue: ov.value,
    newValue: nv.value,
    rawDigest: nv.rawDigest,
    unreadable: nv.unreadable || ov.unreadable,
    targetIndex,
  };
}

function readGraph(rec: Row): EntraAuditRecord {
  const by = getCI(rec, "initiatedBy");
  const user = isObject(by) ? getCI(by, "user") : undefined;
  const app = isObject(by) ? getCI(by, "app") : undefined;
  const initiator: EntraInitiator =
    isObject(app) && (str(getCI(app, "servicePrincipalId")) || str(getCI(app, "appId")))
      ? {
          kind: "app",
          id: str(getCI(app, "servicePrincipalId")),
          upn: "",
          appId: str(getCI(app, "appId")),
          name: str(getCI(app, "displayName")),
          ip: "",
          objectIds: [str(getCI(app, "servicePrincipalId"))].filter(Boolean),
        }
      : isObject(user) && (str(getCI(user, "id")) || str(getCI(user, "userPrincipalName")))
        ? {
            kind: "user",
            id: str(getCI(user, "id")),
            upn: str(getCI(user, "userPrincipalName")),
            appId: "",
            name: str(getCI(user, "displayName")),
            ip: str(getCI(user, "ipAddress")),
            objectIds: [str(getCI(user, "id"))].filter(Boolean),
          }
        : { kind: "unknown", id: "", upn: "", appId: "", name: "", ip: "" };
  const rawTargets = getCI(rec, "targetResources");
  const targets: EntraTarget[] = [];
  const props: EntraProp[] = [];
  (Array.isArray(rawTargets) ? rawTargets : []).forEach((t, i) => {
    if (!isObject(t)) return;
    targets.push({
      type: str(getCI(t, "type")),
      id: str(getCI(t, "id")),
      name: str(getCI(t, "displayName")),
      upn: str(getCI(t, "userPrincipalName")),
    });
    const mp = getCI(t, "modifiedProperties");
    for (const p of Array.isArray(mp) ? mp : []) {
      const parsed = prop(p, i, "displayName", "oldValue", "newValue");
      if (parsed) props.push(parsed);
    }
  });
  return {
    shape: "graph",
    operation: normalizeOperation(str(getCI(rec, "activityDisplayName"))),
    outcome: outcomeOf(str(getCI(rec, "result"))),
    tenant: str(getCI(rec, "tenantId")),
    recordId: str(getCI(rec, "id")),
    correlationId: str(getCI(rec, "correlationId")),
    time: str(getCI(rec, "activityDateTime")),
    initiator,
    targets,
    props,
  };
}

// UAL Actor/Target arrays: `[{ID, Type}, …]` — Microsoft's IdentityTypeValuePair collection, where
// ONE identity is spread over several pairs (a UPN, a PUID, a prefixed `ServicePrincipal_<guid>`
// object id, the bare guid, a type-label word, a display name). The numeric Type enum is not read:
// its values name the KIND of identifier, not the boundary between identities, and real exports
// disagree with the enum on the label pairs. An identity boundary is a prefixed `<Type>_<guid>`
// whose guid differs from the identity being built; every other pair adds an identifier to it.
const PREFIXED_ID =
  /^(user|serviceprincipal|application|group|role|device|policy|directory)_([0-9a-f-]{36})$/i;
function readIdentities(raw: unknown): EntraTarget[] {
  const out: EntraTarget[] = [];
  let cur: EntraTarget | null = null;
  const start = (): EntraTarget => {
    const t = { type: "", id: "", name: "", upn: "" };
    out.push(t);
    return t;
  };
  for (const e of Array.isArray(raw) ? raw : []) {
    const id = (isObject(e) ? str(getCI(e, "ID")) || str(getCI(e, "Id")) : "").trim();
    if (!id || FLAG_VALUES.has(id.toLowerCase())) continue;
    const prefixed = PREFIXED_ID.exec(id);
    if (prefixed) {
      const guid = prefixed[2].toLowerCase();
      if (!cur || (cur.id && cur.id.toLowerCase() !== guid)) cur = start();
      cur.type = cur.type || prefixed[1];
      cur.id = cur.id || guid;
      continue;
    }
    if (!cur) cur = start();
    const lower = id.toLowerCase();
    if (AGENT_TYPES.has(lower)) continue;
    if (TYPE_LABELS.has(lower)) cur.type = cur.type || id;
    else if (isGuid(id)) cur.id = cur.id || lower;
    else if (id.includes("@")) cur.upn = cur.upn || id;
    else if (!/^[0-9a-f]{16}$/i.test(id)) cur.name = cur.name || id; // a 16-hex PUID is not a name
  }
  return out.filter((t) => t.id || t.upn || t.name);
}

const EMPTY_GUID = "00000000-0000-0000-0000-000000000000";
const SP_ID = /^serviceprincipal_(.+)$/i;
interface ServicePrincipalActor {
  objectId: string;
  /** "" when the list does not state one in its documented place. */
  appId: string;
  /** The application's name, when its place in the list is known. */
  name?: string;
}
/**
 * The acting service principal (#4225), read by the documented order of the list: its name, its app id, then
 * `ServicePrincipal_<object id>`. The owner of an application chooses its name, so the name is never read as an
 * id, and no other place gives an app id (#4325). Null when the list does not prove the object id: a user or
 * another kind of object is in it, or two object ids are stated.
 */
function servicePrincipalActor(actor: unknown, userId: string): ServicePrincipalActor | null {
  // A blank entry keeps its place: the order is what tells the name from the app id.
  const listed = (Array.isArray(actor) ? actor : []).map((e) =>
    (isObject(e) ? str(getCI(e, "ID")) : "").trim(),
  );
  const ids = listed.map((id) => id.toLowerCase());
  const user = userId.toLowerCase();
  // The record's own UserId names the service principal that acted: what stands before it is the name, then the
  // app id when one is stated, whatever they look like.
  const confirmed = SP_ID.test(user) && ids.includes(user);
  const named = confirmed && (ids[1] === user || ids[2] === user);
  const third = ids[2] ?? "";
  const documented =
    isGuid(ids[1] ?? "") && ids[1] !== EMPTY_GUID && (confirmed ? third === user : SP_ID.test(third));
  const isOther = (id: string): boolean =>
    id === "user" || id.includes("@") || (PREFIXED_ID.test(id) && !SP_ID.test(id));
  const read = [...(named ? ids.slice(1) : ids), user];
  if (read.some(isOther)) return null;
  const objectIds = new Set(read.flatMap((id) => SP_ID.exec(id)?.[1] ?? []));
  const [objectId] = objectIds;
  if (objectIds.size !== 1 || !isGuid(objectId) || objectId === EMPTY_GUID) return null;
  if (!ids.includes(`serviceprincipal_${objectId}`)) return null;
  const appId = documented && ids[1] !== objectId ? ids[1] : "";
  return { objectId, appId, ...(named || appId ? { name: listed[0] } : {}) };
}

// UserType, as Microsoft documents it: 5 Application, 6 ServicePrincipal; 0 Regular, 2 Admin, 3
// DcAdmin, 4 System, 7 CustomPolicy, 8 SystemPolicy.
const APP_USER_TYPES = new Set([5, 6]);

function readUal(rec: Row): EntraAuditRecord {
  // The actor: the documented top-level fields first (UserId is the actor's UPN or app id, UserType
  // its kind), the Actor pairs for the object id and the display name.
  const actors = readIdentities(getCI(rec, "Actor"));
  const actor = actors[0];
  const userType = Number(str(getCI(rec, "UserType")));
  const userId = str(getCI(rec, "UserId")).trim();
  const typedApp =
    APP_USER_TYPES.has(userType) || actors.some((a) => /^(serviceprincipal|application)$/i.test(a.type));
  const own = typedApp || SP_ID.test(userId) ? servicePrincipalActor(getCI(rec, "Actor"), userId) : null;
  const actorIsApp = typedApp || own !== null;
  const upn = userId.includes("@") ? userId : own ? "" : (actor?.upn ?? "");
  const statedAppId = actorIsApp && isGuid(userId) ? userId.toLowerCase() : "";
  const initiator: EntraInitiator = {
    kind: actorIsApp
      ? "app"
      : upn || /^user$/i.test(actor?.type ?? "") || userType === 0 || userType === 2
        ? "user"
        : "unknown",
    id: own?.objectId ?? actor?.id ?? "",
    upn,
    appId: own && (!statedAppId || statedAppId === own.objectId) ? own.appId : statedAppId,
    name: own?.name ?? actor?.name ?? (actorIsApp && !isGuid(userId) ? userId : ""),
    ip: str(getCI(rec, "ActorIpAddress")) || str(getCI(rec, "ClientIP")),
    objectIds: own
      ? [own.objectId]
      : [...new Set([...actors.map((a) => a.id), PREFIXED_ID.exec(userId)?.[2] ?? ""].filter(Boolean))].map(
          (x) => x.toLowerCase(),
        ),
    ...(str(getCI(rec, "UserType")).trim() !== "" && Number.isFinite(userType) ? { userType } : {}),
    ...(userId === "Certificate" ? { internalCertificate: true } : {}),
  };
  const props: EntraProp[] = [];
  const mp = getCI(rec, "ModifiedProperties");
  for (const p of Array.isArray(mp) ? mp : []) {
    const parsed = prop(p, -1, "Name", "OldValue", "NewValue");
    if (parsed) props.push(parsed);
  }
  return {
    shape: "ual",
    operation: normalizeOperation(str(getCI(rec, "Operation")) || str(getCI(rec, "Operations"))),
    outcome: outcomeOf(str(getCI(rec, "ResultStatus"))),
    tenant: str(getCI(rec, "OrganizationId")) || str(getCI(rec, "TargetContextId")),
    recordId: str(getCI(rec, "Id")),
    correlationId: str(getCI(rec, "InterSystemsId")),
    time: str(getCI(rec, "CreationTime")) || str(getCI(rec, "CreationDate")),
    initiator,
    targets: readIdentities(getCI(rec, "Target")),
    props,
  };
}

// RecordType 8 is AzureActiveDirectory — the DIRECTORY audit. 9 (AccountLogon) and 15 (StsLogon)
// are sign-ins: they carry Actor/Target arrays too, and their ResultStatus says the HTTP call
// succeeded, not the login, so they must never be read as directory changes.
const DIRECTORY_RECORD_TYPE = 8;
const LOGON_OPERATION = /log(?:in|on)|signin|sign-in/i;

/** True for a UAL record that carries Entra DIRECTORY-audit detail (never a sign-in record). */
export function isEntraUalRecord(rec: Row): boolean {
  if (!/^azureactivedirectory$/i.test(str(getCI(rec, "Workload")).trim())) return false;
  const recordType = getCI(rec, "RecordType");
  if (recordType !== undefined && recordType !== null && String(recordType).trim() !== "")
    return Number(recordType) === DIRECTORY_RECORD_TYPE;
  return (
    !LOGON_OPERATION.test(str(getCI(rec, "Operation"))) &&
    (Array.isArray(getCI(rec, "ModifiedProperties")) || Array.isArray(getCI(rec, "Target")))
  );
}

/** Read either shape; null when the row is neither. */
export function readEntraAuditRecord(rec: Row): EntraAuditRecord | null {
  if (getCI(rec, "activityDisplayName") !== undefined) return readGraph(rec);
  if (isEntraUalRecord(rec)) return readUal(rec);
  return null;
}
