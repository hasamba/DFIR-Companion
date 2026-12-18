// Key Vault data-plane audit records (#3827): Log Analytics `AzureDiagnostics` (Category AuditEvent,
// ResourceProvider MICROSOFT.KEYVAULT, flattened `identity_claim_*_s` columns) and the
// diagnostic-settings PT1H.json shape (`identity.claim.*`, `properties.*`). The Activity importer
// claims both (operationName + resourceId), but read no identity and no secret name from them, so
// every SecretGet from one address folded into one counted row, whoever made it and whatever it read.
//
// The grade: a SecretGet / SecretList by a workload identity (an app or a managed identity) is Medium
// when its address, or the client program it calls with, is not usual for that identity in this
// upload (azureSourceHistory.ts). A person's reads are left alone: people move between networks all
// day, and a stolen workload credential used from somewhere else is the attack this catches — a VM's
// managed identity token replayed from an outside host, or a script on the VM reading secrets with a
// tool the application never used. The address is compared by network (/24, IPv6 /64): Azure's own
// services call from a pool of neighbouring addresses.

import { getCI, getPath, str } from "./siemFieldPick.js";
import type { SourceHistory, SourceSighting } from "./azureSourceHistory.js";

type Row = Record<string, unknown>;

const SECRET_READ_RE = /^secret(?:get|list)$/i;
const VAULT_RE = /\/providers\/microsoft\.keyvault\/vaults\/([^/]+)/i;

function pick(rec: Row, keys: string[]): string {
  for (const k of keys) {
    const v = k.includes(".") ? getPath(rec, k) : getCI(rec, k);
    const s = str(v).trim();
    if (s) return s;
  }
  return "";
}

// The diagnostic-settings shape names some claims by URI (Microsoft's Key Vault logging reference):
// a dotted path cannot reach a key that itself holds dots, so the claim object is read by key.
const OID_URI = "http://schemas.microsoft.com/identity/claims/objectidentifier";
const UPN_URI = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn";

function claim(rec: Row, keys: string[]): string {
  const c = getPath(rec, "identity.claim");
  if (!c || typeof c !== "object" || Array.isArray(c)) return "";
  for (const k of keys) {
    const s = str(getCI(c as Row, k)).trim();
    if (s) return s;
  }
  return "";
}

export interface KeyVaultFacts {
  /** The identity's stable key: its app id, else its object id. */
  identity: string;
  /** How the row names it: the user principal name, or the app id (+ the managed identity's VM). */
  display: string;
  /** An app or a managed identity, not a person. */
  workload: boolean;
  vault: string;
  /** The secret's name; "" for a list or a vault-level call. */
  secret: string;
  /** The client program, lowercased ("curl", "azsdk-net-security.keyvault.secrets"); "" when absent. */
  client: string;
}

/** A Key Vault data-plane record (an op with no provider path, on a vault resource), or null. */
export function keyVaultFacts(rec: Row, op: string, resource: string): KeyVaultFacts | null {
  const vault = VAULT_RE.exec(resource)?.[1];
  if (!vault || op.includes("/")) return null;
  const appid = pick(rec, ["identity_claim_appid_g"]) || claim(rec, ["appid"]);
  const oid =
    pick(rec, [
      "identity_claim_oid_g",
      "identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier_g",
    ]) || claim(rec, ["oid", OID_URI]);
  const upn =
    pick(rec, [
      "identity_claim_upn_s",
      "identity_claim_unique_name_s",
      "identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s",
    ]) || claim(rec, ["upn", "unique_name", UPN_URI]);
  const idtyp = (pick(rec, ["identity_claim_idtyp_s"]) || claim(rec, ["idtyp"])).toLowerCase();
  const mirid = pick(rec, ["identity_claim_xms_mirid_s"]) || claim(rec, ["xms_mirid"]);
  const identity = (appid || oid).toLowerCase();
  const host = /\/([^/]+)$/.exec(mirid)?.[1] ?? "";
  const base = upn || appid || oid;
  const secretUri = pick(rec, ["id_s", "properties.id", "requestUri_s", "properties.requestUri"]);
  const client = pick(rec, ["clientInfo_s", "properties.clientInfo"]);
  return {
    identity,
    display: host ? `${base} (managed identity of ${host})` : base,
    workload: !!identity && (idtyp === "app" || !!mirid || (!upn && idtyp !== "user")),
    vault,
    secret: /\/secrets\/([^/?#\s]+)/i.exec(secretUri)?.[1] ?? "",
    client: /^[^/\s(]+/.exec(client.trim())?.[0].toLowerCase() ?? "",
  };
}

/** The network an address belongs to for this check: IPv4 /24, IPv6 /64. */
export function addressNetwork(ip: string): string {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return `${ip.split(".").slice(0, 3).join(".")}.0/24`;
  if (ip.includes(":")) return `${ip.toLowerCase().split(":").slice(0, 4).join(":")}::/64`;
  return ip.toLowerCase();
}

const ADDRESS = "kv-address";
const CLIENT = "kv-client";

/** The sightings one Key Vault record adds to the upload's history: its network and its client. */
export function keyVaultSightings(
  f: KeyVaultFacts,
  ip: string,
  time: string,
  call: string,
): SourceSighting[] {
  if (!f.identity) return [];
  const out: SourceSighting[] = [];
  if (ip) out.push({ identity: `${ADDRESS}|${f.identity}`, source: addressNetwork(ip), time, call });
  if (f.client) out.push({ identity: `${CLIENT}|${f.identity}`, source: f.client, time, call });
  return out;
}

export interface KeyVaultNovelty {
  newAddress: boolean;
  newClient: boolean;
}

/** Why a workload identity's secret read is Medium, or null when it is not (or is not graded). */
export function keyVaultReadNovelty(
  f: KeyVaultFacts,
  op: string,
  sightings: SourceSighting[],
  history: SourceHistory | undefined,
): KeyVaultNovelty | null {
  if (!f.workload || !SECRET_READ_RE.test(op)) return null;
  const novel = (kind: string) => {
    const s = sightings.find((x) => x.identity.startsWith(`${kind}|`));
    return !!s && !history?.familiar(s);
  };
  const out = { newAddress: novel(ADDRESS), newClient: novel(CLIENT) };
  return out.newAddress || out.newClient ? out : null;
}

/** The row's wording for a graded read. */
export function keyVaultNoveltyWords(n: KeyVaultNovelty, ip: string, client: string): string {
  const parts = [
    n.newAddress ? `${ip || "this address"} is not a usual address for this identity in this upload` : "",
    n.newClient ? `client ${client} is new for this identity in this upload` : "",
  ].filter(Boolean);
  return ` — ${parts.join("; ")}`;
}
