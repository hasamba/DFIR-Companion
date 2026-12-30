import { createHash } from "node:crypto";
import type { EntraAuditRecord, EntraInitiator, EntraProp } from "./entraAuditRecord.js";
import type { SettingReading } from "./entraSettingReading.js";

// Entra changes to who the tenant trusts and what protects it. Each was an ungraded operation, so it
// stayed Info and synthesis never read it. The operation names are Microsoft's own (Entra audit
// activity reference). All are rare administrative changes, and all can be ordinary work, so the
// grade is Medium: a lead, not a finding.
//   - Federation of a domain: whoever controls the federation can sign in as its users (T1484.002).
//     High only when the NEW issuer is on the host `any.sts`, the value a public backdoor tool writes.
//   - The sync identity of a user (SourceAnchor / ImmutableId): the value a federated token is matched
//     to (T1098). Directory sync writes it for every synced user, so its own account is left alone.
//   - Security defaults, and cross-tenant access and sync settings. A setting that is removed is not
//     graded, and neither are security defaults the record shows turned ON.
// Pure.

const VALUE_MAX = 120;
const ANCHORS = new Set(["sourceanchor", "immutableid", "onpremisesimmutableid"]);
const FEDERATION_OPS = new Set(["set federation settings on domain", "set domain authentication"]);
const CROSS_TENANT_OPS = new Set([
  "add a partner to cross-tenant access setting",
  "add a domain-based partner to cross-tenant access setting",
  "update a partner cross-tenant access setting",
  "update a domain-based partner to cross-tenant access setting",
  "update the company default cross-tenant access setting",
  "reset the cross-tenant access default setting",
  "create a partner cross-tenant identity sync setting",
  "update a partner cross-tenant identity sync setting",
]);
const SECURITY_DEFAULTS_OP = "update security defaults";
const BACKDOOR_ISSUER = /^https?:\/\/any\.sts(?:[/:]|$)/i;
// The account Entra Connect creates: Sync_<server>_<12 hex>@<tenant>.onmicrosoft.com. The whole form
// is required, because an administrator can name an ordinary account "Sync_…".
const SYNC_ACCOUNT = /^(?:sync_[^@\s]+_[0-9a-f]{12}|adtoaadsyncserviceaccount)@[^@\s]+\.onmicrosoft\.com$/i;
// Entra Connect that signs in as an application: Microsoft documents `ConnectSyncProvisioning_*`.
const SYNC_APP = /^connectsyncprovisioning_\S+$/i;
// A name is not proof: someone who can create users or applications can copy one. The creation is its
// own graded row, and grading sync itself would put one row per synced user in the timeline.
const isDirectorySync = (i: EntraInitiator): boolean =>
  SYNC_ACCOUNT.test(i.upn.trim()) || (i.kind === "app" && SYNC_APP.test(i.name.trim()));

const digest = (s: string): string => createHash("sha256").update(s).digest("hex").slice(0, 16);

/** The first text (or number, from an all-digit value) in a value: Graph and the unified log wrap a single value in a list. */
function firstText(v: unknown): string {
  const x: unknown = Array.isArray(v)
    ? v.find((e) => typeof e === "number" || (typeof e === "string" && e.trim()))
    : v;
  return typeof x === "string" ? x.trim() : typeof x === "number" ? String(x) : "";
}
const shown = (s: string): string =>
  s.replace(/\s+/g, " ").replace(/\[/g, "(").replace(/\]/g, ")").slice(0, VALUE_MAX);

/** Every property's new value, so two different changes by one person never fold into one row. */
const deltaOf = (props: readonly EntraProp[]): string =>
  digest(props.map((p) => `${p.name.toLowerCase()}=${p.rawDigest}`).join("|"));

function federationReading(props: readonly EntraProp[]): SettingReading {
  const issuer = firstText(
    props.find((p) => p.name.toLowerCase() === "issueruri" && !p.unreadable)?.newValue,
  );
  const backdoor = BACKDOOR_ISSUER.test(issuer);
  return {
    property: "federation",
    verb: "changes how a domain signs in",
    infinitive: "change how a domain signs in",
    words: issuer
      ? `new issuer ${shown(issuer)}${backdoor ? " — the issuer a known federation backdoor tool writes" : ""}`
      : "",
    severity: backdoor ? "High" : "Medium",
    mitre: ["T1484.002"],
    delta: deltaOf(props),
  };
}

/** The on/off state a security-defaults record states after the change, or null when it states none. */
function enabledAfter(props: readonly EntraProp[]): boolean | null {
  const v = props.find((p) => p.name.toLowerCase() === "isenabled" && !p.unreadable)?.newValue;
  const text = String(Array.isArray(v) ? v[0] : (v ?? "")).toLowerCase();
  return text === "true" ? true : text === "false" ? false : null;
}

function securityDefaultsReading(props: readonly EntraProp[]): SettingReading | null {
  const enabled = enabledAfter(props);
  if (enabled === true) return null;
  const off = enabled === false;
  return {
    property: "securityDefaults",
    verb: off ? "turns security defaults off" : "changes security defaults",
    infinitive: off ? "turn security defaults off" : "change security defaults",
    words: off ? "" : "whether they are now on or off is not in this record",
    severity: "Medium",
    mitre: off ? ["T1556.006"] : [],
    delta: deltaOf(props),
  };
}

/** The reading of an operation that is itself the signal, or null for any other operation. */
export function trustReading(r: EntraAuditRecord): SettingReading | null {
  const op = r.operation.toLowerCase();
  if (FEDERATION_OPS.has(op)) return federationReading(r.props);
  if (op === SECURITY_DEFAULTS_OP) return securityDefaultsReading(r.props);
  if (!CROSS_TENANT_OPS.has(op)) return null;
  return {
    property: "crossTenantAccess",
    verb: "changes which outside tenants are trusted",
    infinitive: "change which outside tenants are trusted",
    words: "",
    severity: "Medium",
    mitre: ["T1484.002"],
    delta: deltaOf(r.props),
  };
}

/** An "Update user" that gives the user a new sync identity, unless directory sync made it. */
export function syncIdentityReading(
  props: readonly EntraProp[],
  initiator: EntraInitiator,
): SettingReading | null {
  if (isDirectorySync(initiator)) return null;
  const p = props.find((x) => ANCHORS.has(x.name.toLowerCase()) && !x.unreadable);
  const after = p ? firstText(p.newValue) : "";
  if (!p || !after || after === firstText(p.oldValue)) return null;
  return {
    property: "syncIdentity",
    verb: "sets the sync identity a federated sign-in is matched to",
    infinitive: "set the sync identity a federated sign-in is matched to",
    words: `${p.name} is now ${shown(after)}`,
    severity: "Medium",
    mitre: ["T1098"],
    delta: digest(after),
  };
}
