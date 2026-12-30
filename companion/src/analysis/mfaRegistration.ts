// The Entra audit records the long-unused-account check reads: an MFA method that was registered, and
// an account that was created. Kept beside the person sign-ins (personSignInRow.ts `mark`), so an
// audit log and a sign-in log may arrive in any order. Pure.

import {
  normalizeOperation,
  readEntraAuditRecord,
  type EntraAuditRecord,
  type EntraProp,
} from "./entraAuditRecord.js";
import { isExportCsvLocalTime } from "./m365ExportAdapters.js";
import { personSignIn, type PersonSignIn, type PersonSignInMark } from "./personSignInRow.js";
import { getCI, isObject, str } from "./siemFieldPick.js";
import { cleanIp, normalizeTime } from "./siemImport.js";

type Row = Record<string, unknown>;

// Entra's own names (the audit activity reference). "Started", "canceled", "changed default" and
// "deleted" are other operations: none of them adds a method.
const REGISTERED = new Set([
  "user registered security info",
  "user registered all required security info",
  "admin registered security info",
  "add passkey (device-bound)",
]);
const CREATED = new Set(["add user", "invite external user", "redeem external user invite"]);
const UPDATED = "update user";

const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

const phoneOf = (v: unknown): string => {
  const entry = Array.isArray(v) ? v[0] : v;
  return isObject(entry) ? str(getCI(entry, "PhoneNumber")).trim() : "";
};

// An authenticator app's entry is rewritten each time it is used, so only a longer list is a new one.
function addsMethod(p: EntraProp): boolean {
  if (p.unreadable) return false;
  const name = p.name.toLowerCase();
  if (name === "strongauthenticationmethod" || name === "strongauthenticationphoneappdetail")
    return list(p.newValue).length > list(p.oldValue).length;
  if (name !== "strongauthenticationuserdetails") return false;
  const after = phoneOf(p.newValue);
  return after !== "" && after !== phoneOf(p.oldValue);
}

function markOf(r: EntraAuditRecord): PersonSignInMark | undefined {
  const op = r.operation.toLowerCase();
  if (REGISTERED.has(op)) return "mfa-registered";
  if (CREATED.has(op)) return "account-created";
  return op === UPDATED && r.props.some(addsMethod) ? "mfa-registered" : undefined;
}

/** The person the record changed: its target, or the actor where people change only themselves. */
function accountOf(r: EntraAuditRecord, rec: Row): string {
  const target = r.targets.find((t) => t.upn)?.upn;
  if (target) return target;
  const object = str(getCI(rec, "ObjectId")).trim();
  if (object.includes("@")) return object;
  return /^user /i.test(r.operation) ? r.initiator.upn : "";
}

/** The mark one Microsoft 365 record leaves, if any. A change that did not succeed leaves none. */
export function mfaMarks(rec: Row): PersonSignIn[] {
  const named = str(getCI(rec, "activityDisplayName") ?? getCI(rec, "Operation"));
  const op = normalizeOperation(named).toLowerCase();
  if (op !== UPDATED && !REGISTERED.has(op) && !CREATED.has(op)) return [];
  const r = readEntraAuditRecord(rec);
  const mark = r?.outcome === "success" ? markOf(r) : undefined;
  if (!r || !mark || isExportCsvLocalTime(r.time)) return [];
  const account = accountOf(r, rec);
  const by = r.initiator.upn || r.initiator.name;
  const row = personSignIn({
    provider: r.shape === "graph" ? "entra" : "m365-ual",
    time: normalizeTime(r.time),
    account,
    ip: cleanIp(r.initiator.ip),
    recordId: r.recordId,
    mark,
    ...(by.toLowerCase() === account.toLowerCase() ? {} : { by }),
  });
  return row ? [row] : [];
}
