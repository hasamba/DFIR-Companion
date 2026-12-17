// The object slot of an Entra permission-grant row (#3742): `<permission> on <API> for <grantee>
// (<consent words>)`, bounded to the 150-char object slot of renderAwsDescription.
//
// The permission name used to sit in the 90-char posture slot, where the failure wording of a
// failed, timed-out or result-unknown row shared it, so a 43-char Microsoft Graph permission read
// `DeviceManagementServiceConfig.ReadWrit…`. It now leads the object slot. The sentence a
// successful row reads is unchanged ("grants application permission <name> on <API> for …"), so the
// tags.yaml rules that match "application permission <name> on " still match.
//
// renderAwsDescription clips the object from the END — the consent words first, then the grantee.
// So the object is bounded here, in a fixed give-way order, and only text the stored change keeps
// elsewhere, or curated wording, gives way:
//   1. the one-user principal short id (whole in `consent.principalId`);
//   2. the unidentified API's record label, down to "…" (whole in `resource.name`, and the row's
//      "API not identified" qualifier says so) — or, for an identified API, its short label;
//   3. the consent kind: "admin consent" → "admin", then dropped (`consent.admin` keeps it);
//   4. last, the permission name itself (whole in `capability.value`) — only a custom app-role
//      value longer than any Microsoft Graph name can reach this step.
// The grantee and the consent reach ("for all users" / "for one user") are never clipped. Worst
// identified case: a 55-char Graph name + " on Graph for " + a 60-char grantee + " (for all users)"
// = 145.

import { OBJECT_MAX } from "./awsDescription.js";

export interface GrantObjectParts {
  /** The permission (scope or app-role value), as the record states it. */
  value: string;
  /** The identified API's name (KNOWN_APIS), or "" when the API is not identified. */
  api: string;
  /** The unidentified API's label: its record display name or short id. */
  apiName: string;
  grantee: string;
  admin: boolean | null;
  allUsers: boolean | null;
  /** The one-user consent's short principal id, or "". */
  principalShort: string;
}

// Curated short labels for the identified APIs — used only when the full label does not fit.
const SHORT_API: Readonly<Record<string, string>> = {
  "Microsoft Graph": "Graph",
  "Azure AD Graph": "AAD Graph",
  "Exchange Online": "Exchange",
  "SharePoint Online": "SharePoint",
};

type Kind = "full" | "short" | "none";
interface Step {
  id: boolean;
  trimApi: boolean;
  kind: Kind;
}
// Tried in order; the first that fits is the object. The last one also clips the name.
const STEPS: readonly Step[] = [
  { id: true, trimApi: false, kind: "full" },
  { id: false, trimApi: false, kind: "full" },
  { id: false, trimApi: true, kind: "full" },
  { id: false, trimApi: true, kind: "short" },
  { id: false, trimApi: true, kind: "none" },
];

const clip = (s: string, max: number): string =>
  s.length <= max ? s : `${s.slice(0, Math.max(0, max - 1))}…`;

function kindWord(admin: boolean | null, kind: Kind): string {
  if (admin === null || kind === "none") return "";
  if (kind === "short") return admin ? "admin" : "user";
  return admin ? "admin consent" : "user consent";
}

function consentText(p: GrantObjectParts, step: Step): string {
  const reach =
    p.allUsers === true
      ? "for all users"
      : p.allUsers === false
        ? `for one user${step.id && p.principalShort ? ` ${p.principalShort}` : ""}`
        : "";
  const words = [kindWord(p.admin, step.kind), reach].filter(Boolean);
  return words.length ? ` (${words.join(", ")})` : "";
}

/** ` on <API>` for `step`, the unidentified label clipped to what `room` leaves when trimming. */
function apiText(p: GrantObjectParts, step: Step, room: number): string {
  if (p.api) return ` on ${step.trimApi ? (SHORT_API[p.api] ?? p.api) : p.api}`;
  const name = p.apiName.trimEnd() || "unknown";
  return ` on API ${step.trimApi ? clip(name, Math.max(1, room - " on API ".length)) : name}`;
}

/** The bounded object slot of a permission-grant row. */
export function grantObject(p: GrantObjectParts, max: number = OBJECT_MAX): string {
  const grantee = ` for ${p.grantee.trimEnd()}`;
  let last = "";
  for (const step of STEPS) {
    const after = `${grantee}${consentText(p, step)}`;
    const api = apiText(p, step, max - p.value.length - after.length);
    last = `${p.value}${api}${after}`;
    if (last.length <= max) return last;
  }
  // Only the permission name is left to give way.
  const rest = last.slice(p.value.length);
  return `${clip(p.value, Math.max(1, max - rest.length))}${rest}`;
}
