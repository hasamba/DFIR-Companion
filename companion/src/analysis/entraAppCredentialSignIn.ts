// An application sign-in right after a credential was added to it, from a new address (#4008).
//
// Adding a client secret or certificate and then signing in as the application is how a stolen admin
// session turns into a lasting one. The add is graded High by itself; the sign-in that uses it was Low
// (secret) or Info (certificate), so synthesis never saw it and wrote that no sign-in with the new
// secret appeared. The rule: a SUCCESSFUL secret or certificate sign-in that
//   - comes from an address not usual for the application IN ITS UPLOAD (azureSourceHistory.ts, by
//     network, the rule the Key Vault and extension checks use; per upload by user decision), and
//   - follows, within 24 hours, a credential added to that application,
// is Medium, or High when the address carries a malicious threat-intel verdict in the case. The analyst's
// `attacker` label is not read here (#4029): attackerAddressRaise.ts raises every row of a labelled address.
//
// "That application's credential": the key id the sign-in names must be the added key id. Only a
// sign-in that names no key id is matched on the service principal / app id instead, and says so.
//
// The per-upload half — which sign-ins are from a new address — is entraSpSignInNovelty.ts; this
// module holds the join (the credential-add block is stamped by entraAuditImport.ts). The two halves come from different logs (Entra
// audit, service principal sign-ins), usually separate uploads, so the join runs in the merge chain
// over importer-stamped envelope blocks, never over description text. A new-address secret sign-in
// waits as a Low forensic row, so the audit log may arrive second; so does a certificate one that
// leaves an address the upload showed the app on. Only raises.

import type { EntraAppSignInBlock, EntraCredentialAddBlock } from "./canonicalEntra.js";
import { appendDerivedNote } from "./derivedNote.js";
import { actionableAssertions } from "./intelViews.js";
import { worstSeverity, type ForensicEvent, type IOC } from "./stateTypes.js";

/** The registered note name (derivedNote.ts). */
export const APP_CREDENTIAL_SIGN_IN_MARKER = "[new credential sign-in:";
const WINDOW_MS = 24 * 60 * 60 * 1000;

const lower = (s: string): string => s.trim().toLowerCase();

interface Add {
  time: number;
  block: EntraCredentialAddBlock;
}

/** The latest credential add the sign-in follows within the window, or undefined. */
function addBefore(adds: readonly Add[], s: EntraAppSignInBlock, time: number): Add | undefined {
  const sameApp = (b: EntraCredentialAddBlock): boolean =>
    (!!s.spId && b.subjectId === s.spId) || (!!s.appId && (b.appId === s.appId || b.subjectId === s.appId));
  let best: Add | undefined;
  for (const a of adds) {
    if (!(a.time < time && time - a.time <= WINDOW_MS)) continue;
    if (s.keyId ? a.block.keyId !== s.keyId : !sameApp(a.block)) continue;
    if (!best || a.time > best.time) best = a;
  }
  return best;
}

/** The lowercased addresses the case's IOCs carry a malicious intel verdict for. */
export function maliciousAddresses(iocs: readonly IOC[], at: string): Set<string> {
  const out = new Set<string>();
  for (const ioc of iocs) {
    if (ioc.type !== "ip") continue;
    if (!actionableAssertions(ioc, at).some((a) => a.verdict === "malicious")) continue;
    for (const v of [ioc.value, ...(ioc.aliasValues ?? [])]) out.add(lower(v));
  }
  return out;
}

const elapsed = (ms: number): string => {
  const minutes = Math.round(ms / 60_000);
  return minutes < 120 ? `${minutes} min` : `${Math.round(minutes / 60)} h`;
};

const ATTACKER_CLAUSE = "— the address is an attacker indicator in this case";

function reason(s: EntraAppSignInBlock, add: Add, time: number, attacker: boolean): string {
  const b = add.block;
  return [
    `signed in from ${s.ip}, an address new for this application in its sign-in upload,`,
    `${elapsed(time - add.time)} after a credential was added to it`,
    `(${new Date(add.time).toISOString()}, key ${b.keyId.slice(0, 8)}${b.keyName ? ` "${b.keyName.slice(0, 40)}"` : ""}${b.by ? ` by ${b.by.slice(0, 80)}` : ""})`,
    s.keyId
      ? "with that key"
      : "— the sign-in names no key id, so it is matched on the application, not the key",
    attacker ? ATTACKER_CLAUSE : "",
  ]
    .filter(Boolean)
    .join(" ");
}

/** The merge-chain pass: raise each waiting sign-in that follows a credential add the case holds. */
export function raiseAppCredentialSignIns(
  events: readonly ForensicEvent[],
  iocs: readonly IOC[],
  at: string,
): ForensicEvent[] {
  const adds: Add[] = [];
  for (const e of events) {
    const block = e.canonical?.entraCredentialAdd;
    const time = Date.parse(e.timestamp);
    if (block && Number.isFinite(time)) adds.push({ time, block });
  }
  if (!adds.length) return [...events];
  let malicious: Set<string> | undefined;
  return events.map((e) => {
    const s = e.canonical?.entraAppSignIn;
    if (!e.canonical || !s || s.raised === "High") return e;
    const time = Date.parse(e.timestamp);
    const add = addBefore(adds, s, time);
    if (!add) return e;
    malicious ??= maliciousAddresses(iocs, at);
    const attacker = malicious.has(lower(s.ip));
    const grade = attacker ? "High" : "Medium";
    if (s.raised === grade) return e;
    return {
      ...e,
      severity: worstSeverity(e.severity, grade),
      mitreTechniques: [...new Set([...(e.mitreTechniques ?? []), "T1078.004"])],
      description: appendDerivedNote(
        e.description,
        APP_CREDENTIAL_SIGN_IN_MARKER,
        reason(s, add, time, attacker),
      ),
      canonical: { ...e.canonical, entraAppSignIn: { ...s, raised: grade } },
    };
  });
}

/** The row an import before #4029 stamped: its address was labelled `attacker` at that moment. */
export const hasOldAttackerStamp = (e: ForensicEvent): boolean =>
  e.canonical?.entraAppSignIn?.attackerLabelled === true;

/**
 * Take the old stamp off, once. The High it gave becomes Medium only when nothing else can explain it:
 * no intel verdict, no tagger or Sigma raise, no recorded grade change, no second source. Any other row
 * keeps its grade — a High that may have been earned is never lowered on a guess.
 */
export function withoutOldAttackerStamp<E extends ForensicEvent>(e: E, malicious: ReadonlySet<string>): E {
  const s = e.canonical?.entraAppSignIn;
  if (!e.canonical || !s || !hasOldAttackerStamp(e)) return e;
  const { attackerLabelled: _stamp, ...block } = s;
  const labelOnly =
    s.raised === "High" &&
    e.severity === "High" &&
    !malicious.has(lower(s.ip)) &&
    !e.taggerRaisedFrom &&
    !e.canonical.producer.sigmaMatches?.length &&
    !e.revisions?.some((r) => r.severity) &&
    (e.sources?.length ?? 0) <= 1;
  const canonical = {
    ...e.canonical,
    entraAppSignIn: labelOnly ? { ...block, raised: "Medium" as const } : block,
  };
  if (!labelOnly) return { ...e, canonical };
  return {
    ...e,
    severity: "Medium",
    description: e.description.replace(` ${ATTACKER_CLAUSE}`, ""),
    canonical,
  };
}
