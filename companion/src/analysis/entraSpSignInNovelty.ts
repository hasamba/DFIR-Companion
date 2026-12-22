// The per-upload half of the new-credential sign-in rule (#4008, entraAppCredentialSignIn.ts): where
// each application signed in from, over one upload, and the block a secret or certificate sign-in
// from an address new for it carries. "New" is azureSourceHistory.ts's rule, by network, the one the
// Key Vault and extension checks use — per upload, never case-wide (user decision, 2026-12-17).

import { addressNetwork } from "./azureCallerNetwork.js";
import { createSourceHistory, type SourceSighting } from "./azureSourceHistory.js";
import type { EntraAppSignInBlock } from "./canonicalEntra.js";
import { isServicePrincipalSignIn, readSpSignIn, type SpSignIn } from "./entraAuditImport.js";
import { normalizeTime } from "./siemImport.js";

type Row = Record<string, unknown>;

const SECRET_OR_CERT_RE = /clientsecret|certificate|clientassertion/i;

const lower = (s: string): string => s.trim().toLowerCase();

/** The sign-in as the per-upload history reads it. */
function sighting(s: SpSignIn, rec: Row): SourceSighting {
  return {
    identity: s.appId || s.spId,
    source: s.ip ? addressNetwork(s.ip) : "",
    time: normalizeTime(s.observed),
    call: typeof rec.id === "string" ? rec.id : "",
  };
}

export interface SpNewAddress {
  block: EntraAppSignInBlock;
  /** The upload shows the app on another address earlier: a certificate row is held as Low for it. */
  departs: boolean;
}

export interface SpSignInHistory {
  add(records: readonly Row[]): void;
  /** Set when the sign-in is a secret / certificate success from an address new for the app. */
  candidate(rec: Row, attackerAddresses?: ReadonlySet<string>): SpNewAddress | null;
}

/**
 * Where each application signed in from, over one upload. Successful sign-ins only: a rejected
 * guess from an address must not make that address usual.
 */
export function createSpSignInHistory(records: readonly Row[] = []): SpSignInHistory {
  const history = createSourceHistory();
  // Each application's earliest sign-in: "new" with nothing before it is not a departure from a habit.
  const firstSeen = new Map<string, number>();
  const add = (batch: readonly Row[]): void => {
    for (const rec of batch) {
      if (!isServicePrincipalSignIn(rec)) continue;
      const s = readSpSignIn(rec);
      if (s.outcome !== "success" || !s.ip) continue;
      const seen = sighting(s, rec);
      history.add(seen);
      const time = Date.parse(seen.time);
      const id = lower(seen.identity);
      if (Number.isFinite(time) && !(time >= firstSeen.get(id)!)) firstSeen.set(id, time);
    }
  };
  add(records);
  return {
    add,
    candidate(rec, attackerAddresses) {
      const s = readSpSignIn(rec);
      if (s.outcome !== "success" || !s.ip || !SECRET_OR_CERT_RE.test(s.credType)) return null;
      const seen = sighting(s, rec);
      if (!seen.identity || !seen.time || history.familiar(seen)) return null;
      return {
        block: {
          spId: lower(s.spId),
          appId: lower(s.appId),
          ip: s.ip,
          keyId: lower(s.credKeyId),
          ...(attackerAddresses?.has(lower(s.ip)) ? { attackerLabelled: true } : {}),
        },
        departs: (firstSeen.get(lower(seen.identity)) ?? Infinity) < Date.parse(seen.time),
      };
    },
  };
}
