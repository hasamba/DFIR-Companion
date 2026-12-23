// MFA skipped through a trusted named location (#4011, T1556.009): an account is stopped at MFA from
// an address outside a trusted location, and within MFA_SKIP_WINDOW_HOURS signs in from inside it
// without MFA. Built on the sign-in observation store (#2301), like MFA fatigue (mfaFatigue.ts): the
// success is graded Info and never reaches the forensic timeline on its own. Pure.
//
// What stays quiet:
//   - the block itself came from inside the location;
//   - the success records a completed MFA step (nothing was skipped);
//   - the blocked address completed MFA afterwards (the block was the ordinary prompt);
//   - the location was not trusted at the time of the success.

import { createHash } from "node:crypto";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { normalizeTime, type MappedEvent } from "./siemImport.js";
import { isMfaBlock } from "./signInObservation.js";
import { namedLocationLabel, namedLocationLookup, type NamedLocationRecord } from "./namedLocations.js";
import { MFA_SKIP_EVENT_TYPE } from "./namedLocationCarry.js";
import type { StoredAuthObservation } from "./authObservationStore.js";

export const MFA_SKIP_WINDOW_HOURS = 4;
export const MFA_SKIP_ROWS_MAX = 256;
const IMPORTER = "m365";
const ID_PREFIX = "mfa-skip-";
const AGG_PREFIX = `mfa-skip|${IMPORTER}|`;

type Obs = StoredAuthObservation;

/** The stable forensic-timeline id of an MFA-skip row, or undefined for any other row. */
export function mfaSkipEventId(e: { aggKey?: string }): string | undefined {
  const k = e.aggKey;
  if (!k?.startsWith(AGG_PREFIX)) return undefined;
  const identity = k.slice(AGG_PREFIX.length);
  return /^[0-9a-f]{16}$/.test(identity) ? `${ID_PREFIX}${identity}` : undefined;
}

export interface MfaSkip {
  block: Obs; // the latest unresolved block before the success
  success: Obs;
  location: string;
}

const ms = (o: Obs): number => Date.parse(o.timestamp);

// A block sorts before a success in the same millisecond.
const compare = (a: Obs, b: Obs): number =>
  ms(a) - ms(b) || Number(a.outcome === "success") - Number(b.outcome === "success");

/** Every skip in the observations, earliest success first. Order-independent. */
export function mfaSkips(observations: readonly Obs[], ledger: readonly NamedLocationRecord[]): MfaSkip[] {
  const lookup = namedLocationLookup(ledger);
  const windowMs = MFA_SKIP_WINDOW_HOURS * 3_600_000;
  const groups = new Map<string, Obs[]>();
  for (const o of observations) {
    const account = o.account.trim().toLowerCase();
    if (!account || !o.hostOrTenant || !Number.isFinite(ms(o))) continue;
    if (o.outcome !== "success" && !isMfaBlock(o)) continue;
    const key = `${o.hostOrTenant}\n${account}`;
    (groups.get(key) ?? groups.set(key, []).get(key)!).push(o);
  }
  const skips: MfaSkip[] = [];
  for (const group of groups.values()) {
    let blocks: Obs[] = [];
    for (const o of group.sort(compare)) {
      if (o.outcome !== "success") {
        if (o.sourceIp) blocks.push(o);
        continue;
      }
      if (o.mfaDetail === "approved") {
        blocks = blocks.filter((b) => b.sourceIp !== o.sourceIp);
        continue;
      }
      const hit = lookup(o.sourceIp, o.timestamp).find((h) => h.trusted);
      if (!hit) continue;
      const outside = blocks.filter(
        (b) => ms(o) - ms(b) <= windowMs && !lookup(b.sourceIp, o.timestamp).some((h) => h.key === hit.key),
      );
      if (!outside.length) continue;
      skips.push({ block: outside[outside.length - 1], success: o, location: hit.name });
      blocks = []; // one row per block episode
    }
  }
  return skips.sort((a, b) => ms(a.success) - ms(b.success));
}

/** The row identity of a skip on this success: tenant, account and second. */
export const mfaSkipIdentity = (success: Obs): string =>
  createHash("sha256")
    .update(
      `${success.hostOrTenant}|${success.account.trim().toLowerCase()}|${success.timestamp.slice(0, 19)}`,
    )
    .digest("hex")
    .slice(0, 16);

function skipRow(s: MfaSkip): MappedEvent {
  const { block, success, location } = s;
  const identity = mfaSkipIdentity(success);
  const minutes = Math.round((ms(success) - ms(block)) / 60_000);
  const description = boundedTextTo(
    `MFA skipped through a trusted location: ${success.account} signed in at ${success.timestamp} from ` +
      `${namedLocationLabel(success.sourceIp, { name: location, trusted: true })} with no MFA step recorded, ` +
      `${minutes} min after an MFA block${block.resultCode ? ` (${block.resultCode})` : ""} at ${block.timestamp} ` +
      `from ${block.sourceIp} — tenant ${success.hostOrTenant}`,
    600,
  );
  return {
    timestamp: normalizeTime(success.timestamp),
    description,
    severity: "High",
    mitre: ["T1556.009", "T1078.004"],
    aggKey: boundedAggKey(`${AGG_PREFIX}${identity}`),
    sources: ["Entra ID"],
    canonical: createCanonicalEvent({
      event: { category: "authentication", type: MFA_SKIP_EVENT_TYPE, outcome: "success" },
      actor: { kind: "account", name: success.account },
      account: { name: success.account },
      network: { source: { address: success.sourceIp, provenance: "edge-observed" } },
      time: { observed: success.timestamp, normalized: normalizeTime(success.timestamp) },
      evidence: {
        rawRecords: [block, success].map((o) => ({
          source: IMPORTER,
          locator: `${o.importBatch}:${o.locator}`,
          ...(o.recordId ? { recordId: o.recordId } : {}),
        })),
      },
      producer: {
        importer: IMPORTER,
        parserVersion: "1",
        mappingVersion: "m365-mfa-skip-v1",
        ruleVersions: ["mfa-skip-v1"],
      },
    }),
  };
}

export function mfaSkipRowsFor(skips: readonly MfaSkip[]): MappedEvent[] {
  return skips.slice(0, MFA_SKIP_ROWS_MAX).map(skipRow);
}
