import { createHash } from "node:crypto";
import type { HostEvidence } from "./hostScopeAggregate.js";
import type { HostScopeDecision, HostScopeStatus } from "./hostScopeStore.js";

// When an analyst's scope decision needs a fresh look (#3419). Pure — no I/O.
//
// A decision goes stale only on what it actually asserted:
//   - `out-of-scope` says nothing about the case's window or tactics, so only THIS host's own evidence
//     can move it. Applying a scope window or a finding changing elsewhere in the case must not.
//   - `cleared` also claims the window and the case's tactics were checked, so a different window or
//     a tactic the case did not show before moves it. A tactic disappearing never does: the host was
//     checked against more, not less.
// Decisions recorded before #3419 carry only the combined hash, which cannot say which input moved.
// They keep the old comparison (staying stale is the safe side) with a reason that says so.

export const HOST_EVIDENCE_CHANGED = "evidence for this host changed since the decision was recorded";
export const LEGACY_BASIS_CHANGED =
  "the case changed since this decision was recorded (this host's evidence, the scope window or the " +
  "case's findings); it predates the detailed record, so press Reopen and record it again to refresh it";

type Window = { start: string | null; end: string | null };

/** This host's own evidence, nothing case-wide. */
export function hostEvidenceFingerprint(evidence: HostEvidence): string {
  const material = JSON.stringify([
    evidence.eventCount,
    evidence.firstSeen,
    evidence.lastSeen,
    [...evidence.sources].sort(),
  ]);
  return createHash("sha256").update(material).digest("hex").slice(0, 32);
}

export interface StalenessInput {
  decision: HostScopeDecision | undefined;
  derivedStatus: HostScopeStatus;
  /** The combined fingerprint the pre-#3419 basis recorded. */
  legacyFingerprint: string;
  hostFingerprint: string;
  window: Window;
  caseTactics: readonly string[];
}

// The statuses an analyst ASSERTS over the evidence; a reopen (`unknown`) retracts and cannot go stale.
const ASSERTING: readonly HostScopeStatus[] = ["cleared", "out-of-scope"];

function clearanceReason(scope: NonNullable<HostScopeDecision["basis"]["scope"]>, input: StalenessInput) {
  if (scope.window.start !== input.window.start || scope.window.end !== input.window.end) {
    return "the case's scope window changed since the clearance was recorded";
  }
  const checked = new Set(scope.caseTactics);
  const added = input.caseTactics.filter((t) => !checked.has(t));
  if (added.length) {
    return `the case now shows ${added.join(", ")}, which this clearance was not checked against`;
  }
  return undefined;
}

export function staleReason(input: StalenessInput): string | undefined {
  const { decision, derivedStatus } = input;
  if (!decision || !ASSERTING.includes(decision.to)) return undefined;
  const scope = decision.basis.scope;
  if (scope) {
    if (scope.hostFingerprint !== input.hostFingerprint) return HOST_EVIDENCE_CHANGED;
    if (decision.to === "cleared") {
      const reason = clearanceReason(scope, input);
      if (reason) return reason;
    }
  } else if (!decision.basis.evidenceFingerprint) {
    return "the decision recorded no evidence basis";
  } else if (decision.basis.evidenceFingerprint !== input.legacyFingerprint) {
    return LEGACY_BASIS_CHANGED;
  }
  if (decision.to === "cleared" && derivedStatus === "confirmed") return "a finding now references this host";
  return undefined;
}
