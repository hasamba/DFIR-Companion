import { resolveHost, type HostAliasIndex } from "./hostAlias.js";
import type { HostScopeRow } from "./hostScope.js";

// What the forensic timeline's "Hide out-of-scope" toggle may hide (#3344). A view filter only: the
// ledger the reports and the redacted export quote does not carry this, the route response does.
// Pure — no I/O.
//
// A host is hidden only while its out-of-scope decision still holds on the evidence. A stale
// decision, or a host a finding links to (derived `confirmed`), stays visible: hiding it would put
// attacker activity behind a flag nobody re-reads, which is what the escalate-only rule in
// hostScope.ts exists to prevent. Those hosts are counted so the toggle can say they need review.

export interface OutOfScopeView {
  outOfScopeSpellings: string[];
  outOfScopeShownForReview: number;
}

type ScopeRow = Pick<HostScopeRow, "name" | "effectiveStatus" | "derivedStatus" | "stale">;

function hides(row: ScopeRow): boolean {
  return row.effectiveStatus === "out-of-scope" && !row.stale && row.derivedStatus !== "confirmed";
}

// Every spelling — the row name, a fleet short name or client id, an analyst-merged name — that
// resolves through the SAME alias index the ledger was built with to a host the toggle hides. A
// candidate is kept by where it resolves, never by being a row name: a merge can name a row after a
// spelling the fleet links to another machine, and that machine's raw events must stay visible.
export function outOfScopeView(
  ledger: { hosts: readonly ScopeRow[] },
  index: HostAliasIndex,
): OutOfScopeView {
  const outOfScope = ledger.hosts.filter((h) => h.effectiveStatus === "out-of-scope");
  const hidden = new Set(outOfScope.filter(hides).map((h) => h.name));
  const candidates = new Set<string>([...index.canonicalOf.keys(), ...hidden]);
  const spellings = [...candidates].filter((c) => hidden.has(resolveHost(index, c)));
  return {
    outOfScopeSpellings: spellings.sort(),
    outOfScopeShownForReview: outOfScope.length - hidden.size,
  };
}
