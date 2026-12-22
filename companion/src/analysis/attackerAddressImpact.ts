// What a label on an address would change, before the analyst sets it (#4029). Read-only: it writes no row,
// starts no run, and its numbers go to the analyst's screen only.
//
// The forensic count is the sync's own decision (attackerAddressSync.ts wantedRow), so the question and
// the result cannot disagree. The super-timeline count is the one read of the raw record here: rows the
// case minimum kept out, which a label does not raise. It is bounded and says when it was cut.
import {
  attackerAddresses,
  canRaise,
  matchAttackerAddress,
  normalizeAddress,
  type AttackerLabels,
} from "./attackerAddressRaise.js";
import { candidatePages, wantedRow, type AttackerSyncDeps } from "./attackerAddressSync.js";
import { hasOldAttackerStamp } from "./entraAppCredentialSignIn.js";
import { attributionKey } from "./iocAttribution.js";
import { SEVERITY_RANK, type ForensicEvent, type Severity } from "./stateTypes.js";

/** The most super-timeline rows one count reads. */
export const IMPACT_SUPER_ROWS = 2000;
const SUPER_BATCH_ROWS = 500;

export interface AttackerImpact {
  /** Forensic rows the change raises to High. */
  raise: number;
  /** Forensic rows it returns to their own grade. */
  lower: number;
  /** Inbound connections the network refused: left as they are. */
  refusedInbound: number;
  /** Low and Medium rows of the address that are only in the super-timeline. */
  belowMinimum: number;
  /** True when the read stopped at its limit, so the number is a lower bound. */
  belowMinimumIsFloor: boolean;
}

export interface AttackerImpactDeps extends Pick<AttackerSyncDeps, "store" | "malicious"> {
  labels: AttackerLabels;
  min: Severity;
  /** The raw record, narrowed to rows whose text holds the address. */
  superRows?(caseId: string, address: string, batch: number): AsyncIterable<ForensicEvent[]>;
}

/** The labels as they would be with `label` on `value` (null = no label). */
function labelsAfter(labels: AttackerLabels, value: string, label: string | null): AttackerLabels {
  const key = attributionKey(value);
  const rest = Object.fromEntries(Object.entries(labels).filter(([k]) => k !== key));
  return label ? { ...rest, [key]: { value, label } } : rest;
}

const isGraded = (e: ForensicEvent): boolean => e.severity === "Low" || e.severity === "Medium";

async function countBelowMinimum(
  deps: AttackerImpactDeps,
  caseId: string,
  address: string,
): Promise<{ count: number; cut: boolean }> {
  if (!deps.superRows || SEVERITY_RANK[deps.min] >= SEVERITY_RANK.Low) return { count: 0, cut: false };
  const only = new Set([address]);
  let count = 0;
  let read = 0;
  for await (const batch of deps.superRows(caseId, address, SUPER_BATCH_ROWS)) {
    const page = batch.slice(0, IMPACT_SUPER_ROWS - read);
    read += page.length;
    const hits = page.filter((e) => {
      const match = matchAttackerAddress(e, only);
      return isGraded(e) && canRaise(e) && !!match && match !== "refused";
    });
    // A row both timelines hold is counted where it is raised.
    const held = hits.length
      ? new Set(
          (
            await deps.store.forensicRowsById(
              caseId,
              hits.map((e) => e.id),
            )
          ).map((r) => r.event.id),
        )
      : new Set<string>();
    count += hits.filter((e) => !held.has(e.id)).length;
    if (page.length < batch.length || read >= IMPACT_SUPER_ROWS) return { count, cut: true };
  }
  return { count, cut: false };
}

/** Count what `label` on `value` would change. */
export async function attackerImpact(
  deps: AttackerImpactDeps,
  caseId: string,
  value: string,
  label: string | null,
): Promise<AttackerImpact> {
  const none = { raise: 0, lower: 0, refusedInbound: 0, belowMinimum: 0, belowMinimumIsFloor: false };
  const address = normalizeAddress(value);
  if (!address) return none;
  const addresses = attackerAddresses(labelsAfter(deps.labels, value, label));
  const only = new Set([address]);
  let malicious: ReadonlySet<string> | undefined;
  const out = { ...none };
  for await (const page of candidatePages({ store: deps.store, addresses }, caseId)) {
    if (page.some((r) => hasOldAttackerStamp(r.event))) malicious ??= await deps.malicious();
    for (const { event } of page) {
      const next = wantedRow(event, { addresses }, malicious ?? new Set());
      if (label === "attacker" && matchAttackerAddress(event, only) === "refused") out.refusedInbound++;
      if (next.attackerRaise && !event.attackerRaise) out.raise++;
      else if (!next.attackerRaise && next.severity !== event.severity) out.lower++;
    }
  }
  if (label !== "attacker") return out;
  const below = await countBelowMinimum(deps, caseId, address);
  return { ...out, belowMinimum: below.count, belowMinimumIsFloor: below.cut };
}

const CONFIRM_DEFAULT = 200;

/** How many changed rows the dashboard may change without asking first. 0 always asks. */
export function readAttackerRaiseConfirm(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.DFIR_ATTACKER_RAISE_CONFIRM ?? "").trim();
  return /^\d{1,9}$/.test(raw) ? Number(raw) : CONFIRM_DEFAULT;
}
