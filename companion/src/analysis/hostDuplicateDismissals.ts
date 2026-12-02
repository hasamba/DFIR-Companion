import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { lenientRows, preserveIfDamaged } from "../storage/lenientRows.js";
import { StateLock } from "./stateLock.js";
import { canonicalHostName } from "./hostAlias.js";

// Pairs the analyst has judged to be genuinely DIFFERENT machines, so the merge gate stops asking
// about them. This is the only piece of the gate that is persisted: the pending list itself is
// derived on read (findNearDuplicates minus these), and a MERGE needs no record here because a
// merged pair resolves to one canonical name and stops being a near-duplicate on its own.
//
// Corruption degrades to "no dismissals" rather than throwing. That direction is deliberate: the
// failure mode is re-asking about a pair the analyst already dismissed, which is a nuisance. The
// opposite default would silently un-gate a case, which is the thing this feature exists to prevent.

const dismissalSchema = z.object({
  canonical: z.string(),
  other: z.string(),
  dismissedAt: z.string(),
  dismissedBy: z.string(),
});

const dismissalsSchema = lenientRows(dismissalSchema);

export type HostDuplicateDismissal = z.infer<typeof dismissalSchema>;

// Order matters: "a" folded into "a.corp" is a different statement than the reverse, and the pair
// findNearDuplicates emits always puts the FQDN in `canonical`.
export function dismissalKey(canonical: string, other: string): string {
  return `${canonicalHostName(canonical)}|${canonicalHostName(other)}`;
}

// Serializes a case's load->modify->save section on host-duplicate-dismissals.json (follow-up to
// #682). Losing one of these re-arms the merge gate on a pair an analyst already judged to be two
// genuinely different machines, and the gate blocks synthesis — so the lost write does not merely
// forget a decision, it stalls the case until somebody makes the same call again. MODULE-level: the
// app builds this store twice (runtimeStores.ts and aiProviders.ts).
const hostDuplicateLock = new StateLock();

export class HostDuplicateDismissalStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "host-duplicate-dismissals.json");
  }

  // A damaged file (bad JSON included, which load() reads as none) is copied aside first (#3188).
  private async save(caseId: string, next: HostDuplicateDismissal[]): Promise<void> {
    await preserveIfDamaged(this.path(caseId), dismissalSchema);
    await atomicWrite(this.path(caseId), JSON.stringify(next, null, 2));
  }

  async load(caseId: string): Promise<HostDuplicateDismissal[]> {
    try {
      return dismissalsSchema.parse(JSON.parse(await readFile(this.path(caseId), "utf8")));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      return []; // malformed → treat as no dismissals (see the note above)
    }
  }

  // Idempotent: re-dismissing a pair keeps the FIRST decision, so the recorded timestamp and
  // analyst stay the ones who actually made the call.
  append(caseId: string, d: HostDuplicateDismissal): Promise<HostDuplicateDismissal[]> {
    return hostDuplicateLock.runExclusive(caseId, async () => {
      const existing = await this.load(caseId);
      const normalized: HostDuplicateDismissal = {
        ...d,
        canonical: canonicalHostName(d.canonical),
        other: canonicalHostName(d.other),
      };
      const key = dismissalKey(normalized.canonical, normalized.other);
      if (existing.some((e) => dismissalKey(e.canonical, e.other) === key)) return existing;
      const next = [...existing, normalized];
      await this.save(caseId, next);
      return next;
    });
  }

  // Removes exactly ONE dismissal (#1170) — never the whole file, which is the only workaround
  // today and silently re-arms every other pair the analyst already judged, not just this one.
  // The pair becomes eligible to be suggested again on the next read (the pending list is
  // derived, never cached) — re-arming the AI-synthesis gate too, if it was a blocking pair. That
  // is the correct, expected outcome of an explicit undo, not a side effect to guard against.
  remove(caseId: string, canonical: string, other: string): Promise<boolean> {
    return hostDuplicateLock.runExclusive(caseId, async () => {
      const existing = await this.load(caseId);
      const key = dismissalKey(canonical, other);
      const next = existing.filter((e) => dismissalKey(e.canonical, e.other) !== key);
      if (next.length === existing.length) return false;
      await this.save(caseId, next);
      return true;
    });
  }
}
