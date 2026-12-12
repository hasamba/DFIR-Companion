// Per-event CISA KEV matches for the CVEs a matched Sigma rule names (#3601).
//
// #3597 writes a matched Sigma rule's associated CVEs onto the event's rule line; the AI KEV digest and
// report §4.5.1 already say which are on KEV. This gives the dashboard the same answer per event, for
// the "on CISA KEV" note in the event's details and the KEV badge on its timeline row. It uses the
// report's reader (sigmaCveHits: overlay-written lines only) and the report's wording (sigmaKevNote),
// so the dashboard and the report agree on the same event.
//
// A rule-named CVE on KEV is a KEV match — unlike a #3598 entry-point candidate, which is an
// unverified product-level guess and never counts as one. A CVE named only in the description is
// deliberately not included: the issue is about the rule's associated CVEs.
//
// PURE: no I/O. Display only — never sent to the AI, never grades, never corroborates. Callers pass
// forensic-timeline events; the super-timeline is never read.

import { sigmaKevNote, type KevCatalog } from "./kev.js";
import { sigmaCveHits } from "./kevEventCves.js";
import type { ForensicEvent } from "./stateTypes.js";

type MatchEvent = Pick<ForensicEvent, "id" | "description" | "message" | "canonical">;

export interface KevSigmaCve {
  cveID: string;
  knownRansomware: boolean;
  /** The report's wording for a rule-associated CVE, naming the rules on this event that name it. */
  note: string;
}

export interface KevSigmaEventMatch {
  eventId: string;
  cves: KevSigmaCve[];
}

/** CVE → the titles of this event's rules naming it, first-seen order. */
function titlesByCve(e: MatchEvent): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const h of sigmaCveHits(e)) {
    const titles = out.get(h.cve) ?? [];
    if (!titles.includes(h.title)) out.set(h.cve, [...titles, h.title]);
  }
  return out;
}

function eventMatch(e: MatchEvent, catalog: KevCatalog): KevSigmaEventMatch | undefined {
  const cves = [...titlesByCve(e)].flatMap(([cve, titles]) => {
    const entry = catalog.get(cve);
    if (!entry) return [];
    return [
      {
        cveID: entry.cveID,
        knownRansomware: entry.knownRansomwareCampaignUse === "Known",
        note: sigmaKevNote(titles),
      },
    ];
  });
  return cves.length ? { eventId: e.id, cves } : undefined;
}

/** The events with at least one KEV-listed CVE named by their matched Sigma rules. */
export function buildKevSigmaEventMatches(
  events: readonly MatchEvent[],
  catalog: KevCatalog,
): KevSigmaEventMatch[] {
  if (!catalog.size) return [];
  return events.flatMap((e) => {
    const m = eventMatch(e, catalog);
    return m ? [m] : [];
  });
}
