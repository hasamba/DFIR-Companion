// Labelling addresses that fall inside a Conditional Access named location (#4011). The row's own
// source and destination addresses are looked up in the case's ledger (namedLocations.ts) at the
// row's time, and the answer goes in a derived note, so the dashboard, reports and the AI prompt all
// read it. A RECOMPUTATION, like the caller-name carry (#2490): the note this pass wrote is removed
// and written again, so an Undo or a later change takes it back. Pure: same object when unchanged.

import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import { appendDerivedNote, splitDerivedNotes, WIDE_DESCRIPTION_BASE_MAX } from "./derivedNote.js";
import { namedLocationLabel, namedLocationLookup, type NamedLocationLedger } from "./namedLocations.js";

export const NAMED_LOCATION_MARKER = "[named location:";
/** The MFA-skip row (namedLocationMfaSkip.ts) words its own label. */
export const MFA_SKIP_EVENT_TYPE = "mfa-skip-named-location";
const OWN_NOTE = /(?<!\s)\s*\[named location: [^[\]]*\]/g;

/** The labels for a row's addresses, "" when none is inside a named location. */
function labelsFor(e: ForensicEvent, lookup: ReturnType<typeof namedLocationLookup>): string {
  if (e.canonical?.event.type === MFA_SKIP_EVENT_TYPE) return "";
  const net = e.canonical?.network;
  const addresses = [...new Set([net?.source?.address, net?.destination?.address])];
  return addresses
    .flatMap((a) =>
      a
        ? lookup(a, e.timestamp)
            .slice(0, 2)
            .map((hit) => namedLocationLabel(a, hit))
        : [],
    )
    .join("; ");
}

function relabel(e: ForensicEvent, labels: string): ForensicEvent {
  const had = e.description.includes(NAMED_LOCATION_MARKER);
  if (!had && !labels) return e;
  const { base, notes } = splitDerivedNotes(e.description);
  const kept = [base, notes.replace(OWN_NOTE, "").trim()].filter(Boolean).join(" ");
  const description = labels
    ? appendDerivedNote(kept, NAMED_LOCATION_MARKER, labels, WIDE_DESCRIPTION_BASE_MAX)
    : kept;
  return description === e.description ? e : { ...e, description };
}

/** The row as the ledger says it should read, one at a time. */
export function namedAddressCarrier(ledger: NamedLocationLedger): (e: ForensicEvent) => ForensicEvent {
  const lookup = namedLocationLookup(ledger.namedLocations);
  const any = (ledger.namedLocations?.length ?? 0) > 0;
  return (e) => relabel(e, any ? labelsFor(e, lookup) : "");
}

export function nameAddresses(
  events: readonly ForensicEvent[],
  ledger: NonNullable<NamedLocationLedger["namedLocations"]>,
): ForensicEvent[] {
  return events.map(namedAddressCarrier({ namedLocations: ledger }));
}

/** Recompute every forensic row's location label from the case's ledger. */
export function labelNamedAddresses(state: InvestigationState): InvestigationState {
  const carry = namedAddressCarrier(state);
  let changed = false;
  const forensicTimeline = state.forensicTimeline.map((e) => {
    const next = carry(e);
    changed ||= next !== e;
    return next;
  });
  return changed ? { ...state, forensicTimeline } : state;
}
