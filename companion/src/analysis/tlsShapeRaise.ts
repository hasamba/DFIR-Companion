// The import's tagger rules on TLS row shapes before the TLS_SHAPES_MAX fold (#3770), the #3769
// DNS pattern for the three TLS tallies (certificates and late sessions as they arrive, the
// retained sessions after the join). Inside a pre-grade scope (#3727) a NEW shape is graded once,
// on the row it would map to; a raised shape evicts the oldest unraised retained shape when the
// tally is full, and a raised shape that still folds carries its raise onto the overflow row. The
// raised rows then leave apart from the family budget (tlsGraphRows.ts). No scope, no raiser.
//
// Certificates and late sessions have no read bound, so their grading stops after TLS_GRADES_MAX
// shapes and their records past it are counted for the import note. The retained sessions (at most
// TLS_OBSERVATIONS_MAX, tallied after the join) are always graded.

import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { createShapeRaiser, worseRaise, type Raise } from "./rowRaiser.js";
import { mapTlsRow, tallyTlsOverflow, type TlsObservation, type TlsTally } from "./tlsSession.js";

/** Distinct certificate and late-session shapes one import grades; later ones are counted, never graded. */
export const TLS_GRADES_MAX = 100_000;

type Tally = Map<string, TlsTally>;

export interface TlsShapeRaiser {
  /** A new shape's raise in `sink`; undefined when no rule raises it or it was past the grading cap. */
  raiseOf(o: TlsObservation, key: string, sink: Tally): Raise | undefined;
  /** Fold the oldest unraised retained shape into its overflow row; false when there is none. */
  evict(sink: Tally): boolean;
  /** Note a shape the tally now retains. */
  track(sink: Tally, key: string, raise: Raise | undefined): void;
  /** Carry a folded shape's raise onto the overflow row it joined. */
  carry(over: TlsTally, raise: Raise | undefined): void;
  /** Records of new shapes past the grading cap, never graded. */
  readonly ungraded: number;
}

/** `uncapped`: the tally whose shapes are graded past the cap (the retained sessions'). */
export function createTlsShapeRaiser(
  uncapped: Tally,
  grader: RowPreGrader | undefined = currentImportPreGrader(),
): TlsShapeRaiser | undefined {
  if (!grader) return undefined;
  const shapes = createShapeRaiser(grader, TLS_GRADES_MAX);
  // Per tally, its retained unraised keys in arrival order: the eviction victims.
  const unraised = new WeakMap<Tally, Set<string>>();
  const unraisedOf = (sink: Tally): Set<string> =>
    unraised.get(sink) ?? unraised.set(sink, new Set()).get(sink)!;
  const carry = (over: TlsTally, raise: Raise | undefined): void => {
    if (raise) over.raise = worseRaise(over.raise, raise);
  };
  return {
    get ungraded() {
      return shapes.ungraded;
    },
    raiseOf: (o, key, sink) =>
      shapes.raise(
        key,
        () => mapTlsRow({ first: o, count: 1, firstTs: o.timestamp }, false),
        sink !== uncapped,
      ) ?? undefined,
    evict(sink) {
      const keys = unraisedOf(sink);
      const victimKey = keys.values().next().value;
      if (victimKey === undefined) return false;
      keys.delete(victimKey);
      const victim = sink.get(victimKey)!;
      sink.delete(victimKey);
      tallyTlsOverflow(victim.first, sink, victim.count, victim.firstTs);
      return true;
    },
    track(sink, key, raise) {
      if (!raise) unraisedOf(sink).add(key);
    },
    carry,
  };
}

/**
 * Merge one late shape (a session past the retained bound) into the session tally: a new shape
 * takes a slot, a raised one evicting an unraised one when the tally is full; the rest join the
 * overflow row with their raise.
 */
export function mergeLateShape(
  sink: Tally,
  key: string,
  late: TlsTally,
  max: number,
  raiser: TlsShapeRaiser | undefined,
): void {
  if (!late.overflow && (sink.size < max || (late.raise && raiser?.evict(sink)))) {
    sink.set(key, late);
    raiser?.track(sink, key, late.raise);
    return;
  }
  const over = tallyTlsOverflow(late.first, sink, late.count, late.firstTs);
  raiser?.carry(over, late.raise);
}
