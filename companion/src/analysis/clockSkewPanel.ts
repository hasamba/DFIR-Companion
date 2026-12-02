import { alignmentOffsets, offsetOf, type AlignmentState, type SkewKeyer } from "./clockSkew.js";
import { shortHost } from "./correlateHost.js";

/**
 * What the clock-skew panel shows next to the stored record (#3274). Since #3247 offsets are keyed
 * by the full host, and a measurement or override saved under a bare name (`ws01`) stays in the
 * record after the case learns the machine's FQDN. Alignment then applies that bare entry to the one
 * machine of its name (offsetOf); without this view the panel listed the bare name as a machine of
 * its own and showed the FQDN as unshifted.
 */
export interface ClockSkewPanelView {
  /** Every machine row the panel shows → the offset alignment applies to it (0: none). */
  effective: Record<string, number>;
  /** A bare-name key → the one FQDN it belongs to under the case's keyer. Not a row of its own. */
  foldedInto: Record<string, string>;
  /**
   * A machine row → the stored key whose entry decides its offset: the machine itself, or the bare
   * name it falls back to. Absent when nothing is stored that alignment uses. The panel words the row
   * from this, so it never credits an entry alignment is not applying.
   */
  appliedFrom: Record<string, string>;
}

/**
 * Built with the same keyer and offset rules as projectAlignment, so the panel's numbers are the
 * ones the timeline is shifted by. `keyOf` must cover the whole case's hosts and its dismissals.
 */
export function clockSkewPanelView(
  record: Pick<AlignmentState, "results" | "overrides">,
  keyOf: SkewKeyer,
): ClockSkewPanelView {
  const offsets = alignmentOffsets(record.results, record.overrides);
  const stored = new Set([...record.results.map((r) => r.hostKey), ...Object.keys(record.overrides)]);
  const foldedInto: Record<string, string> = {};
  const machines = new Set<string>();
  for (const key of stored) {
    const machine = keyOf(key);
    if (!machine) continue;
    if (machine !== key) foldedInto[key] = machine;
    machines.add(machine);
  }
  const effective: Record<string, number> = {};
  const appliedFrom: Record<string, string> = {};
  for (const machine of [...machines].sort()) {
    effective[machine] = offsetOf(offsets, keyOf, machine) ?? 0;
    // The same order offsetOf reads them in: the machine's own entry (an explicit 0 included), else
    // its bare name's while that name maps onto this one machine.
    const bare = shortHost(machine);
    if (offsets.has(machine)) appliedFrom[machine] = machine;
    else if (bare !== machine && keyOf(bare) === machine && offsets.has(bare)) appliedFrom[machine] = bare;
  }
  return { effective, foldedInto, appliedFrom };
}
