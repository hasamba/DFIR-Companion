/**
 * Analyst-facing clauses about how the synthesis prompt budget was spent (#3708). Shared by the
 * coverage label (report footnote) and the run record's warnings, so the two never word it apart.
 * Structural input, so the run recorder can use it without depending on the synthesis layer.
 */

/** The coverage fields these clauses read. */
export interface BusyPeriodCoverage {
  omittedBudget: number;
  busyPeriodStart: string;
  busyPeriodEnd: string;
  /** Why those hours were chosen (#3828); "" on a run recorded before it. */
  busyPeriodReason: string;
  sentInBusyPeriod: number;
  sentOutsideBusyPeriod: number;
  /** Reserved seats for suspicious cloud sign-ins outside the period (#3733). */
  signInSeatsOutsideBusyPeriod: number;
}

const minuteUtc = (iso: string): string => `${iso.slice(0, 16).replace("T", " ")} UTC`;

/**
 * "busiest period 2026-03-10 14:00 UTC–2026-03-10 19:00 UTC: 146 of 745 sent rows inside, 599
 * outside (12 kept for suspicious sign-ins); chosen as the densest hours of …" — the sign-in clause
 * (#3733) only when there are any, the reason (#3828) only when the run recorded one.
 * Only when the case has a busy period AND the size limit left rows out — on a case the model read
 * whole, where the rows fell says nothing about the budget. "" otherwise.
 */
export function busyPeriodSplit(c: Partial<BusyPeriodCoverage>): string {
  if (!c.busyPeriodStart || !c.busyPeriodEnd || !((c.omittedBudget ?? 0) > 0)) return "";
  const inside = c.sentInBusyPeriod ?? 0;
  const outside = c.sentOutsideBusyPeriod ?? 0;
  const sent = inside + outside;
  const signIns = c.signInSeatsOutsideBusyPeriod ?? 0;
  const seats = signIns > 0 ? ` (${signIns} kept for suspicious sign-ins)` : "";
  const why = c.busyPeriodReason ? `; chosen as ${c.busyPeriodReason}` : "";
  return `busiest period ${minuteUtc(c.busyPeriodStart)}–${minuteUtc(c.busyPeriodEnd)}: ${inside} of ${sent} sent row${sent === 1 ? "" : "s"} inside, ${outside} outside${seats}${why}`;
}

/** "12 duplicate export copies folded". */
export function duplicateCopiesFolded(n: number): string {
  return `${n} duplicate export cop${n === 1 ? "y" : "ies"} folded`;
}
