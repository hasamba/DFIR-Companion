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

/** Medium rows of the busiest period that the size limit left out, per host (#4041). */
export interface PeriodMediumCut {
  total: number;
  /** The hosts with the most rows left out, largest first. */
  hosts: { host: string; count: number }[];
  /** Hosts not named in `hosts`; their rows are in `total`. */
  otherHosts: number;
}

/**
 * "128 Medium rows from the busiest period not sent to the AI (vm-lnx 124, vm-app 2, 2 on 2 other
 * hosts)"; "" when none were cut.
 */
export function periodMediumLeftOut(cut: PeriodMediumCut | null | undefined): string {
  if (!cut || cut.total <= 0) return "";
  const named = cut.hosts.map((h) => `${h.host} ${h.count}`);
  const rest = cut.total - cut.hosts.reduce((n, h) => n + h.count, 0);
  if (cut.otherHosts > 0)
    named.push(`${rest} on ${cut.otherHosts} other host${cut.otherHosts === 1 ? "" : "s"}`);
  return `${cut.total} Medium row${cut.total === 1 ? "" : "s"} from the busiest period not sent to the AI (${named.join(", ")})`;
}

/** Timeline rows a refused prompt carried that the smaller, accepted one did not (#4417). */
export function refusedRowsLeftOut(n: number | undefined): string {
  if (!n || n <= 0) return "";
  return `${n} timeline row${n === 1 ? "" : "s"} left out because the model refused the larger prompt`;
}

/** The size of the synthesis prompt: the provider's own count when it sent one, else our estimate. */
export function promptSizeText(c: { promptTokensEstimate: number; promptTokensReported?: number }): string {
  const k = (n: number): number => Math.round(n / 1000);
  if (c.promptTokensReported) return `${k(c.promptTokensReported)}k input tokens (provider's count)`;
  return c.promptTokensEstimate > 0 ? `~${k(c.promptTokensEstimate)}k prompt tokens` : "";
}
