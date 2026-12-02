// The byte counters an importer read off one record (#3235) — the structured half of "how much data
// left". Before this, bytes lived only in descriptions (Zeek's were even rounded for display), and
// aggregation kept the first row's text, so no rollup could add them up.
//
// IMPORTER-ONLY, like fileIdentity (#2731): a model delta may never assert a byte count, so
// stripAiExtractedFrom drops it. Numbers and enums only — no address, host or user name rides in
// here, so the AI masker and the redacted export have nothing new to mask. The peer addresses stay on
// the event's own srcIp / dstIp, which both already handle.
//
//   kind "flow": `sent` is source → destination, `received` destination → source, on the event's own
//                srcIp / dstIp. `onHost` says the counter was kept ON the event's asset (VMConnection)
//                rather than by a network sensor, so the asset names the host.
//   kind "app":  a host-local counter with no peer at all (SRUM per application, an rclone run
//                summary). `sent` is what left the host; where it went is not recorded.
//
// A counter the record did not carry is ABSENT, never 0: "the log had no byte field" and "nothing
// moved" are different facts, and only the second may print as 0 B.

import { z } from "zod";

/** The most SRUM interval samples one event carries; past it the event is marked truncated. */
export const MAX_TRANSFER_INTERVALS = 2_000;

/** One SRUM interval: when it ended, what it sent, whose attribution (`scope`, a short hash) and
 * the SRUM record id (`row`), which tells two databases' rows apart when no host is recorded. */
export const transferIntervalSchema = z.object({
  end: z.string().max(40),
  sent: z.number().nonnegative(),
  scope: z.string().max(32),
  row: z.string().max(32).optional(),
});
export type TransferInterval = z.infer<typeof transferIntervalSchema>;

export const transferVolumeSchema = z.object({
  kind: z.enum(["flow", "app"]),
  onHost: z.literal(true).optional(),
  sent: z.number().nonnegative().optional(),
  received: z.number().nonnegative().optional(),
  /** The last observation folded in, when the record spans time (Zeek per-flow totals). */
  last: z.string().max(40).optional(),
  /** The platform itself calls the count an estimate (sampled flows: GCP, sampled NetFlow). */
  estimate: z.literal(true).optional(),
  intervals: z.array(transferIntervalSchema).max(MAX_TRANSFER_INTERVALS).optional(),
  /**
   * The event's aggregation key already names ONE measurement (an Azure tuple or GCP record at its own
   * time, a VMConnection row): rows that collapse onto it are repeats of the same reading, so their
   * counters are not added. Without it, collapsed rows are separate records and add.
   */
  measurement: z.literal(true).optional(),
  /** Samples were dropped at the cap, so the interval total is partial. */
  truncated: z.literal(true).optional(),
});
export type TransferVolume = z.infer<typeof transferVolumeSchema>;

/** The optional field a ForensicEvent carries (see eventSourceTypes.ts). */
export interface TransferVolumeFields {
  transfer?: TransferVolume;
}

/** Two optional counters added, absent only while both are. */
export function addCounter(a: number | undefined, b: number | undefined): number | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return a + b;
}

function maxCounter(a: number | undefined, b: number | undefined): number | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return Math.max(a, b);
}

function laterOf(a: string | undefined, b: string | undefined): string | undefined {
  if (!a) return b;
  if (!b) return a;
  return b > a ? b : a;
}

/** Interval samples, exact duplicates collapsed, capped; `truncated` when the cap dropped any. */
export function boundIntervals(
  samples: readonly TransferInterval[],
): Pick<TransferVolume, "intervals" | "truncated"> {
  const seen = new Set<string>();
  const kept: TransferInterval[] = [];
  let dropped = false;
  for (const s of samples) {
    const key = `${s.scope}|${s.end}|${s.row ?? ""}|${s.sent}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (kept.length >= MAX_TRANSFER_INTERVALS) {
      dropped = true;
      continue;
    }
    kept.push(s);
  }
  return { ...(kept.length ? { intervals: kept } : {}), ...(dropped ? { truncated: true as const } : {}) };
}

/**
 * Two readings of rows that aggregation collapsed into one event: the counters ADD (each row is its
 * own record — another connection, another flow-log interval). Not severity-gated: which row's text
 * an aggregated event shows says nothing about how many bytes its rows carried.
 */
export function foldTransfer(
  a: TransferVolume | undefined,
  b: TransferVolume | undefined,
): TransferVolume | undefined {
  if (!a) return b;
  if (!b) return a;
  const repeat = a.measurement || b.measurement;
  const combine = repeat ? maxCounter : addCounter;
  const sent = combine(a.sent, b.sent);
  const received = combine(a.received, b.received);
  const last = laterOf(a.last, b.last);
  const bounded =
    a.intervals || b.intervals ? boundIntervals([...(a.intervals ?? []), ...(b.intervals ?? [])]) : {};
  return {
    kind: a.kind,
    ...(a.onHost || b.onHost ? { onHost: true as const } : {}),
    ...(sent !== undefined ? { sent } : {}),
    ...(received !== undefined ? { received } : {}),
    ...(last ? { last } : {}),
    ...(a.estimate || b.estimate ? { estimate: true as const } : {}),
    ...(repeat ? { measurement: true as const } : {}),
    ...bounded,
    ...(a.truncated || b.truncated || bounded.truncated ? { truncated: true as const } : {}),
  };
}

/** `{ transfer }` for a flow row (sent = source → destination), or nothing when it carried no counter. */
export function flowTransfer(
  sent: number | undefined,
  received: number | undefined,
  extra: Partial<Pick<TransferVolume, "onHost" | "last" | "estimate" | "measurement">> = {},
): { transfer?: TransferVolume } {
  if (sent === undefined && received === undefined) return {};
  return {
    transfer: {
      kind: "flow",
      ...extra,
      ...(sent !== undefined ? { sent } : {}),
      ...(received !== undefined ? { received } : {}),
    },
  };
}

/** A finite, non-negative counter, or undefined when the field was absent or not a number. */
export function byteCounter(raw: unknown): number | undefined {
  if (raw === undefined || raw === null) return undefined;
  const text = String(raw).trim();
  if (!text || text === "-") return undefined;
  const n = Number(text);
  return Number.isFinite(n) && n >= 0 ? n : undefined;
}
