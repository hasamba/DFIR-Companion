// The import's tagger rules on records PAST a network family's read bound (#3770 part B). The DNS,
// web and SMB stores keep the first 65,536 records and only COUNT the rest, so a record no rule
// ever saw could be the one that mattered. Inside a pre-grade scope (#3727) each late record is
// graded as it is read, on the row it would map to unjoined (one grade per shape, capped): a raised
// shape's first record is kept beside the retained ones and joins with them, so its row is built
// like any other and the aggregator grades and cuts it by severity. The kept list is bounded, worst
// first: a raised record that does not fit (or that a worse one evicts) is counted with the rest and
// carries its raise onto the family's overflow row. Repeats of a kept shape are counted, not stored.
// No scope, no raiser: the stores behave exactly as before.

import type { DnsObservation } from "./dnsWireRead.js";
import { countDnsOverflow, type DnsObservations } from "./dnsConnJoin.js";
import { dnsKey, dnsProbeRow } from "./dnsWireRows.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { createShapeRaiser, worseRaise, type Raise } from "./rowRaiser.js";
import type { MappedEvent } from "./siemImport.js";
import type { SmbOperations } from "./smbChainJoin.js";
import type { SmbObservation } from "./smbChainRead.js";
import { smbProbeKey, smbProbeRow } from "./smbChainRows.js";
import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import { joinWebChain, type WebObservations } from "./webChainJoin.js";
import type { RequestObservation, TransferObservation } from "./webChainRead.js";
import { webProbe } from "./webChainRows.js";

/** Raised late shapes kept per store; the 8,192-shape bound of the families' own row tallies. */
export const LATE_RAISED_MAX = 8192;
/** Distinct late shapes one store grades; records of later new shapes are counted, never graded. */
export const LATE_GRADES_MAX = 100_000;

export interface LateRecordRaiser<T> {
  /** A record past the read bound: true when a rule raises it and it is kept; else count it. */
  offer(item: T): boolean;
  /** The kept records, in arrival order. */
  readonly kept: T[];
  /** Per source, the worst raise of the raised records that were counted instead of kept. */
  readonly overflowRaise: Map<string, Raise>;
  /** Records of new shapes past the grading cap, never checked against the rules. */
  readonly ungraded: number;
  /**
   * Each kept record's raise, by `idOf`: it was graded on a probe, not on the row the joins later
   * build, so the family carries it onto that row (review of #3770).
   */
  keptRaises(idOf: (item: T) => string): Map<string, Raise>;
}

export interface LateRecordSpec<T> {
  /** The record's shape key, and the row it would map to on its own, without an envelope. */
  shape(item: T): { key: string; probe: () => MappedEvent };
  source(item: T): string;
  /** Count a kept record a worse one evicted with the store's overflow. */
  onFold(item: T): void;
}

interface Entry<T> {
  item: T;
  key: string;
  raise: Raise;
  seq: number;
}

export function createLateRecordRaiser<T>(
  grader: RowPreGrader,
  spec: LateRecordSpec<T>,
  max = LATE_RAISED_MAX,
  gradesMax = LATE_GRADES_MAX,
): LateRecordRaiser<T> {
  const shapes = createShapeRaiser(grader, gradesMax);
  // Per severity, the kept entries in arrival order: the eviction victim is the oldest of the least severe.
  const bySeverity = new Map<Severity, Map<string, Entry<T>>>();
  const keptKeys = new Set<string>();
  const overflowRaise = new Map<string, Raise>();
  let seq = 0;
  const carry = (item: T, raise: Raise): void => {
    const source = spec.source(item);
    overflowRaise.set(source, worseRaise(overflowRaise.get(source), raise));
  };
  const bucket = (s: Severity): Map<string, Entry<T>> =>
    bySeverity.get(s) ?? bySeverity.set(s, new Map()).get(s)!;
  const leastSevere = (): Map<string, Entry<T>> | undefined =>
    [...bySeverity.entries()]
      .filter(([, m]) => m.size > 0)
      .sort(([a], [b]) => SEVERITY_RANK[b] - SEVERITY_RANK[a])[0]?.[1];
  return {
    get ungraded() {
      return shapes.ungraded;
    },
    get kept() {
      return [...bySeverity.values()]
        .flatMap((m) => [...m.values()])
        .sort((a, b) => a.seq - b.seq)
        .map((e) => e.item);
    },
    overflowRaise,
    keptRaises(idOf) {
      return new Map(
        [...bySeverity.values()].flatMap((m) => [...m.values()].map((e) => [idOf(e.item), e.raise])),
      );
    },
    offer(item) {
      const { key, probe } = spec.shape(item);
      if (keptKeys.has(key)) return false;
      const raise = shapes.raise(key, probe);
      if (!raise) return false;
      if (keptKeys.size >= max) {
        const victims = leastSevere();
        const victim = victims?.values().next().value;
        if (!victims || !victim || SEVERITY_RANK[raise.severity] >= SEVERITY_RANK[victim.raise.severity]) {
          carry(item, raise);
          return false;
        }
        victims.delete(victim.key);
        keptKeys.delete(victim.key);
        spec.onFold(victim.item);
        carry(victim.item, victim.raise);
      }
      keptKeys.add(key);
      bucket(raise.severity).set(key, { item, key, raise, seq: seq++ });
      return true;
    },
  };
}

// ───────────────────────────── families ─────────────────────────────

/** Attach a late raiser to each network store; none outside a pre-grade scope. */
export function attachLateRaisers(
  stores: { dns: DnsObservations; web: WebObservations; smb: SmbOperations },
  grader: RowPreGrader | undefined = currentImportPreGrader(),
): void {
  if (!grader) return;
  stores.dns.late = createLateRecordRaiser<DnsObservation>(grader, {
    shape: (o) => {
      const chain = lateDnsChain(o);
      const key = dnsKey(chain);
      return { key, probe: () => dnsProbeRow(key, chain) };
    },
    source: (o) => o.source,
    onFold: (o) => countDnsOverflow(stores.dns, o),
  });
  const web = stores.web;
  web.lateRequests = createLateRecordRaiser<RequestObservation>(grader, {
    shape: (o) => webProbe(lateWebChain(o, "request"), "web"),
    source: (o) => o.source,
    onFold: (o) => web.requestsOverflow.set(o.source, (web.requestsOverflow.get(o.source) ?? 0) + 1),
  });
  web.lateTransfers = createLateRecordRaiser<TransferObservation>(grader, {
    shape: (o) => webProbe(lateWebChain(o, "transfer"), "transfer"),
    source: (o) => o.source,
    onFold: (o) => web.transfersOverflow.set(o.source, (web.transfersOverflow.get(o.source) ?? 0) + 1),
  });
  const smb = stores.smb;
  smb.late = createLateRecordRaiser<SmbObservation>(grader, {
    shape: (o) => ({ key: smbProbeKey(o), probe: () => smbProbeRow(o) }),
    source: () => "smb",
    onFold: () => {
      smb.overflow++;
    },
  });
}

/** Move every store's kept late records in beside its retained ones, before the joins read them. */
export function admitLateRecords(stores: {
  dns: DnsObservations;
  web: WebObservations;
  smb: SmbOperations;
}): void {
  stores.dns.dns.push(...(stores.dns.late?.kept ?? []));
  stores.web.requests.push(...(stores.web.lateRequests?.kept ?? []));
  stores.web.transfers.push(...(stores.web.lateTransfers?.kept ?? []));
  stores.smb.observations.push(...(stores.smb.late?.kept ?? []));
}

// A late DNS record on its own: "joined" with no lead says nothing about the join either way.
const lateDnsChain = (dns: DnsObservation) => ({ dns, joinState: "joined" as const, leads: [] });

// A late web record on its own: every partner it names is "not among the records read".
function lateWebChain(o: RequestObservation | TransferObservation, kind: "request" | "transfer") {
  const joined = joinWebChain({
    requests: kind === "request" ? [o as RequestObservation] : [],
    transfers: kind === "transfer" ? [o as TransferObservation] : [],
    requestsOverflow: new Map([[o.source as RequestObservation["source"], 1]]),
    transfersOverflow: new Map([[o.source as TransferObservation["source"], 1]]),
  });
  return kind === "request" ? joined.requests[0] : joined.transfers[0];
}
