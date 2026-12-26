import { stampSourceArtifactHash } from "./canonicalEvent.js";
import { azureEventTableRow } from "./azureEventTableRow.js";
import { boundDnsVariants } from "./dnsRecord.js";
import { createDnsVariantKeeper } from "./dnsVariantPreGrade.js";
import { isOsBehaviourCandidateRow, OsBehaviourLedger } from "./osBehaviourRules.js";
import {
  createEventAggregator,
  type EventAggregator,
  mapGeneric,
  mapWindows,
  maxEventsDefault,
  mergeRowIocs,
  pickHost,
  siemRecordUndated,
  type MappedEvent,
  type SiemImportOptions,
  type SiemIoc,
  type SiemParseResult,
} from "./siemImport.js";
import {
  collectWindowsConnCandidate,
  mergeRowIocsHoldingDns,
  runWindowsDnsConnJoin,
  type HeldDnsIocs,
  type SiemConnCandidate,
} from "./siemDnsConnJoin.js";
import { createServerCommandBurst, withBursts, type ServerCommandBurst } from "./serverCommandBurst.js";
import { createUploadFilterPassed, withUploadsPassed } from "./uploadFilterPassed.js";
import { createUploadProbeHold, isUploadProbe } from "./uploadProbeBurst.js";
import { createScriptPartsLedger, type HeldPart } from "./scriptSettingParts.js";
import { createSiemDebugTally, type SiemDebugTally } from "./siemImportDebug.js";
import { createClockDisputeTally } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const YIELD_CHUNK_SIZE = 250;
const PROGRESS_CHUNK_SIZE = 5000;

export function throwIfImportAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  const error = new Error("import processing cancelled; stored evidence retained");
  error.name = "AbortError";
  throw error;
}

async function yieldToServer(signal?: AbortSignal): Promise<void> {
  throwIfImportAborted(signal);
  await new Promise<void>((resolve) => setImmediate(resolve));
  throwIfImportAborted(signal);
}

// One Windows-event row at a time: map it, note it for the OS-behaviour rules, and hand it to the
// streaming aggregator — except a row those rules may LOWER (a Sysmon process access, an AppX
// firewall change), which waits with its own IOC sink until every row has been noted (#1621). Its
// IOCs merge only after the rules ran, under the aggKey the row finally carries, so provenance still
// finds it. Shared by the progress builder and the sync parseEvtxXml, so both give one answer.
//
// A DNS row waits too (#1636): variant bounding and the DNS→connection join (buildSiemResult's two
// whole-upload steps) rewrite its aggKey, and the join needs every connection first. Its IOCs merge
// at once, as buildSiemResult does, and both steps follow the rewrite through the IOC sink. A
// connection row is aggregated at once; only its small join candidate is kept.
//
// So does a part of a cut PowerShell script that names a security setting (#4163): whether the script
// changes it can stand in a part that comes later. Its key does not change, so its IOCs merge at once.
//
// In a SIEM file read from disk, a rejected script upload waits too (#4179): the burst it may belong to
// is known only at the end. Its IOCs merge at once and link when its key is final (#4205), as in
// buildSiemResult.
export class WindowsEventBuilder {
  private readonly iocSink = new Map<string, SiemIoc>();
  private readonly hostTally = new Map<string, number>();
  private readonly aggregator: EventAggregator;
  private readonly os = new OsBehaviourLedger();
  private held: { m: MappedEvent; rowSink: Map<string, SiemIoc>; ordinal: number }[] = [];
  private dnsHeld: MappedEvent[] = [];
  private readonly heldIocs: HeldDnsIocs = new Map(); // #1642, #4205 — linked once each row's key is final
  private dnsOrdinals: number[] = [];
  // The import's tagger rules on a variant about to fold, read with the aggregator's scope (#3765).
  private readonly dnsKeeper = createDnsVariantKeeper();
  private readonly conns: SiemConnCandidate[] = [];
  private total = 0;
  private readonly tally: SiemDebugTally; // #1736 — per-attempt mapping decisions
  private readonly clock = createClockDisputeTally(); // #2089 — Sysmon rows re-dated by the record time
  private readonly burst: ServerCommandBurst;
  private readonly uploads = createUploadFilterPassed(); // #4158
  private readonly probes = createUploadProbeHold(); // #4179
  private readonly scripts = createScriptPartsLedger(); // #4163
  private scriptHeld: { m: MappedEvent; part: HeldPart; ordinal: number }[] = [];
  private undatedTimes = 0; // #3858 — records kept with an unreadable time

  /**
   * `osBehaviour: false` leaves out the cross-row OS-behaviour rules (#1621), which buildSiemResult
   * does not run, and adds its upload-probing check (#4179): a SIEM JSON Lines file streamed from disk
   * (#2823) then builds exactly what the whole-text SIEM importer builds, one record at a time.
   */
  constructor(
    private readonly format: string,
    private readonly opts: SiemImportOptions = {},
    private readonly rules: { osBehaviour?: boolean } = {},
  ) {
    this.burst = createServerCommandBurst({ importer: "windows-event" });
    this.tally = createSiemDebugTally(opts.debug, opts.minSeverity);
    this.aggregator = this.tally.watch(
      createEventAggregator({
        aggregate: opts.aggregate,
        minSeverity: opts.minSeverity,
        maxEvents: opts.maxEvents ?? maxEventsDefault(),
      }),
    );
  }

  add(raw: Row, recordIndex: number): void {
    const record = azureEventTableRow(raw); // #4120 — parseSiemExport does the same
    this.total++;
    this.tally.begin();
    const host = pickHost(record);
    if (host) this.hostTally.set(host, (this.hostTally.get(host) ?? 0) + 1);
    const rowSink = new Map<string, SiemIoc>();
    const windows = mapWindows(record, host, rowSink, { source: this.format, recordIndex });
    const mapped = windows ?? mapGeneric(record, host, rowSink);
    this.tally.row(windows !== null, mapped);
    if (windows) this.clock.note(record);
    if (siemRecordUndated(record, mapped)) this.undatedTimes++;
    const os = this.rules.osBehaviour !== false;
    if (os) this.os.note(record, [mapped]);
    collectWindowsConnCandidate(this.conns, mapped);
    this.burst.note(mapped, recordIndex);
    this.uploads.note(record, mapped, recordIndex);
    if (os && isOsBehaviourCandidateRow(record)) {
      this.os.offer(record, [mapped]);
      this.held.push({ m: mapped, rowSink, ordinal: recordIndex });
      return;
    }
    const part = this.scripts.note(record, mapped);
    const probe = !os && !part && isUploadProbe(record, mapped); // exactly the probes `offer` takes below
    mergeRowIocsHoldingDns(this.iocSink, rowSink, mapped, this.heldIocs, probe);
    if (part) this.scriptHeld.push({ m: mapped, part, ordinal: recordIndex });
    else if (mapped.canonical?.dns) {
      this.dnsHeld.push(mapped);
      this.dnsOrdinals.push(recordIndex);
    } else if (os || !this.probes.offer(record, mapped, recordIndex))
      this.aggregator.add(mapped, recordIndex);
  }

  /** Judge the held rows, then add each to the aggregator, yielding the running count. Idempotent. */
  *drainHeld(): Generator<number> {
    if (this.rules.osBehaviour !== false) this.os.resolve();
    const [held, scriptHeld] = [this.held, this.scriptHeld];
    this.held = [];
    this.scriptHeld = [];
    for (const [i, { m, rowSink, ordinal }] of held.entries()) {
      mergeRowIocs(this.iocSink, rowSink, m.aggKey);
      this.aggregator.add(m, ordinal);
      yield i + 1;
    }
    for (const [i, { m, part, ordinal }] of scriptHeld.entries()) {
      this.aggregator.add(this.scripts.settle(m, part), ordinal);
      yield i + 1;
    }
  }

  /** Bound and join the held DNS rows, then add each to the aggregator, yielding the running count. Idempotent. */
  *drainDns(): Generator<number> {
    const [dns, ordinals] = [this.dnsHeld, this.dnsOrdinals];
    this.dnsHeld = [];
    this.dnsOrdinals = [];
    if (!dns.length) return;
    if (this.opts.aggregate !== false) boundDnsVariants(dns, this.iocSink, this.dnsKeeper); // #933 item 2, #3765
    runWindowsDnsConnJoin(dns, this.iocSink, this.heldIocs, this.conns); // #996 — always after boundDnsVariants
    for (const [i, m] of dns.entries()) {
      this.aggregator.add(m, ordinals[i]);
      yield i + 1;
    }
  }

  finish(sourceText?: string): SiemParseResult {
    Array.from(this.drainHeld()); // a no-op once the progress builder has drained them
    // Before the DNS rows, so an indicator that both carry gets its links in buildSiemResult's order.
    const probes = this.probes.drain({ sink: this.iocSink, held: this.heldIocs });
    Array.from(this.drainDns()); // a no-op likewise
    for (const { row, ordinal } of probes) this.aggregator.add(row, ordinal);
    const { events, groups } = this.aggregator.finish();
    const all = withUploadsPassed(withBursts(events, this.burst, this.opts), this.uploads, this.opts);
    const represented = events.reduce((count, event) => count + (event.count ?? 1), 0);
    const hostname = [...this.hostTally.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
    const dropped = Math.max(0, this.total - represented);
    this.tally.flush({ total: this.total, kept: events.length, groups, dropped });
    const clockDisputed = this.clock.summary();
    return {
      events: sourceText ? stampSourceArtifactHash(all, sourceText) : all, // the summary rows too (#4205)
      iocs: [...this.iocSink.values()].slice(0, this.opts.maxIocs ?? 5000),
      total: this.total,
      kept: events.length,
      dropped,
      groups,
      format: this.format,
      hostname,
      ...(clockDisputed ? { clockDisputed } : {}),
      ...(this.undatedTimes ? { undatedTimes: this.undatedTimes } : {}),
    };
  }
}

/** The sync twin of buildSiemResultProgress, for callers that need no progress or cancellation. */
export function buildWindowsEventResult(
  records: Row[],
  format: string,
  opts: SiemImportOptions = {},
  sourceText?: string,
): SiemParseResult {
  const builder = new WindowsEventBuilder(format, opts);
  for (const [i, record] of records.entries()) builder.add(record, i);
  return builder.finish(sourceText);
}

export async function buildSiemResultProgress(
  records: Row[],
  format: string,
  opts: SiemImportOptions = {},
  sourceText?: string,
  onProgress?: (done: number, total: number) => void | Promise<void>,
  signal?: AbortSignal,
): Promise<SiemParseResult> {
  const total = records.length;
  const builder = new WindowsEventBuilder(format, opts);

  throwIfImportAborted(signal);
  for (const [recordIndex, record] of records.entries()) {
    builder.add(record, recordIndex);
    const done = recordIndex + 1;
    if (done % PROGRESS_CHUNK_SIZE === 0) {
      await onProgress?.(done, total);
    }
    if (done % YIELD_CHUNK_SIZE === 0) {
      await yieldToServer(signal);
    }
  }
  if (total % PROGRESS_CHUNK_SIZE !== 0) await onProgress?.(total, total);
  throwIfImportAborted(signal);
  // The held rows: a Sysmon-heavy export can hold many, so this phase yields and cancels too.
  for (const n of builder.drainHeld()) if (n % YIELD_CHUNK_SIZE === 0) await yieldToServer(signal);
  await yieldToServer(signal);
  // The held DNS rows (#1636): one bound + join pass, then the adds yield and cancel like the rest.
  for (const n of builder.drainDns()) if (n % YIELD_CHUNK_SIZE === 0) await yieldToServer(signal);
  throwIfImportAborted(signal);
  return builder.finish(sourceText);
}
