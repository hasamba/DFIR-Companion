// One indicator check, from the parsed list to the record that is kept with the case (#4385): the
// case IOCs the list already names, the pass over both timelines, and what could not be searched.

import type { ForensicEvent, IOC } from "./stateTypes.js";
import type { StateStore } from "./stateStore.js";
import type { SuperTimelineStore } from "./superTimelineStore.js";
import type { DropStatusStore } from "./dropStatus.js";
import type { IocWhitelistStore } from "./iocWhitelistStore.js";
import type { IndicatorValue } from "./indicatorList.js";
import { readIocLinks } from "./iocTextIndexRequest.js";
import { forensicGate, forensicSnapshot, sameGate, type ForensicSnapshot } from "./indicatorCheckStamp.js";
import { refangIocValue } from "./iocValue.js";
import { commonReasons } from "./indicatorCheckCommon.js";
import { NO_LOSSES, cutsFromNotes, type CheckLosses } from "./indicatorCheckLosses.js";
import {
  scanIndicators,
  type IndicatorRows,
  type ScanOutcome,
  type ValueTally,
} from "./indicatorCheckScan.js";
import type { ForensicSeen, IndicatorResult } from "./indicatorCheckStore.js";

export interface CheckDeps {
  stateStore: StateStore;
  superTimelineStore?: SuperTimelineStore;
  dropStatusStore?: DropStatusStore;
  iocWhitelistStore?: IocWhitelistStore;
  /** Held hunt results waiting for the analyst. */
  heldFiles(caseId: string): Promise<number>;
}

/** Both timelines' sizes; the query also moves a legacy case into the database. */
async function caseSize(deps: CheckDeps, caseId: string) {
  const meta = await deps.superTimelineStore?.meta(caseId);
  const page = await deps.stateStore.queryForensicTimeline(caseId, { limit: 1, includeTotal: true });
  return { superVersion: meta?.version ?? "", superRows: meta?.rows ?? 0, forensicRows: page.total };
}

/** Did the rows a check read stay the case's rows while it read them? */
async function lookAgain(deps: CheckDeps, input: CheckInput, start: ForensicSnapshot, superVersion: string) {
  const { caseId, mayWrite } = input;
  const superNow = (await deps.superTimelineStore?.meta(caseId))?.version ?? "";
  let seen: ForensicSeen = { digest: start.digest, ...start.gate, changed: false };
  if (!sameGate(await forensicGate(deps.stateStore, caseId), start.gate)) {
    const now = await forensicSnapshot(deps.stateStore, caseId, mayWrite);
    seen = { digest: start.digest, ...now.gate, changed: now.digest !== start.digest };
  }
  return { seen, changedDuringRun: seen.changed || superNow !== superVersion };
}

function indicatorRows(deps: CheckDeps): IndicatorRows {
  const { stateStore, superTimelineStore } = deps;
  return {
    // A forensic page is parsed on the main thread, so it is kept small.
    forensic: (caseId) => stateStore.forensicTimelineBatches(caseId, { limit: 200 }),
    superTimeline: async function* (caseId): AsyncGenerator<ForensicEvent[]> {
      if (superTimelineStore) yield* superTimelineStore.eventBatches(caseId);
    },
    inForensic: (caseId, ids) => stateStore.hasForensicEventIds(caseId, ids),
    forensicCopies: async (caseId, ids) =>
      (await stateStore.forensicRowsById(caseId, ids)).map((row) => row.event),
  };
}

const keyOf = (value: string): string => refangIocValue("domain", value).trim().toLowerCase();

interface KnownIocs {
  /** List position -> the case IOC that already holds the value. */
  marks: Map<number, NonNullable<IndicatorResult["ioc"]>>;
  /** Event id -> list positions whose case IOC was extracted from that event. */
  linked: Map<string, number[]>;
}

function verdictOf(ioc: IOC): string | undefined {
  const verdicts = new Set((ioc.enrichments ?? []).map((e) => e.verdict));
  return ["malicious", "suspicious", "harmless"].find((v) => verdicts.has(v as "malicious"));
}

async function knownIocs(
  deps: CheckDeps,
  caseId: string,
  values: readonly IndicatorValue[],
  iocs: readonly IOC[],
): Promise<KnownIocs> {
  const byKey = new Map<string, IOC>();
  for (const ioc of iocs)
    for (const value of [ioc.value, ...(ioc.aliasValues ?? [])]) byKey.set(keyOf(value), ioc);
  const marks: KnownIocs["marks"] = new Map();
  // One IOC can be listed by its value and by an alias: every position keeps the stored link.
  const positions = new Map<string, number[]>();
  values.forEach((item, index) => {
    const ioc = byKey.get(keyOf(item.value));
    if (!ioc) return;
    const verdict = verdictOf(ioc);
    marks.set(index, { id: ioc.id, ...(verdict ? { verdict } : {}) });
    positions.set(ioc.value, [...(positions.get(ioc.value) ?? []), index]);
  });
  const linked: KnownIocs["linked"] = new Map();
  if (!positions.size) return { marks, linked };
  const dbPath = deps.stateStore.databasePath(caseId);
  const links = await readIocLinks(dbPath, "forensicTimeline", [...positions.keys()]);
  for (const [value, listed] of positions)
    for (const id of links.ids[value] ?? []) linked.set(id, [...(linked.get(id) ?? []), ...listed]);
  return { marks, linked };
}

async function lossesOf(
  deps: CheckDeps,
  caseId: string,
  notes: ReadonlyArray<{ description?: string }>,
): Promise<CheckLosses> {
  const meta = await deps.superTimelineStore?.meta(caseId);
  // A missing file loads as "nothing waiting"; one that cannot be read says nothing either way.
  const drop = await deps.dropStatusStore?.load(caseId).catch(() => "unreadable" as const);
  const status = drop === "unreadable" ? undefined : drop;
  const held = await deps.heldFiles(caseId);
  return {
    ...NO_LOSSES,
    ...cutsFromNotes(notes),
    evictedRows: meta?.evictedTotal ?? 0,
    evictedFrom: meta?.lastEviction?.from ?? "",
    evictedTo: meta?.lastEviction?.to ?? "",
    filesNotImported: (status?.pendingCount ?? 0) + (status?.failedCount ?? 0) + held,
    filesUnknown: drop === "unreadable",
  };
}

export interface CheckOutcome {
  scan: ScanOutcome;
  results: IndicatorResult[];
  losses: CheckLosses;
  changedDuringRun: boolean;
  superVersion: string;
  forensic: ForensicSeen;
}

export interface CheckInput {
  caseId: string;
  values: readonly IndicatorValue[];
  signal: AbortSignal;
  /** False for a closed case. */
  mayWrite: boolean;
  onProgress: (rowsRead: number, rowsTotal: number) => void;
}

export function resultOf(tally: ValueTally, common: string[], ioc: IndicatorResult["ioc"]): IndicatorResult {
  return { ...tally, common, ...(ioc ? { ioc } : {}) };
}

export async function runIndicatorCheck(deps: CheckDeps, input: CheckInput): Promise<CheckOutcome> {
  const { caseId, values } = input;
  const before = await caseSize(deps, caseId);
  const start = await forensicSnapshot(deps.stateStore, caseId, input.mayWrite);
  const overview = await deps.stateStore.loadOverview(caseId);
  const known = await knownIocs(deps, caseId, values, overview.iocs);
  const total = before.forensicRows + before.superRows;
  const scan = await scanIndicators({
    caseId,
    values,
    rows: indicatorRows(deps),
    linked: known.linked,
    signal: input.signal,
    onProgress: (read) => input.onProgress(read, total),
  });
  const searched = scan.rowsForensic + scan.rowsSuperOnly;
  const whitelist = (await deps.iocWhitelistStore?.load().catch(() => [])) ?? [];
  const results = scan.tallies.map((tally, i) =>
    resultOf(tally, commonReasons(values[i], tally.rows, searched, whitelist), known.marks.get(i)),
  );
  const after = await lookAgain(deps, input, start, before.superVersion);
  const losses = await lossesOf(deps, caseId, overview.timeline);
  return {
    scan,
    results,
    losses,
    changedDuringRun: after.changedDuringRun,
    superVersion: before.superVersion,
    forensic: after.seen,
  };
}
