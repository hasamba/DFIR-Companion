import { SEVERITY_RANK, type ForensicEvent, type InvestigationState, type Severity } from "./stateTypes.js";
import { buildTimeContextBlock } from "./buildTimeWindow.js";
import { byEventTime } from "./forensicSort.js";
import { emptyCounts, type SelectionClass } from "./ai/synthSelectClass.js";
import { buildAttackPhases } from "./burstDetect.js";
import { buildAssetGraph } from "./assetGraph.js";
import type { HostAliasIndex } from "./hostAlias.js";
import { extractCveIds, matchKevEntries, buildKevDigest, type KevCatalog } from "./kev.js";
import { eventCveIdsForDisplay, sigmaKevRuleTitles } from "./kevEventCves.js";
import {
  rankConnectiveIocs,
  buildConnectiveIocDigest,
  shortHost,
  classifyVerdict,
  buildBehavioralIndex,
  iocHasBehavioralEventIn,
  type BehavioralIndex,
} from "./iocAnchors.js";
import { scoreIocs, RISK_TIER_RANK } from "./iocRiskScore.js";
import { buildIocProvenanceChains } from "./iocProvenanceChain.js";
import { caseTime, intelTimeTag } from "./intelTemporal.js";
import { intelOrigins, originsTag } from "./intelLineage.js";
import { rankHosts, buildSignalConcentrationDigest } from "./hostRanking.js";
import { isMentionedHash, mentionedHashNote } from "./iocMentionedHash.js";
import { isMentionedIoc, mentionedNote } from "./iocMentioned.js";
import { commandSeatCap, type CommandSeat } from "./ai/synthCommandSeats.js";
import {
  balanceOperationOutcomes,
  missingOperations,
  operationKeys,
  operationShare,
  repeatedCloudAnchors,
} from "./synthSelectOperation.js";
import {
  busyMediumCap,
  busyMediumRows,
  keepAnchorsWithBusyShare,
  type BusyPeriod,
} from "./synthBusyPeriod.js";
import {
  outOfBurstSignIns,
  seatSignIns,
  signInPairKey,
  signInPairKeys,
  signInSeatCap,
} from "./synthSignInSeats.js";
import { seatPeriodMedium, type PriorityWindow } from "./synthPeriodMedium.js";
import {
  capDisclosure,
  rankCompromisedAssets,
  rankVerdictLines,
  tieBreakByValue,
  type VerdictRow,
} from "./synthCaps.js";

// Widened to string keys: severity values reaching the selectors are not all statically Severity.
const SEV_RANK: Record<string, number> = SEVERITY_RANK;

// Caps on the context digest lists. Every one ranks before it cuts and discloses the cut (#1999).
const MAX_COMPROMISED_ASSETS = 25;
const MAX_INTEL_VERDICTS = 25;
const MAX_RISK_IOCS = 15;
const MAX_CONNECTIVE_ANCHORS = 12;

// How many of the earliest events to always keep (initial-access context).
const EARLIEST_KEEP = 15;

// When Critical/High anchors alone overflow the budget, this fraction of the cap is held back for the
// earliest (initial-access) events instead of being spent on yet more anchors. Without it the model
// receives an anchors-only prompt with no beginning to the story — the normal case on a detection-heavy
// import (Hayabusa/DetectRaptor), where hundreds of events are graded High.
const OVERFLOW_RESERVE_FRACTION = 0.2;

// The window around a Critical/High "anchor" within which same-host events are pulled in as CONTEXT —
// the low-graded "what happened right before/after on this host" chain that carries the real story
// (fairhaven's sqlcmd→tar→curl-PUT, halcyon's robocopy/7z) but never won a seat under even-spread.
const ANCHOR_WINDOW_MS = 15 * 60 * 1000;
const PER_ANCHOR_CONTEXT_CAP = 6;

// Reserved fractions of the post-guaranteed budget for each behavioral class, so a burst of mis-graded
// High noise can't starve the corroborated/technique-tagged evidence. Filled in order, each capped, so
// an over-supplied earlier class can't consume a later class's share; unused capacity rolls to spread.
const BUDGET_ANCHOR_CONTEXT = 0.4;
const BUDGET_CORROBORATED = 0.25;
const BUDGET_TECHNIQUE = 0.15;
const BUDGET_RARE = 0.15; // prevalence #15: reserved seats for RARE (low-prevalence) events
const RARE_SCORE_MIN = 0.34; // rarityOf(e) ≥ this counts as rare (≈ ≤2 occurrences via 1/count)

export type { SelectionClass };

export interface AnnotatedSelection {
  events: ForensicEvent[]; // chosen events, CHRONOLOGICAL (the model reads a story)
  classOf: Map<string, SelectionClass>; // event id → the class that claimed it (strongest wins)
  counts: Record<SelectionClass, number>; // per-class tally of the final selection
  omitted: number; // scoped events NOT selected (still in the case)
}

function eventMs(e: ForensicEvent): number | null {
  const t = Date.parse(e.timestamp);
  return Number.isNaN(t) ? null : t;
}

// Two events are "on the same asset" when their asset names match ignoring case and surrounding
// whitespace (`WIN-01`, `win-01 ` are one host). An absent/empty asset never matches anything —
// unknown provenance is not evidence of co-location — so it has no key.
function assetKey(asset: string | undefined): string | null {
  return asset ? asset.trim().toLowerCase() : null;
}

// Process/command-line-bearing events are the highest-value context around an anchor (they show what
// ran), so they're preferred when an anchor has more nearby events than the per-anchor cap.
function isProcessLike(e: ForensicEvent): boolean {
  if (e.processName || e.parentName || e.action === "execute") return true;
  return /\b(cmd|powershell|pwsh|bash|sh|wscript|cscript|rundll32|regsvr32|mshta|\.exe|\.ps1|\.dll|-enc|-e[nc]{0,2} |http)\b/i.test(
    e.description ?? "",
  );
}

// An event pre-resolved for the anchor-context scan: timestamp parsed once and process-likeness
// (a regex over the description) evaluated once, instead of per anchor it is compared against.
interface TimedEvent {
  readonly e: ForensicEvent;
  readonly ms: number;
  readonly procRank: 0 | 1; // 0 = process-like (preferred context), 1 = everything else
}

// Index of the first entry with ms >= target, in an ms-ascending list.
function lowerBound(list: readonly TimedEvent[], target: number): number {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (list[mid].ms < target) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

// The same-host events within ±ANCHOR_WINDOW of each anchor, best-first per anchor (process-like, then
// nearest in time), interleaved ROUND-ROBIN across anchors so a single busy anchor can't hog the whole
// context budget. Already-claimed events (anchors, earliest) are skipped by the caller's fill guard.
//
// The timeline is bucketed by normalised asset ONCE up front. Scanning the whole timeline per anchor
// instead is O(anchors × events) — invisible on most cases, because more anchors than `max` short-
// circuits into the severity-trim branch above, but brutal on the shape that DOES reach here with a
// long timeline: a big case carrying a few hundred genuine Critical/High rows. `byTime` is already
// event-time ascending, so each bucket is too, and each anchor can binary-search straight to its
// window instead of re-testing (and re-parsing) every event in the case.
function anchorContextCandidates(
  byTime: ForensicEvent[],
  anchors: ForensicEvent[],
  claimed: ReadonlySet<string>,
): ForensicEvent[] {
  // Undated and asset-less events can never satisfy the same-asset/window test, so they're dropped
  // here once rather than re-rejected for every anchor.
  const byAsset = new Map<string, TimedEvent[]>();
  for (const e of byTime) {
    const key = assetKey(e.asset);
    if (key === null) continue;
    const ms = eventMs(e);
    if (ms === null) continue;
    const entry: TimedEvent = { e, ms, procRank: isProcessLike(e) ? 0 : 1 };
    const bucket = byAsset.get(key);
    if (bucket) bucket.push(entry);
    else byAsset.set(key, [entry]);
  }

  const perAnchor: ForensicEvent[][] = [];
  for (const a of anchors) {
    const key = assetKey(a.asset);
    const am = eventMs(a);
    if (am === null || key === null) continue;
    const bucket = byAsset.get(key);
    if (!bucket) continue;
    const near: TimedEvent[] = [];
    for (
      let i = lowerBound(bucket, am - ANCHOR_WINDOW_MS);
      i < bucket.length && bucket[i].ms <= am + ANCHOR_WINDOW_MS;
      i++
    ) {
      const t = bucket[i];
      if (t.e.id === a.id || claimed.has(t.e.id)) continue;
      near.push(t);
    }
    near.sort((x, y) => x.procRank - y.procRank || Math.abs(x.ms - am) - Math.abs(y.ms - am));
    if (near.length) perAnchor.push(near.slice(0, PER_ANCHOR_CONTEXT_CAP).map((t) => t.e));
  }
  // Round-robin flatten, de-duped (a context event near two anchors appears once).
  const out: ForensicEvent[] = [];
  const seen = new Set<string>();
  for (let i = 0; ; i++) {
    let progressed = false;
    for (const list of perAnchor) {
      if (i < list.length) {
        progressed = true;
        const e = list[i];
        if (!seen.has(e.id)) {
          seen.add(e.id);
          out.push(e);
        }
      }
    }
    if (!progressed) break;
  }
  return out;
}

// Pick the events that best inform synthesis when the timeline exceeds the prompt budget. Severity-only
// / even-spread selection buried the kill chain: the true attack steps often graded Low/Info while
// mis-graded noise filled the cap. This keeps the GUARANTEED classes (all Critical/High anchors + the
// earliest initial-access events) and then fills with reserved per-class budgets — same-host context
// around each anchor, cross-source-corroborated events, and ATT&CK-technique-tagged events — before an
// even/whole-burst spread. Returns CHRONOLOGICAL order so the model reads the attack as a story.
//
// COMMAND SEATS (#1622): `commandSeats` is an ordered list of quiet Low/Medium session commands (see
// ai/synthCommandSeats.ts) that get a small reserved share of the SAME cap. A seat whose command a
// SELECTED anchor already shows is skipped. Tight-budget order: at least one anchor (unless the caller
// already shows one — `seatOptions.anchorShown`) → command seats → remaining anchors → earliest → the
// fractional fills. The caller may size the reserve from a larger total cap (`seatOptions.cap`), when
// part of the prompt is spent outside this selection (pinned rows). What the
// reserve squeezes out, least to most pressure: (1) seats the context/corroborated/technique/rare/
// spread fills would have used; (2) earliest rows, when anchors nearly fill the cap; (3) the lowest-
// ranked Critical/High anchors, when anchors overflow — those are still recovered as findings by the
// deterministic high-severity backfill. With no command seats the selection is unchanged.
export function selectSynthesisEventsAnnotated(
  events: ForensicEvent[],
  max: number,
  rarityOf?: (e: ForensicEvent) => number, // prevalence #15: higher = rarer; omitted = no rarity bias
  commandSeats: readonly CommandSeat[] = [],
  seatOptions: CommandSeatOptions = {},
): AnnotatedSelection {
  const byTime = [...events].sort(byEventTime);
  if (events.length <= max || max <= 0) {
    return { events: byTime, classOf: new Map(), counts: emptyCounts(), omitted: 0 };
  }

  const classOf = new Map<string, SelectionClass>();
  const claim = (id: string, c: SelectionClass): void => {
    if (!classOf.has(id)) classOf.set(id, c);
  };
  const capacityLeft = (): number => max - classOf.size;

  // GUARANTEED 1: anchors — every Critical/High event (the verdict-bearing rows).
  for (const e of events) if (e.severity === "Critical" || e.severity === "High") claim(e.id, "anchor");
  const anchorCount = classOf.size;
  const seats = reservableSeats(events, commandSeats, classOf);
  const keepOneAnchor = anchorCount > 0 && !seatOptions.anchorShown ? 1 : 0;
  const reserveLimit = Math.min(seatOptions.cap ?? commandSeatCap(max), max - keepOneAnchor);
  // Every anchor is kept unless this overflows, so a seat an anchor shadows is not needed then.
  let unshadowed = seats.filter((s) => !s.shadowedBy.some((id) => classOf.has(id)));
  let reserve = Math.min(reserveLimit, unshadowed.length);

  // Overflow: anchors alone exceed the budget, or leave no room for the command reserve. Keep the
  // severest anchors, but RESERVE part of the cap for the earliest events so the model always sees where the activity began. Within the same
  // severity, drop the most-repeated patterns first (they are already represented by their grouped
  // row) and keep the rare ones — a 1-off is far more likely to be the real signal than the 500×
  // baseline that happens to be graded High.
  if (anchorCount > max - reserve) {
    const anchorEvents = byTime.filter((e) => classOf.get(e.id) === "anchor");
    const earliestReserve = Math.min(EARLIEST_KEEP, Math.floor(max * OVERFLOW_RESERVE_FRACTION));
    // Anchors past the whole cap: the earliest reserve AND the command reserve come out of them. Anchors
    // that fit the cap but not the command reserve (#1622): only the command reserve does — the earliest
    // rows got nothing here before, and still get only what is left.
    const anchorBudget = Math.max(
      keepOneAnchor,
      anchorEvents.length > max ? max - earliestReserve - reserve : max - reserve,
    );
    const ranked = [...anchorEvents].sort(anchorRank(rarityOf));
    // #3708: the busy period's Medium rows take a few anchor seats, and its High rows a guaranteed share.
    const busy = busyShare(events, ranked, anchorBudget, max, seatOptions, rarityOf);
    const keptAnchors = busy ? busy.anchors : ranked.slice(0, anchorBudget);

    const kept = new Map<string, SelectionClass>(keptAnchors.map((e) => [e.id, "anchor" as const]));
    // #2585: a missing cloud operation takes the seat of a REPEATED cloud anchor (its operation keeps
    // another seat), lowest-ranked first — before the command seats, which read `kept` for shadowing.
    swapInOperations(events, keptAnchors, kept, max, seatOptions.shownOperations, busy?.reserved);
    // #3824: an operation seated with one outcome only (its failures are the rarer rows) shows the other.
    const keptRanked = (): ForensicEvent[] => keptAnchors.filter((e) => kept.get(e.id) === "anchor");
    const free = (e: ForensicEvent): boolean => !busy?.reserved.has(e.id);
    balanceOperationOutcomes(events, kept, max, keptRanked, free, seatOptions.shownOutcomes);
    // Seated after the swap, so the swap (anchors only) can never take a reserved Medium seat.
    for (const e of busy?.medium ?? []) if (kept.size < max && !kept.has(e.id)) kept.set(e.id, "burst");
    // #3733: then the out-of-burst sign-ins; a seat a shown pair leaves unused goes back to the anchors.
    if (busy) seatSignIns(events, kept, busy.signIns, busy.signInSeats, busy.trimmed, max);
    // A trimmed anchor no longer shows its command, so a seat it shadowed is needed again; such a seat
    // takes an earliest-reserve slot, never an anchor's.
    let seated = 0;
    for (const s of seats) {
      if (seated >= reserveLimit || kept.size >= max) break;
      if (kept.has(s.event.id) || s.shadowedBy.some((id) => kept.has(id))) continue;
      kept.set(s.event.id, "command");
      seated++;
    }
    for (const e of byTime) {
      // spend the reserve on the earliest events
      if (kept.size >= max) break;
      if (kept.has(e.id)) continue;
      kept.set(e.id, "earliest");
    }
    seatPeriodMedium(events, kept, seatOptions, commandSeats, rarityOf); // #4041

    const trimmed = byTime.filter((e) => kept.has(e.id));
    const counts = emptyCounts();
    for (const e of trimmed) counts[kept.get(e.id) as SelectionClass]++;
    return { events: trimmed, classOf: kept, counts, omitted: events.length - trimmed.length };
  }

  // #2585: room for one row per distinct cloud operation the anchors do not show. Just under the
  // overflow threshold that room comes out of REPEATED cloud anchors, as it does in overflow — never
  // out of the earliest rows, which keep the seats they had (`earliestNeed`). A displaced anchor may
  // have shadowed a command, so the command reserve is recomputed and the room re-checked until stable.
  const opWant = operationWant(events, classOf, max, seatOptions.shownOperations);
  const earliestNeed = Math.min(
    byTime.slice(0, EARLIEST_KEEP).filter((e) => !classOf.has(e.id)).length,
    Math.max(0, max - classOf.size - reserve),
  );
  for (;;) {
    const short = opWant + earliestNeed - (max - classOf.size - reserve);
    if (short <= 0 || !displaceRepeatedAnchors(events, classOf, short, rarityOf)) break;
    unshadowed = seats.filter((s) => !s.shadowedBy.some((id) => classOf.has(id)));
    reserve = Math.min(reserveLimit, unshadowed.length);
  }
  const opReserve = Math.min(opWant, Math.max(0, max - classOf.size - reserve - earliestNeed));
  // #3733: room for the out-of-burst sign-ins, held back from the earliest rows (a suspicious sign-in
  // before the burst is initial-access context too); never from the command or operation seats.
  const signInPool = normalSignIns(events, classOf, seatOptions);
  const signInReserve = Math.min(
    signInSeatCap(max),
    signInPool.length,
    Math.max(0, max - classOf.size - reserve - opReserve),
  );

  // GUARANTEED 2: earliest events — initial-access context (guarded against the cap, and leaving
  // the command and cloud-operation reserves free).
  for (const e of byTime.slice(0, EARLIEST_KEEP)) {
    if (capacityLeft() <= reserve + opReserve + signInReserve) break;
    claim(e.id, "earliest");
  }

  // GUARANTEED 3 (#1622): reserved seats for quiet session commands. An earliest row that is also a
  // command keeps its "earliest" class and frees its reserved seat for the next command.
  let commandSeated = 0;
  for (const s of unshadowed) {
    if (commandSeated >= reserve || capacityLeft() <= 0) break;
    if (classOf.has(s.event.id)) continue;
    classOf.set(s.event.id, "command");
    commandSeated++;
  }

  // RESERVED (#2585): one row per distinct cloud operation still unseen (an earliest or command row
  // may already show one). Before the fractional fills, which then split what is left.
  if (opWant > 0) {
    const shown = operationKeys(events.filter((e) => classOf.has(e.id)));
    const skip = (key: string): boolean => shown.has(key) || !!seatOptions.shownOperations?.has(key);
    for (const e of missingOperations(events, skip).slice(0, opWant)) {
      if (capacityLeft() <= 0) break;
      claim(e.id, "operation");
    }
  }
  // #3824: then an operation seated with one outcome only gets a row of the other.
  const ranked = (): ForensicEvent[] =>
    events.filter((e) => classOf.get(e.id) === "anchor").sort(anchorRank(rarityOf));
  const canGive = (e: ForensicEvent): boolean => ["anchor", "operation"].includes(classOf.get(e.id) ?? "");
  balanceOperationOutcomes(events, classOf, max, ranked, canGive, seatOptions.shownOutcomes, true);

  // RESERVED (#3733): one row per suspicious cloud sign-in pair outside the busiest period, earliest
  // first, that no seated row shows. Before the fractional fills, like the operation seats.
  const seatedPairs = signInPairKeys(events.filter((e) => classOf.has(e.id)));
  let signInSeated = 0;
  for (const e of signInPool) {
    if (signInSeated >= signInSeatCap(max) || capacityLeft() <= 0) break;
    const key = signInPairKey(e);
    if (classOf.has(e.id) || (key !== null && seatedPairs.has(key))) continue;
    claim(e.id, "signin");
    signInSeated++;
  }

  const remaining = Math.max(0, max - classOf.size);
  // Each class's candidates are produced LAZILY. Every provider below is at least a full pass over the
  // timeline (the anchor-context one buckets and windows it; the rare one sorts), and a class's turn can
  // arrive with nothing left to give: an earlier class filled the budget, or — the common case on a
  // detection-heavy timeline — the anchors themselves consumed it and `remaining` is 0. Building a
  // candidate list only to discard it was pure waste, worst on exactly the cases already under pressure.
  const fill = (candidates: () => ForensicEvent[], cap: number, cls: SelectionClass): void => {
    if (cap <= 0 || capacityLeft() <= 0) return;
    let added = 0;
    for (const e of candidates()) {
      if (added >= cap || capacityLeft() <= 0) break;
      if (classOf.has(e.id)) continue;
      classOf.set(e.id, cls);
      added++;
    }
  };

  // RESERVED FILL 1: same-host context around each anchor.
  fill(
    () =>
      anchorContextCandidates(
        byTime,
        events.filter((e) => classOf.get(e.id) === "anchor"),
        new Set(classOf.keys()),
      ),
    Math.floor(remaining * BUDGET_ANCHOR_CONTEXT),
    "anchor_context",
  );

  // RESERVED FILL 2: cross-source-corroborated events (correlate.ts already merged their sources).
  fill(
    () => byTime.filter((e) => !classOf.has(e.id) && (e.sources?.length ?? 0) >= 2),
    Math.floor(remaining * BUDGET_CORROBORATED),
    "corroborated",
  );

  // RESERVED FILL 3: ATT&CK-technique-tagged events regardless of severity (behavioral signal).
  fill(
    () => byTime.filter((e) => !classOf.has(e.id) && (e.mitreTechniques?.length ?? 0) > 0),
    Math.floor(remaining * BUDGET_TECHNIQUE),
    "technique",
  );

  // RESERVED FILL 4 (prevalence #15): RARE events — a low-prevalence pattern (seen once or twice in the
  // whole case) is far more likely to be signal than the 500× nightly-robocopy baseline, yet grades Low
  // and never won a seat. Only active when a rarity function is supplied; rarest first. Additive — with
  // no rarityOf the selection is byte-identical to before.
  if (rarityOf) {
    const rare = rarityOf;
    // Guarantee at least one rare seat when any rare candidate exists (the whole point: a 1-off must not
    // be crowded out by baseline noise), even when the fractional budget rounds to 0 at a small cap. An
    // empty candidate list fills nothing on its own, so the floor of 1 costs a seat only when earned.
    fill(
      () =>
        byTime
          .filter((e) => !classOf.has(e.id) && rare(e) >= RARE_SCORE_MIN)
          .sort((a, b) => rare(b) - rare(a) || byEventTime(a, b)),
      Math.max(1, Math.floor(remaining * BUDGET_RARE)),
      "rare",
    );
  }

  // SPREAD remainder: keep whole activity bursts (burstDetect phases) rather than shredding clusters
  // with an even sample; whatever budget is left after whole bursts is filled by an even time-spread.
  if (capacityLeft() > 0) {
    const byId = new Map(byTime.map((e) => [e.id, e] as const));
    const phases = buildAttackPhases(events);
    const phaseRank = (p: { maxSeverity: Severity }): number => SEV_RANK[p.maxSeverity] ?? 9;
    for (const p of [...phases].sort((a, b) => phaseRank(a) - phaseRank(b))) {
      const pending = p.eventIds
        .map((id) => byId.get(id))
        .filter((e): e is ForensicEvent => !!e && !classOf.has(e.id));
      if (!pending.length) continue;
      if (pending.length <= capacityLeft()) {
        // keep the whole burst, or skip it whole
        for (const e of pending) classOf.set(e.id, "spread");
      }
      if (capacityLeft() <= 0) break;
    }
  }
  if (capacityLeft() > 0) {
    // residual even time-spread of what's left
    const rest = byTime.filter((e) => !classOf.has(e.id));
    const slots = capacityLeft();
    if (rest.length <= slots) {
      rest.forEach((e) => classOf.set(e.id, "spread"));
    } else {
      const step = rest.length / slots;
      for (let i = 0; i < slots; i++)
        classOf.set(rest[Math.min(rest.length - 1, Math.floor(i * step))].id, "spread");
    }
  }

  seatPeriodMedium(events, classOf, seatOptions, commandSeats, rarityOf); // #4041

  const selected = byTime.filter((e) => classOf.has(e.id));
  const counts = emptyCounts();
  for (const e of selected) counts[classOf.get(e.id) as SelectionClass]++;
  return { events: selected, classOf, counts, omitted: events.length - selected.length };
}

export interface CommandSeatOptions {
  /** Reserve size, when the caller sizes it from a larger total cap. Default: commandSeatCap(max). */
  cap?: number;
  /** The caller already shows a Critical/High row outside this selection (a pinned row). */
  anchorShown?: boolean;
  /** Cloud operation keys the caller already shows outside this selection (pinned rows, #2585). */
  shownOperations?: ReadonlySet<string>;
  /** Cloud operation-outcome keys the caller already shows outside this selection (#3824). */
  shownOutcomes?: ReadonlySet<string>;
  /** The busiest suspicious period (#3708): a guaranteed seat share when the anchors overflow. */
  busyPeriod?: BusyPeriod | null;
  /** The period whose Medium rows outrank out-of-period Low rows (#4041). */
  priorityWindow?: PriorityWindow | null;
  /** Cloud sign-in account + address pairs the caller already shows (pinned rows, #3733). */
  shownSignIns?: ReadonlySet<string>;
}

// Overflow (#3708): with a busy period, up to busyMediumCap(max) of the anchor seats go to its Medium
// rows (never a Critical's seat), and the anchors kept from what is left give the period its share.
// #3733: then up to signInSeatCap(max) more go to out-of-burst sign-ins whose pair no Critical or pinned
// row shows. The candidates stay unsliced: seatSignIns skips the ones a kept anchor already shows.
function busyShare(
  events: readonly ForensicEvent[],
  ranked: readonly ForensicEvent[],
  anchorBudget: number,
  max: number,
  seatOptions: CommandSeatOptions,
  rarityOf?: (e: ForensicEvent) => number,
): {
  anchors: ForensicEvent[];
  reserved: ReadonlySet<string>;
  medium: ForensicEvent[];
  signIns: ForensicEvent[];
  signInSeats: number;
  trimmed: ForensicEvent[];
} | null {
  const period = seatOptions.busyPeriod;
  if (!period) return null;
  const criticalRows = ranked.filter((e) => e.severity === "Critical");
  const critical = criticalRows.length;
  const room = Math.max(0, Math.min(busyMediumCap(max), anchorBudget - critical));
  const medium = busyMediumRows(events, period, new Set<string>(), rarityOf).slice(0, room);
  const shown = new Set([...signInPairKeys(criticalRows), ...(seatOptions.shownSignIns ?? [])]);
  const signIns = outOfBurstSignIns(events, period, shown);
  const signInSeats = Math.max(
    0,
    Math.min(signInSeatCap(max), signIns.length, anchorBudget - critical - medium.length),
  );
  const kept = keepAnchorsWithBusyShare(ranked, period, anchorBudget - medium.length - signInSeats);
  const keptIds = new Set(kept.anchors.map((e) => e.id));
  return { ...kept, medium, signIns, signInSeats, trimmed: ranked.filter((e) => !keptIds.has(e.id)) };
}

// Normal path (#3733): the out-of-burst sign-ins no anchor or pinned row shows, earliest first.
function normalSignIns(
  events: readonly ForensicEvent[],
  classOf: ReadonlyMap<string, SelectionClass>,
  seatOptions: CommandSeatOptions,
): ForensicEvent[] {
  if (!seatOptions.busyPeriod) return [];
  const shown = signInPairKeys(events.filter((e) => classOf.has(e.id)));
  for (const key of seatOptions.shownSignIns ?? []) shown.add(key);
  return outOfBurstSignIns(events, seatOptions.busyPeriod, shown);
}

// Overflow rank of the anchors: severest, then rarest, then earliest. The tail is dropped first.
function anchorRank(rarityOf?: (e: ForensicEvent) => number): (a: ForensicEvent, b: ForensicEvent) => number {
  return (a, b) =>
    SEV_RANK[a.severity] - SEV_RANK[b.severity] ||
    (rarityOf ? rarityOf(b) - rarityOf(a) : 0) ||
    byEventTime(a, b);
}

// Overflow (#2585): swap the lowest-ranked REPEATED cloud anchors for the cloud operations no kept
// row shows, one for one, up to the operation share. Endpoint anchors are never repeats. The kept
// size does not change, so the command seats and earliest reserve are filled exactly as before.
function swapInOperations(
  events: readonly ForensicEvent[],
  keptAnchors: readonly ForensicEvent[],
  kept: Map<string, SelectionClass>,
  max: number,
  shownOperations?: ReadonlySet<string>,
  reserved?: ReadonlySet<string>, // #3708: Critical + the busy period's share — never swapped out
): void {
  const shown = operationKeys(keptAnchors);
  const missing = missingOperations(events, (k) => shown.has(k) || !!shownOperations?.has(k));
  const out = repeatedCloudAnchors(
    keptAnchors,
    operationShare(max, missing.length),
    (e) => !!reserved?.has(e.id),
  );
  out.forEach((e, i) => {
    kept.delete(e.id);
    kept.set(missing[i].id, "operation");
  });
}

// Normal path (#2585): how many operation seats to hold — one per cloud operation no anchor (and no
// pinned row) shows, up to the share.
function operationWant(
  events: readonly ForensicEvent[],
  classOf: ReadonlyMap<string, SelectionClass>,
  max: number,
  shownOperations?: ReadonlySet<string>,
): number {
  const shown = operationKeys(events.filter((e) => classOf.get(e.id) === "anchor"));
  return operationShare(
    max,
    missingOperations(events, (k) => shown.has(k) || !!shownOperations?.has(k)).length,
  );
}

// Normal path (#2585): un-claim up to `n` REPEATED cloud anchors, lowest-ranked first, when the anchors
// leave less free room than the operation seats need. Mutates `classOf`; false when none could go.
function displaceRepeatedAnchors(
  events: readonly ForensicEvent[],
  classOf: Map<string, SelectionClass>,
  n: number,
  rarityOf?: (e: ForensicEvent) => number,
): boolean {
  const anchors = events.filter((e) => classOf.get(e.id) === "anchor").sort(anchorRank(rarityOf));
  const out = repeatedCloudAnchors(anchors, n);
  for (const e of out) classOf.delete(e.id);
  return out.length > 0;
}

// The command seats that can still be reserved: rows of THIS selection's input, not already anchors,
// each once, in the caller's order.
function reservableSeats(
  events: readonly ForensicEvent[],
  commandSeats: readonly CommandSeat[],
  classOf: ReadonlyMap<string, SelectionClass>,
): CommandSeat[] {
  if (!commandSeats.length) return [];
  const present = new Set(events.map((e) => e.id));
  const seen = new Set<string>();
  return commandSeats.filter(({ event: e }) => {
    if (!present.has(e.id) || classOf.has(e.id) || seen.has(e.id)) return false;
    seen.add(e.id);
    return true;
  });
}

// Backwards-compatible wrapper: the chosen events in chronological order. All existing callers use this;
// the reserved-budget improvement flows through them automatically.
export function selectSynthesisEvents(
  events: ForensicEvent[],
  max: number,
  rarityOf?: (e: ForensicEvent) => number,
): ForensicEvent[] {
  return selectSynthesisEventsAnnotated(events, max, rarityOf).events;
}

// A compact context digest for the synthesis prompt: the compromised assets (host/account
// and the IoCs seen on each), third-party threat-intel verdicts, and — when a KEV catalog is
// loaded — CVEs from the timeline/IOCs that CISA confirms are actively exploited in the wild
// (a strong initial-access signal). Returns "" when there's nothing to add, so it costs no
// tokens on a bare case.
export function buildSynthesisContext(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  kevCatalog?: KevCatalog,
  aliasIndex?: HostAliasIndex,
): string {
  const graph = buildAssetGraph({ ...state, forensicTimeline: scopedEvents }, undefined, aliasIndex);
  const iocVal = new Map(graph.iocs.map((i) => [i.id, i.value] as const));
  // The case's own host assets — a verdict on one of these (shared internal infra the model would
  // otherwise trust at face value) needs a flag, not silent inclusion. See iocAnchors.ts.
  const hostNames = new Set(graph.assets.filter((a) => a.type === "host").map((a) => shortHost(a.name)));

  // Ranked (most IOCs first, then name) before the cap, so the cut drops the least-connected hosts
  // and the same set survives every run (#1999).
  const compromised = rankCompromisedAssets(graph.assets.filter((a) => a.compromised));
  const assetLines = compromised.slice(0, MAX_COMPROMISED_ASSETS).map((a) => {
    const iocs = a.iocIds
      .map((id) => iocVal.get(id) || id)
      .slice(0, 8)
      .join(", ");
    return `- ${a.name} (${a.type})${iocs ? ` ← ${iocs}` : ""}`;
  });
  const assetCut = capDisclosure(assetLines.length, compromised.length, "compromised assets");
  if (assetCut) assetLines.push(assetCut);

  // Threat-intel verdicts, classified by trust (investigation-guidance #7): a single stale provider
  // verdict on the case's OWN infra flowed unchecked into a Critical finding (northpeak). Each verdict
  // is tagged [corroborated] (2+ providers, or intel+behavioral evidence) vs [lone-intel] (single
  // provider — a LEAD, not a compromise), and CONFLICTED verdicts (own-host/internal address) are moved
  // to their own "do not treat as confirmed" block so the model can't read them as external C2.
  const verdictRows: (VerdictRow & { conflict: boolean })[] = [];
  // WHEN each verdict applies (#933 item 19): the provider's own dated facts against the case
  // time, one bounded tag per IOC covering every bad-verdict provider. The chains are built only
  // when an IOC has such a hit, and only once.
  let chains: ReturnType<typeof buildIocProvenanceChains> | undefined;
  const nowIso = new Date().toISOString();
  // #3571: one lazy index answers every verdict IOC (was one timeline scan per IOC), as in scoreIocs.
  let behavioral: BehavioralIndex | undefined;
  for (const i of state.iocs) {
    const hit =
      (i.enrichments ?? []).find((x) => x.verdict === "malicious") ??
      (i.enrichments ?? []).find((x) => x.verdict === "suspicious");
    if (!hit) continue;
    chains ??= buildIocProvenanceChains(state.iocs, scopedEvents, state.findings);
    const when = intelTimeTag(i.enrichments ?? [], caseTime(i, chains[i.id]), nowIso);
    // #1459: a hash read out of a script block / command line is a string the author knew, not a
    // file the collector hashed. The event that "carries the value" is the one that MENTIONS it, so
    // it is not behavioral corroboration — the tag stays lone-intel / multi-origin and the line says
    // where the string sits and that no file with the hash was observed.
    // #1471: a mentioned NETWORK IOC (ip / domain / url, #1461) gets the same treatment, for the
    // same reason: the behavioral test matches by description substring, so the Medium/High
    // command line that names the address was its own corroboration and the line read
    // "[corroborated]" with nothing saying the host was only TOLD about it. Its note is the
    // network one ("referenced in free text; no network record").
    const mentioned = isMentionedHash(i) || isMentionedIoc(i);
    const cls = classifyVerdict(i, {
      hasBehavioralEvent: () =>
        !mentioned && iocHasBehavioralEventIn(i.value, (behavioral ??= buildBehavioralIndex(scopedEvents))),
      hostNames,
    });
    if (cls === "none") continue;
    const base = `${i.value} = ${hit.verdict}${hit.source ? ` (${hit.source}${hit.score ? ` ${hit.score}` : ""})` : ""}`;
    const tag = cls === "conflicted" ? "" : originsTag(intelOrigins(i.enrichments), cls);
    const note = mentioned ? ` — ${mentionedHashNote(i, scopedEvents) || mentionedNote(i)}` : "";
    const conflict = cls === "conflicted";
    verdictRows.push({
      value: i.value,
      verdict: hit.verdict,
      corroborated: cls === "corroborated",
      conflict,
      line: conflict
        ? `- ${base} ⚠ CONFLICT: also one of this case's OWN host assets or an internal address — this verdict is most likely stale/wrong; do NOT treat it as confirmed malicious or as external C2${when ? ` ${when}` : ""}`
        : `- ${base} ${tag}${when ? ` ${when}` : ""}${note}`,
    });
  }
  // Collect every verdict, rank, then cap (#1999): an early break kept the first 25 in store order
  // and dropped malicious ones behind them.
  const keptVerdicts = rankVerdictLines(verdictRows).slice(0, MAX_INTEL_VERDICTS);
  const trustedVerdicts = keptVerdicts.filter((r) => !r.conflict).map((r) => r.line);
  const conflictVerdicts = keptVerdicts.filter((r) => r.conflict).map((r) => r.line);
  const verdictCut = capDisclosure(keptVerdicts.length, verdictRows.length, "threat-intel verdicts");
  if (verdictCut && trustedVerdicts.length) trustedVerdicts.push(verdictCut);
  else if (verdictCut) conflictVerdicts.push(verdictCut);

  // KEV correlation: scan the scoped events + IOC values for CVE ids and cross-reference
  // against the loaded catalog. Only fires when a catalog is provided (opt-in, store starts
  // empty) so it never costs tokens on unconfigured deployments.
  let kevBlock = "";
  if (kevCatalog && kevCatalog.size > 0) {
    const cveIds = new Set<string>();
    for (const e of scopedEvents) eventCveIdsForDisplay(e).forEach((id) => cveIds.add(id));
    for (const ioc of state.iocs) extractCveIds(ioc.value).forEach((id) => cveIds.add(id));
    const kevMatches = matchKevEntries([...cveIds], kevCatalog);
    kevBlock = buildKevDigest(kevMatches, sigmaKevRuleTitles(scopedEvents));
  }

  // Connective indicators (#200): rank IOCs by cross-host / multi-tool reach so the model anchors
  // on the attack's backbone (a C2 seen on multiple hosts by multiple tools) instead of the flat
  // list. Leads the digest — it's the highest-signal context.
  const connectiveAll = rankConnectiveIocs(state, scopedEvents, { aliasIndex, max: Infinity });
  const connectiveBlock = buildConnectiveIocDigest(
    connectiveAll.slice(0, MAX_CONNECTIVE_ANCHORS),
    connectiveAll.length,
  );

  // Signal concentration (#202): tell the model which host(s) carry the suspicious activity so an
  // automatic run over a noisy multi-host timeline doesn't anchor its narrative on a benign host.
  const concentrationBlock = buildSignalConcentrationDigest(
    rankHosts({ ...state, forensicTimeline: scopedEvents }, { aliasIndex }),
  );

  // Composite IOC risk (#63): surface the actionable critical/high indicators (verdict + severity +
  // corroboration + KEV) so the model prioritises them. Whitelist/NSRL aren't wired here (no store
  // access) — those only produce `benign`, which this block excludes anyway.
  const iocRisk = scoreIocs(state.iocs, scopedEvents, { hostNames, kevCatalog });
  const topRisk = state.iocs
    .map((i) => ({ i, r: iocRisk[i.id] }))
    .filter((x) => x.r && (x.r.score === "critical" || x.r.score === "high"))
    .sort((a, b) => RISK_TIER_RANK[b.r.score] - RISK_TIER_RANK[a.r.score] || tieBreakByValue(a.i, b.i));
  const riskCut = capDisclosure(
    Math.min(topRisk.length, MAX_RISK_IOCS),
    topRisk.length,
    "high-risk indicators",
  );
  const riskBlock = topRisk.length
    ? `HIGH-RISK INDICATORS (composite score — act on these first):\n${topRisk
        .slice(0, MAX_RISK_IOCS)
        .map((x) => `- [${x.r.score}] ${x.i.value} (${x.i.type}) — ${x.r.factors.slice(0, 2).join("; ")}`)
        .join("\n")}\n${riskCut ? `${riskCut}\n` : ""}\n`
    : "";

  // The host's own provisioning (#1529) — first, because every other block below describes the
  // incident and this one says which rows are not part of it.
  const buildBlock = buildTimeContextBlock(scopedEvents, state.hostRenames ?? []);

  let block = "";
  if (buildBlock) block += buildBlock;
  if (riskBlock) block += riskBlock;
  if (concentrationBlock) block += concentrationBlock;
  if (connectiveBlock) block += connectiveBlock;
  if (assetLines.length)
    block += `COMPROMISED ASSETS (host/account ← IoCs seen on it):\n${assetLines.join("\n")}\n\n`;
  if (trustedVerdicts.length)
    block += `THREAT-INTEL VERDICTS (third-party — origins are the creator names the records carry, not providers: copied feeds fold to one origin, a hit with no recorded origin counts as none. [corroborated] = a Medium+ event in this case carries the value; [multi-origin] = 2+ named origins, independence NOT established; [lone-intel] = one origin or no recorded origin, treat as a LEAD, not a confirmed compromise):\n${trustedVerdicts.join("\n")}\n\n`;
  if (conflictVerdicts.length)
    block += `INTEL CONFLICTS (do NOT treat as confirmed — a verdict on the case's OWN infrastructure or an internal address, most likely stale/incorrect third-party data):\n${conflictVerdicts.join("\n")}\n\n`;
  if (kevBlock) block += kevBlock;
  return block;
}
