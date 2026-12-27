import { eventPrevalence, buildPrevalenceIndex, isRare, prevalenceTag, rarityScore } from "../prevalence.js";
import type { HonouredTrust } from "../trustedSourceMarks.js";
import { trustedPromptTag, type TrustedRows } from "./synthesisTrust.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import { resolveHost, type HostAliasIndex } from "../hostAlias.js";
import { renderStructuredTags } from "../synthEvidence.js";
import {
  collapseForPrompt,
  renderFoldSuffix,
  renderGroupSuffix,
  groupEnvOptions,
  groupingEnabled,
  maxPromptEvents,
  promptCandidates,
  type CollapsedPrompt,
} from "../synthGroup.js";
import {
  selectSynthesisEventsAnnotated,
  type CommandSeatOptions,
  type SelectionClass,
} from "../synthSelect.js";
import type { PriorityWindow } from "../synthPeriodMedium.js";
import { promptDescription } from "./promptDescription.js";
import {
  mixedOutcomeCounts,
  operationKeys,
  operationOutcomeKeys,
  outcomeCountTag,
  type OutcomeCounts,
} from "../synthSelectOperation.js";
import { byEventTime } from "../forensicSort.js";
import { pinCap, promotedTag, rankPins } from "./promotedEvidence.js";
import { foldExportCopies } from "../synthExportCopies.js";
import {
  completionTag,
  matchedFailures,
  pairExtensionCompletions,
  seatStartRows,
} from "../synthExtensionCompletion.js";
import { findBusyPeriod, findPriorityWindow, inBusyPeriod, type BusyPeriod } from "../synthBusyPeriod.js";
import { hourSpread } from "../synthHourSpread.js";
import { signInPairKeys } from "../synthSignInSeats.js";
import { kindReader } from "../synthSeatKinds.js";
import {
  commandSeatCap,
  findingSessionRowIds,
  sessionCommandSeats,
  type CommandSeat,
} from "./synthCommandSeats.js";
import { accountLogonSeats, accountSeatCap } from "./synthAccountSeats.js";
import { psSessionSeatCap, psSessionSeats } from "./synthPsSessionSeats.js";

/**
 * Which events reach the synthesis prompt, and how each one renders (#453, split from
 * `buildSynthesisPrompt`).
 *
 * This is the half of prompt construction that decides WHO gets a seat: burst collapsing, the
 * stratified selection, the prevalence/rarity bias, and the re-selection that happens when the
 * rendered timeline overflows the token budget. The other half — the narrative blocks around the
 * timeline — is `synthesisPromptBlocks.ts`. They were one 309-line function; the seam is real
 * because nothing here reads a block and nothing there reads an event.
 *
 * WHY THIS HOLDS MUTABLE STATE. `renderEvent` prefixes context-only rows with "~", and which rows
 * those are comes from `selection.classOf` — which is REPLACED when `fitTo` re-selects for a smaller
 * count. The original relied on `renderEvent` closing over a `let selection`, so the measuring pass
 * and the final render legitimately disagree by exactly that prefix. Freezing the selection here
 * would change the rendered timeline, so the mutation is preserved deliberately, not tidied away.
 */

/** Everything that is NOT a primary verdict-bearing anchor / initial-access event. */
const CONTEXT_CLASSES = new Set<SelectionClass>([
  "anchor_context",
  "corroborated",
  "technique",
  "rare",
  "spread",
]);

export interface TimelineSelection {
  /** Burst collapsing, so the coverage audit can expand a representative back to its members. */
  readonly grouping: CollapsedPrompt;
  /** Info-severity events denied a prompt seat. Still in the case and the coverage denominators. */
  readonly omittedInfo: number;
  /** The event cap this run used, for the run record. */
  readonly maxEvents: number;
  /** Cross-export copies folded onto another row before selection (#3708). */
  readonly foldedCopies: number;
  /** The busiest suspicious period, when the activity has one (#3708). */
  readonly busyPeriod: BusyPeriod | null;
  /** The period whose unsent Medium rows are counted per host for the omission note (#4041). */
  readonly priorityWindow: BusyPeriod | null;
  /** The current selection — replaced when `fitTo` re-selects. */
  readonly selection: ReturnType<typeof selectSynthesisEventsAnnotated>;
  /** The rows the model will be shown. A grouped row stands for its whole burst. */
  readonly promptEvents: ForensicEvent[];
  renderEvent(event: ForensicEvent): string;
  /** Re-select for a smaller count when the rendered timeline overflows the budget. No-op if larger. */
  fitTo(count: number): void;
  /** Whether any shown row is supporting context, which is what earns the legend its tokens. */
  hasContextRows(): boolean;
  /** New promoted rows in the prompt right now (#1586), how many are not, and how many were pinned. */
  shownNew(): ForensicEvent[];
  newLeftOut(): number;
  pinnedCount(): number;
}

const NO_IDS: ReadonlySet<string> = new Set();

/**
 * Collapse detection bursts, select the events that fit the cap, and build their renderer.
 *
 * Prompt-only and derived on read: `scopedEvents` — and therefore the case, the coverage
 * denominators and the high-severity backfill — is untouched by anything here.
 */
export function createTimelineSelection(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  aliasIndex?: HostAliasIndex,
  newPromotedIds: ReadonlySet<string> = NO_IDS,
  trusted: TrustedRows = new Map(),
): TimelineSelection {
  // New promoted rows (#1586) skip the three prompt-only filters that would hide them: the Info
  // filter, burst collapsing and the stratified fill. They are the rows the model most needs to see,
  // and the reason the missed-evidence review exists. Their seats still count against the cap, and
  // at most pinCap of them are pinned — the rest stay in the ordinary pool and compete for the seats
  // left, so a big second-look promotion is not cut to the pin cap when the prompt has room.
  const maxEvents = maxPromptEvents();
  const pinned = rankPins(scopedEvents.filter((e) => newPromotedIds.has(e.id))).slice(0, pinCap(maxEvents));
  const pinnedIds = new Set(pinned.map((e) => e.id));
  const rest = pinned.length ? scopedEvents.filter((e) => !pinnedIds.has(e.id)) : scopedEvents;
  const collapsed = collapseBursts(rest, aliasIndex);
  const { omittedInfo, foldedCopies, busyPeriod, priorityWindow } = collapsed;
  // #4009: a completion row's seat goes to its start row, which then stands for both.
  const singleRows = collapsed.grouping.events.filter((e) => !collapsed.grouping.groupById.has(e.id));
  const completions = pairExtensionCompletions(singleRows);
  const failures = matchedFailures(singleRows); // #4014: stated on the start only when not sent itself
  const completionOf = new Map(
    collapsed.grouping.events.flatMap((e) => {
      const start = completions.get(e.id);
      return start ? [[start.id, e] as const] : [];
    }),
  );
  const grouping = withFoldedCopies(
    collapsed.grouping,
    new Map([...completionOf].map(([start, done]) => [start, membersOf(collapsed.grouping, done.id)])),
  );
  const collapsedEvents = grouping.events;
  const periodSeats = prioritySeats(priorityWindow, scopedEvents, grouping, completions);

  // Per-case prevalence/baseline (investigation-guidance #15): how common each activity PATTERN is
  // across the WHOLE case timeline (not just the scoped subset — the baseline is a property of the
  // corpus). Feeds a rarity bias into the selection fill (a 1-off wins a seat over 500× noise) and a
  // common/rare tag into each rendered event so the model gets explicit baseline context.
  const prevalenceIndex = buildPrevalenceIndex(state.forensicTimeline);
  const rarityOf = (e: ForensicEvent): number => rarityScore(e, prevalenceIndex);

  // Bound the prompt for large imports (e.g. THOR: hundreds of events + auto-findings). Stratified
  // selection: all Critical/High + the earliest (initial-access) + an even time-spread sample,
  // chronologically — better kill-chain coverage than severity-only. The ANNOTATED form
  // (investigation-guidance #4) exposes which CLASS claimed each event. The deterministic
  // high-severity backfill still creates findings for any Critical/High event NOT shown here, so
  // capping the prompt never loses a severe detection.
  const commandSeatList = commandSeatRows(state, scopedEvents, grouping, pinnedIds, aliasIndex);
  // Account seats (#2014) ride the same reserve with their OWN cap, recomputed per count: the account
  // list is sliced to accountSeatCap inside choose, so many accounts can neither pass their ceiling
  // nor starve the command seats. They are deliberately NOT limited to an attack session: in the
  // motivating case the only Critical/High rows are two unrelated installs, so an anchor-based
  // restriction would exclude the attack itself, and the hard cap bounds the noise.
  const accountSeats = accountSeatRows(scopedEvents, grouping, pinnedIds, aliasIndex);
  // PowerShell session seats (#2078) ride the same reserve with their own cap, like the accounts: the
  // other Low/Medium rows of a session the import recorded and one of whose rows is High. A row seated
  // here leaves the command list, so it never takes two reserve slots.
  const sessionSeats = sessionSeatRows(scopedEvents, grouping, pinnedIds, aliasIndex);
  const sessionIds = new Set(sessionSeats.map((s) => s.event.id));
  const quietCommands = commandSeatList.filter((s) => !sessionIds.has(s.event.id));
  // #4148: which hours and hosts each pool row shows, so no hour with a High row is left out.
  const spread = hourSpread({
    events: scopedEvents,
    membersOf: grouping.memberIdsByRepresentative,
    hostOf: (raw) => (aliasIndex ? resolveHost(aliasIndex, raw) : raw.trim()).toLowerCase(),
    seatedAs: (id) => completions.get(id)?.id,
  });
  // #4294: rule, technique and type units, read once per row across the re-selections.
  const kinds = {
    ...kindReader(),
    membersOf: (id: string) => grouping.memberIdsByRepresentative.get(id)?.length ?? 1,
    completions,
  };
  const choose = (count: number) => {
    const pins = pinned.slice(0, count);
    const accounts = accountSeats.slice(0, accountSeatCap(count));
    const sessions = sessionSeats.slice(0, psSessionSeatCap(count));
    // The reserve is sized from the whole prompt count, not what the pins leave, and a pinned
    // Critical/High row already satisfies the one-anchor guarantee (#1622).
    const chosen = selectOrNone(
      collapsedEvents,
      count - pins.length,
      rarityOf,
      [...accounts, ...sessions, ...quietCommands],
      {
        cap: commandSeatCap(count) + accounts.length + sessions.length,
        anchorShown: pins.some((e) => e.severity === "Critical" || e.severity === "High"),
        // A cloud operation a pinned row already shows takes no operation seat (#2585).
        shownOperations: operationKeys(pins),
        shownOutcomes: operationOutcomeKeys(pins), // #3824: a pinned row already shows its outcome
        busyPeriod, // #3708: measured once per run, not per re-selection
        spread: { ...spread, shown: pins }, // #4148: an hour a pinned row shows needs no other line
        priorityWindow: periodSeats, // #4041
        kinds: { ...kinds, shown: pins }, // #4294: a pinned row already shows its units
        shownSignIns: signInPairKeys(pins), // #3733: a pinned sign-in already shows its pair
      },
    );
    const labelled = relabelAccountSeats(
      chosen,
      accounts.map((s) => s.event.id),
    );
    const sent = seatStartRows(labelled, completions);
    return { chosen: sent, pins, events: [...sent.events, ...pins].sort(byEventTime) };
  };
  // #3824: an operation with both outcomes in scope says so on each of its rows, so a seated failure
  // row never reads as the whole story.
  const outcomes = mixedOutcomeCounts(scopedEvents);
  let current = choose(maxEvents);
  let selection = current.chosen;
  let promptEvents = current.events;
  const isContext = (id: string): boolean => CONTEXT_CLASSES.has(selection.classOf.get(id) as SelectionClass);
  const isNew = (id: string): boolean => newPromotedIds.has(id);
  const unsentFailure = (startId: string): ForensicEvent | undefined => {
    const done = failures.get(startId);
    return done && !promptEvents.some((e) => e.id === done.id) ? done : undefined;
  };

  return {
    grouping,
    omittedInfo,
    maxEvents,
    foldedCopies,
    busyPeriod,
    priorityWindow,
    get selection() {
      return selection;
    },
    get promptEvents() {
      return promptEvents;
    },
    renderEvent: (event) =>
      renderPromptEvent(event, {
        grouping,
        prevalenceIndex,
        isContext,
        isNew,
        aliasIndex,
        trusted,
        outcomes,
        completionOf,
        unsentFailure,
      }),
    fitTo(count) {
      if (count >= promptEvents.length) return;
      current = choose(count);
      selection = current.chosen;
      promptEvents = current.events;
    },
    hasContextRows: () => promptEvents.some((e) => isContext(e.id)),
    // Every new promoted row the prompt shows on its own line — pinned or seated by the stratifier.
    shownNew: () => promptEvents.filter((e) => newPromotedIds.has(e.id)),
    newLeftOut: () => newPromotedIds.size - promptEvents.filter((e) => newPromotedIds.has(e.id)).length,
    pinnedCount: () => current.pins.length,
  };
}

/**
 * How the selector reads the priority window over the collapsed pool (#4041): a grouped row is inside
 * it when any event it stands for is, and a completion row's seat goes to its start row.
 */
function prioritySeats(
  window: BusyPeriod | null,
  scopedEvents: readonly ForensicEvent[],
  grouping: CollapsedPrompt,
  completions: ReadonlyMap<string, ForensicEvent>,
): PriorityWindow | null {
  if (!window) return null;
  const byId = new Map(scopedEvents.map((e) => [e.id, e] as const));
  const inWindow = (e: ForensicEvent): boolean =>
    inBusyPeriod(e, window) ||
    (grouping.memberIdsByRepresentative.get(e.id) ?? []).some((id) => {
      const member = byId.get(id);
      return !!member && inBusyPeriod(member, window);
    });
  return { window, inWindow, seatedAs: (id) => completions.get(id)?.id };
}

/** A row's own id plus the copies already folded onto it. */
function membersOf(grouping: CollapsedPrompt, id: string): string[] {
  return [...(grouping.memberIdsByRepresentative.get(id) ?? [id])];
}

/**
 * Account seats ride the command-seat machinery, so the selector classes them "command". Relabel them
 * "account" so the analyst is not told a logon was a session command. Returns a copy.
 */
function relabelAccountSeats(
  selection: ReturnType<typeof selectSynthesisEventsAnnotated>,
  accountIds: readonly string[],
): ReturnType<typeof selectSynthesisEventsAnnotated> {
  const classOf = new Map(selection.classOf);
  const counts = { ...selection.counts };
  for (const id of accountIds) {
    if (classOf.get(id) !== "command") continue;
    classOf.set(id, "account");
    counts.command--;
    counts.account++;
  }
  return { ...selection, classOf, counts };
}

/**
 * The stratified selection for `max` seats. `selectSynthesisEventsAnnotated` reads max <= 0 as "no
 * cap" and returns everything — right for its other callers, wrong here, where 0 seats left over
 * after the pinned rows means none.
 */
function selectOrNone(
  events: ForensicEvent[],
  max: number,
  rarityOf: (e: ForensicEvent) => number,
  commandSeats: readonly CommandSeat[],
  seatOptions: CommandSeatOptions,
): ReturnType<typeof selectSynthesisEventsAnnotated> {
  if (max > 0) return selectSynthesisEventsAnnotated(events, max, rarityOf, commandSeats, seatOptions);
  const empty = selectSynthesisEventsAnnotated([], 1, rarityOf);
  return { ...empty, omitted: events.length };
}

/**
 * The rows that get reserved command seats (#1622), as rows of the collapsed prompt pool. Sessions and
 * candidates come from the UNCOLLAPSED scoped timeline, so a pinned or grouped Critical/High row still
 * opens a session and a grouped command is not lost. A pinned candidate is already on the prompt and
 * takes no reserve; a grouped one reserves the seat of the row that represents its burst.
 */
function commandSeatRows(
  state: InvestigationState,
  scopedEvents: readonly ForensicEvent[],
  grouping: CollapsedPrompt,
  pinnedIds: ReadonlySet<string>,
  aliasIndex?: HostAliasIndex,
): CommandSeat[] {
  const hostOf = (raw: string): string =>
    aliasIndex ? resolveHost(aliasIndex, raw) : raw.trim().toLowerCase();
  const seats = sessionCommandSeats({
    events: scopedEvents,
    hostOf,
    findingRowIds: findingSessionRowIds(state),
  });
  if (!seats.length) return [];
  const pool = new Map(grouping.events.map((e) => [e.id, e] as const));
  const representativeOf = new Map<string, string>();
  for (const [rep, members] of grouping.memberIdsByRepresentative)
    for (const id of members) representativeOf.set(id, rep);
  const rowOf = (id: string): string => representativeOf.get(id) ?? id;
  const out: CommandSeat[] = [];
  const seen = new Set<string>();
  for (const { event, shadowedBy } of seats) {
    // Pinned: already on the prompt. Shadowed by a pinned anchor: its command already is.
    if (pinnedIds.has(event.id) || shadowedBy.some((id) => pinnedIds.has(id))) continue;
    const row = pool.get(rowOf(event.id));
    if (!row || seen.has(row.id)) continue;
    seen.add(row.id);
    out.push({ event: row, shadowedBy: shadowedBy.map(rowOf) });
  }
  return out;
}

/** Reserved seats for the accounts an attacker used (#2014), as rows of the collapsed prompt pool. */
function accountSeatRows(
  scopedEvents: readonly ForensicEvent[],
  grouping: CollapsedPrompt,
  pinnedIds: ReadonlySet<string>,
  aliasIndex?: HostAliasIndex,
): CommandSeat[] {
  const hostOf = (raw: string): string =>
    aliasIndex ? resolveHost(aliasIndex, raw) : raw.trim().toLowerCase();
  return poolSeatRows(accountLogonSeats({ events: scopedEvents, hostOf }), grouping, pinnedIds);
}

/** Reserved seats for the rest of a High PowerShell session (#2078), as rows of the collapsed pool. */
function sessionSeatRows(
  scopedEvents: readonly ForensicEvent[],
  grouping: CollapsedPrompt,
  pinnedIds: ReadonlySet<string>,
  aliasIndex?: HostAliasIndex,
): CommandSeat[] {
  const hostOf = (raw: string): string =>
    aliasIndex ? resolveHost(aliasIndex, raw) : raw.trim().toLowerCase();
  return poolSeatRows(psSessionSeats({ events: scopedEvents, hostOf }), grouping, pinnedIds);
}

/**
 * Unshadowed seats as rows of the collapsed prompt pool: a pinned row is already on the prompt and
 * takes no reserve; a grouped one reserves the seat of the row that represents its burst, once.
 */
function poolSeatRows(
  seats: readonly CommandSeat[],
  grouping: CollapsedPrompt,
  pinnedIds: ReadonlySet<string>,
): CommandSeat[] {
  const pool = new Map(grouping.events.map((e) => [e.id, e] as const));
  const representativeOf = new Map<string, string>();
  for (const [rep, members] of grouping.memberIdsByRepresentative)
    for (const id of members) representativeOf.set(id, rep);
  const out: CommandSeat[] = [];
  const seen = new Set<string>();
  for (const { event } of seats) {
    if (pinnedIds.has(event.id)) continue;
    const row = pool.get(representativeOf.get(event.id) ?? event.id);
    if (!row || seen.has(row.id)) continue;
    seen.add(row.id);
    out.push({ event: row, shadowedBy: [] });
  }
  return out;
}

/**
 * Detection-burst collapsing (spec 2026-07-21). The same Sigma/YARA detection firing hundreds of
 * times used to consume hundreds of prompt seats; collapse each burst to ONE representative row so
 * every DISTINCT detection reaches the model.
 *
 * Info-severity events don't get prompt seats either (DFIR_SYNTH_INCLUDE_INFO=1 restores them): on a
 * real case 213 Info rows pushed the prompt from 546 to 759 entries, past the cap, costing 26 GRADED
 * detections their place. They remain in the case, the timeline and the coverage denominators — this
 * only decides who gets budget.
 */
function collapseBursts(
  scopedEvents: ForensicEvent[],
  aliasIndex?: HostAliasIndex,
): {
  grouping: CollapsedPrompt;
  omittedInfo: number;
  foldedCopies: number;
  busyPeriod: BusyPeriod | null;
  priorityWindow: BusyPeriod | null;
} {
  const eligible = promptCandidates(scopedEvents);
  // #3708: one row per Activity Log operation exported twice, before grouping and density.
  const { events: unique, copiesOf } = foldExportCopies(eligible);
  // The explicit CollapsedPrompt annotation matters: without it the disabled branch's bare
  // `new Map()` infers Map<unknown, unknown> and every later `groupById.get(...)` fails to typecheck.
  const grouped: CollapsedPrompt = groupingEnabled()
    ? collapseForPrompt(unique, { ...groupEnvOptions(), aliasIndex })
    : { events: [...unique], groupById: new Map(), memberIdsByRepresentative: new Map() };
  return {
    grouping: withFoldedCopies(grouped, copiesOf),
    omittedInfo: scopedEvents.length - eligible.length,
    foldedCopies: eligible.length - unique.length,
    busyPeriod: findBusyPeriod(unique),
    priorityWindow: findPriorityWindow(unique),
  };
}

/**
 * Add each folded copy (#3708) to the member list of the row that now stands for it — its kept row,
 * or the burst representative that absorbed the kept row — so the coverage audit counts it as read
 * and a finding citing that row covers it. `groupById` is untouched: a copy adds no "grouped" suffix.
 */
function withFoldedCopies(
  grouping: CollapsedPrompt,
  copiesOf: ReadonlyMap<string, string[]>,
): CollapsedPrompt {
  if (copiesOf.size === 0) return grouping;
  const representativeOf = new Map<string, string>();
  for (const [rep, members] of grouping.memberIdsByRepresentative)
    for (const id of members) representativeOf.set(id, rep);
  const members = new Map(grouping.memberIdsByRepresentative);
  for (const [kept, copies] of copiesOf) {
    const rep = representativeOf.get(kept) ?? kept;
    members.set(rep, [...(members.get(rep) ?? [rep]), ...copies]);
  }
  return { ...grouping, memberIdsByRepresentative: members };
}

interface RenderContext {
  grouping: CollapsedPrompt;
  prevalenceIndex: ReturnType<typeof buildPrevalenceIndex>;
  isContext: (id: string) => boolean;
  isNew: (id: string) => boolean;
  aliasIndex?: HostAliasIndex;
  trusted: TrustedRows;
  outcomes: ReadonlyMap<string, OutcomeCounts>;
  /** Start row id -> the completion row it stands for (#4009). */
  completionOf: ReadonlyMap<string, ForensicEvent>;
  /** The failed completion matched to this start row, when the cap left that row out (#4014). */
  unsentFailure: (startId: string) => ForensicEvent | undefined;
}

/**
 * One timeline row. Each event carries its structured tags (host / process lineage / src→dst /
 * corroborating-source count) after the prose (investigation-guidance #5) — only when set, so a bare
 * event costs no extra tokens. This is what lets the model connect cross-host activity instead of
 * guessing from prose.
 */
function renderPromptEvent(e: ForensicEvent, ctx: RenderContext): string {
  // Grouped rows carry their own count/host-spread/span suffix, which supersedes the prevalence
  // tag — showing both would state the same repetition twice in different words. A row the importer
  // folded says how many records it holds and until when (#4149).
  const group = ctx.grouping.groupById.get(e.id);
  const groupTag = group ? renderGroupSuffix(group) : renderFoldSuffix(e);
  // Prevalence baseline tag (#15): only the informative extremes (clearly common / clearly rare) are
  // tagged, so the model knows a 500× pattern is routine and a 1-off is anomalous.
  // The index counts ROWS, so "rare: seen 1×" on a folded row would deny its own count (#4149).
  const p = group ? null : eventPrevalence(e, ctx.prevalenceIndex);
  const prevTag = p && !((e.count ?? 1) > 1 && isRare(p)) ? prevalenceTag(p) : "";
  // "~" prefix (investigation-guidance #4): this row is supporting CONTEXT (pulled in to explain an
  // anchor), not itself a primary verdict-bearing event — so the model weights it as background.
  const prefix = ctx.isContext(e.id) ? "~" : "";
  const outcomeTag = outcomeCountTag(e, ctx.outcomes);
  const doneTag = [completionTag(ctx.completionOf.get(e.id)), completionTag(ctx.unsentFailure(e.id))]
    .filter(Boolean)
    .join("; ");
  const description = promptDescription(e.description);
  return `${prefix}[${e.id}] ${e.timestamp || "(undated)"} [${e.severity}] ${description}${renderStructuredTags(e, ctx.aliasIndex)}${groupTag}${prevTag ? ` ⟨${prevTag}⟩` : ""}${outcomeTag ? ` ⟨${outcomeTag}⟩` : ""}${doneTag ? ` ⟨${doneTag}⟩` : ""}${promotedTag(e, ctx.isNew(e.id))}${trustedPromptTag(trustOf(e.id, ctx))}`;
}

/** A row's trusted mark; a collapsed burst carries it only when EVERY member is trusted (#2561). */
function trustOf(id: string, ctx: RenderContext): HonouredTrust | undefined {
  const mark = ctx.trusted.get(id);
  if (!mark) return undefined;
  const members = ctx.grouping.memberIdsByRepresentative.get(id);
  return !members || [...members].every((m) => ctx.trusted.has(m)) ? mark : undefined;
}
