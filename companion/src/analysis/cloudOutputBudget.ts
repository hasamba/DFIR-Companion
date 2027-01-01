// The bounded output of a streaming cloud import (#2303). Every mapped and graded row is routed
// here, one at a time, and the output stays bounded however many rows the export has:
//
//   Critical / High → always an individual forensic event. The stages of one Azure Run Command are one
//                     event (#4136, azureCallFold.ts), and so are the records of one Defender for
//                     Cloud alert (#4154), as in a whole-file import.
//   Medium          → kept in detail up to MEDIUM_INDIVIDUAL_PER_RULE_ACTOR distinct rows per
//                     (rule, actor) and MEDIUM_INDIVIDUAL_MAX per import; past either, aggregated —
//                     per (rule, actor) when that pair used its budget, per (rule, source address)
//                     when the import did. Rows sharing the importer's own aggKey merge into one
//                     detail row and spend the budget once, as a whole-file import merges them
//                     (#2502); a later matching row joins that row even after the budgets are spent.
//                     A failed read-only call (#2481) also spends a per-actor budget of
//                     MEDIUM_FAILED_READS_PER_ACTOR across all actions; past it — or past the import
//                     budget — it folds into one counted event per actor that lists the actions, and
//                     is sent to the super-timeline individually while the import's room lasts.
//   Low             → aggregated in the forensic timeline, and written individually to the
//                     super-timeline while its per-import room lasts.
//   Info            → written individually to the super-timeline while its room lasts; past it,
//                     aggregated (and the aggregate, being Info, ends in the super-timeline too).
//
// Defender for Cloud alerts (#4154) all have one operation and often no caller, so for them "rule and
// actor" is the alert name and the machine, at every step: a counted alert row holds one name on one
// machine. Only the last resort, one group per severity, can mix them, and then it names neither.
// GuardDuty findings (#4210) are counted the same way, by finding type and affected resource. Any other
// row counted per rule and actor keeps its first row's words, and says so when the rows differ. A counted
// finding row keeps its first finding's remote address, and says so when the addresses differ (#4235).
//
// Aggregation keeps a count, first/last time and the source-record relation (#2301, through the
// aggregator's provenance hook). Detailed groups (the importer's own aggregation key, or rule and
// actor) are capped at AGGREGATE_GROUPS_MAX; past that rows fold into coarser groups by rule (and
// source address for Medium), capped at COARSE_GROUPS_MAX; past that, one group per severity.
// Every one of those steps is counted in the disclosure, which the import note and the Cloud
// Coverage panel print. Pure: no I/O; the caller writes what this decides.

import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";
import { boundedTextTo } from "./aggKey.js";
import { isCallStage, planAzureCalls } from "./azureCallFold.js";
import { createEventAggregator, type AggregateProvenance, type EventAggregator } from "./eventAggregate.js";
import {
  AGGREGATE_GROUPS_MAX,
  COARSE_GROUPS_MAX,
  MEDIUM_FAILED_READS_PER_ACTOR,
  MEDIUM_INDIVIDUAL_MAX,
  MEDIUM_INDIVIDUAL_PER_RULE_ACTOR,
} from "./cloudStreamLimits.js";

export interface OutputBudgets {
  mediumPerRuleActor: number;
  mediumMax: number;
  aggregateGroupsMax: number;
  coarseGroupsMax: number;
  /** Distinct failed read-only Medium rows kept in detail per actor (#2481). */
  failedReadsPerActor: number;
  /** Rows this import may write to the super-timeline individually. */
  superRows: number;
}

export function defaultBudgets(superRows: number): OutputBudgets {
  return {
    mediumPerRuleActor: MEDIUM_INDIVIDUAL_PER_RULE_ACTOR,
    mediumMax: MEDIUM_INDIVIDUAL_MAX,
    aggregateGroupsMax: AGGREGATE_GROUPS_MAX,
    coarseGroupsMax: COARSE_GROUPS_MAX,
    failedReadsPerActor: MEDIUM_FAILED_READS_PER_ACTOR,
    superRows,
  };
}

/** What a row is about, read from its source record by the provider adapter. */
export interface RowFacts {
  rule: string; // the operation / API action
  actor: string; // the principal
  ip: string; // the source address, or ""
  /** A read-only call that failed (CloudTrail: readOnly with an errorCode) — #2481. */
  failedRead?: boolean;
  /**
   * The web page a request asked for (#4159). A page spends the (rule, actor) budget once: the importer
   * already bounds how many different rows one page may have (webAttackVariants.ts).
   */
  page?: string;
  /**
   * What a GuardDuty finding is about: its type and the affected resource (#4210). It takes the place of
   * rule and actor in every limit, as a Defender alert's own `alertSubject` does. Never stored.
   */
  subject?: string;
}

/** What a row is counted by: a Defender alert, a GuardDuty finding, or else its rule and actor. */
type CountedBy = "ruleActor" | "alert" | "finding";
/** The words for it, in the counted row and in the import note alike (#4210). */
export const BUDGET_WORDS: Readonly<Record<CountedBy, string>> = {
  ruleActor: "rule and actor",
  alert: "alert name and machine",
  finding: "finding type and resource",
};

export type RouteDecision = "forensic" | "super" | "aggregate" | "super+aggregate" | "below-floor";

/** The detailed group a Low or Info row folds into while there is room: one per importer aggKey. */
export const lowInfoGroupKey = (sev: Severity, aggKey: string): string => `budget|${sev}|${aggKey}`;

/** Every count the import discloses about what it kept, aggregated, capped or skipped. */
export interface OutputDisclosure {
  rowsRouted: number;
  belowFloor: number;
  individual: { critical: number; high: number; medium: number };
  superIndividual: number;
  aggregatedRows: { medium: number; low: number; info: number };
  /** Medium rows kept in detail by joining a matching detail row (same aggKey, #2502). */
  mediumMerged: number;
  /** Critical/High rows that are a further stage of an Azure command (#4136) or role grant (#4167). */
  callStagesJoined: number;
  /** Critical/High rows that are a further record of a Defender for Cloud alert already kept (#4154). */
  alertUpdatesJoined: number;
  /** Medium alert rows past the budget per alert name and machine; ruleActorBudget has the rest (#4210). */
  alertsPastBudget: number;
  /** Medium finding rows past the budget per finding type and resource (#4210). */
  findingsPastBudget: number;
  /** Why Medium rows were not kept in detail; failedReadBudget = the per-actor failed-read cap (#2481). */
  mediumOverflow: { ruleActorBudget: number; importBudget: number; failedReadBudget: number };
  /** Failed read-only calls folded into their actor's group, and how many went to the super-timeline. */
  failedReads: { folded: number; toSuper: number };
  groups: { detailed: number; coarse: number; catchAll: number };
  /** Low/Info rows (and folded failed reads) that found no room in the super-timeline. */
  superBudgetExceeded: number;
  budgets: OutputBudgets;
}

export interface OutputBudget {
  route(row: MappedEvent, facts: RowFacts): RouteDecision;
  /** The forensic-bound events: individual rows, then aggregates (descriptions say they are). */
  finish(): { individual: SiemEvent[]; aggregates: SiemEvent[]; disclosure: OutputDisclosure };
}

type Tier = "detailed" | "coarse" | "catchAll";

/** One counted group: how it was formed, and what its text may say it holds. */
interface Group {
  tier: Tier;
  reason: string;
  rule: string;
  ip: string;
  /** Alerts, findings and other rows never share a group. */
  by: CountedBy;
  /** The one alert name and machine (or finding type and resource) all its rows share; "" once they differ. */
  subject: string;
  /** Set for a group counted per rule and actor: its first row's text, and whether another row's differs. */
  first?: { text: string; differs: boolean };
  /** Findings only: the first one's remote address ("" when it names none), and whether another's differs. */
  remote?: { ip: string; differs: boolean };
}

/** A row's own subject and what kind it is; no subject means that rule and actor stand for it. */
interface Subject {
  by: CountedBy;
  key: string;
}
const subjectOf = (row: MappedEvent, f: RowFacts): Subject =>
  row.alertSubject
    ? { by: "alert", key: row.alertSubject }
    : f.subject
      ? { by: "finding", key: f.subject }
      : { by: "ruleActor", key: "" };

const RULE_MAX = 160;
const clip = (s: string): string => (s.length > RULE_MAX ? s.slice(0, RULE_MAX) : s);
/** An actor's identity key is bounded far above any real principal, so distinct ARNs never collide. */
const ACTOR_KEY_MAX = 2_048;
/** One group per grade and subject, whichever limit sent the rows there (#4154, #4210). */
const subjectGroupKey = (sev: Severity, s: Subject): string => `budget|${sev}|${s.by}|${s.key}`;
const FAILED_READ_REASON = "failed read-only calls folded per actor";

export function createOutputBudget(opts: {
  budgets: OutputBudgets;
  provenance?: AggregateProvenance;
  minSeverity?: Severity;
}): OutputBudget {
  const b = opts.budgets;
  const floorRank = opts.minSeverity ? SEVERITY_RANK[opts.minSeverity] : Infinity;
  const individualAgg = createEventAggregator({
    aggregate: false,
    maxEvents: Infinity,
    provenance: opts.provenance,
  });
  // In-budget Medium rows merge by the importer's aggKey (#2502); Critical/High above stay one each.
  const mediumAgg = createEventAggregator({
    aggregate: true,
    finalKeys: true,
    maxEvents: Infinity,
    provenance: opts.provenance,
  });
  // Held until every row is seen, which is when the stages of a call can be told apart (#4136).
  const callRows: MappedEvent[] = [];
  const callAgg = createEventAggregator({
    aggregate: true,
    finalKeys: true,
    maxEvents: Infinity,
    provenance: opts.provenance,
  });
  // Critical/High alert records merge by alert id, as a whole-file import merges them (#4154).
  const alertAgg = createEventAggregator({
    aggregate: true,
    finalKeys: true,
    maxEvents: Infinity,
    provenance: opts.provenance,
  });
  const alertKeys = new Set<string>();
  const mediumKeys = new Set<string>();
  const aggregateAgg: EventAggregator = createEventAggregator({
    aggregate: true,
    finalKeys: true,
    maxEvents: Infinity,
    provenance: opts.provenance,
  });
  const perRuleActor = new Map<string, number>();
  const pagesKept = new Set<string>();
  const failedReadsKept = new Map<string, number>();
  const failedReadGroups = new Map<string, FailedReadTally>();
  const tierOf = new Map<string, Group>();
  let detailed = 0;
  let coarse = 0;
  let catchAll = 0;
  let mediumKept = 0;
  let superUsed = 0;
  const d: OutputDisclosure = {
    rowsRouted: 0,
    belowFloor: 0,
    individual: { critical: 0, high: 0, medium: 0 },
    superIndividual: 0,
    aggregatedRows: { medium: 0, low: 0, info: 0 },
    mediumMerged: 0,
    callStagesJoined: 0,
    alertUpdatesJoined: 0,
    alertsPastBudget: 0,
    findingsPastBudget: 0,
    mediumOverflow: { ruleActorBudget: 0, importBudget: 0, failedReadBudget: 0 },
    failedReads: { folded: 0, toSuper: 0 },
    groups: { detailed: 0, coarse: 0, catchAll: 0 },
    superBudgetExceeded: 0,
    budgets: b,
  };

  /** The group a row folds into: detailed while there is room, then coarse, then one per severity. */
  function groupKey(
    sev: Severity,
    detailedKey: string | null,
    coarseKey: string,
    f: RowFacts,
    reason: string,
    subject: Subject,
    firstText?: string,
  ) {
    const take = (key: string, tier: Tier): string => {
      let group = tierOf.get(key);
      if (group?.remote && !group.remote.differs && group.remote.ip !== f.ip) {
        group = { ...group, remote: { ...group.remote, differs: true } };
        tierOf.set(key, group);
      }
      if (group) {
        if (group.subject !== subject.key) tierOf.set(key, { ...group, subject: "" });
        else if (group.first && !group.first.differs && group.first.text !== firstText)
          tierOf.set(key, { ...group, first: { ...group.first, differs: true } });
      } else {
        const ip = tier === "coarse" ? f.ip : "";
        const first =
          tier === "detailed" && firstText !== undefined ? { text: firstText, differs: false } : undefined;
        const { by, key: about } = subject;
        const remote = by === "finding" ? { ip: f.ip, differs: false } : undefined;
        tierOf.set(key, { tier, reason, rule: f.rule, ip, by, subject: about, first, remote });
        if (tier === "detailed") detailed++;
        else if (tier === "coarse") coarse++;
        else catchAll++;
      }
      return key;
    };
    if (detailedKey && (tierOf.has(detailedKey) || detailed < b.aggregateGroupsMax))
      return take(detailedKey, "detailed");
    if (tierOf.has(coarseKey) || coarse < b.coarseGroupsMax) return take(coarseKey, "coarse");
    return take(`budget|${sev}|${subject.key ? `${subject.by}s|` : ""}*`, "catchAll");
  }

  function aggregate(
    row: MappedEvent,
    f: RowFacts,
    sev: Severity,
    detailedKey: string | null,
    reason: string,
    firstText?: string,
  ) {
    const subject = subjectOf(row, f);
    const coarseKey = subject.key
      ? subjectGroupKey(sev, subject)
      : `budget|${sev}|${clip(f.rule)}${sev === "Medium" ? `|${f.ip}` : ""}`;
    const key = groupKey(sev, detailedKey, coarseKey, f, reason, subject, firstText);
    aggregateAgg.add({ ...row, aggKey: key });
    if (sev === "Medium") d.aggregatedRows.medium++;
    else if (sev === "Low") d.aggregatedRows.low++;
    else d.aggregatedRows.info++;
    return key;
  }

  /** A failed read past its actor's (or the import's) budget: one group per actor, and the super-timeline. */
  function foldFailedRead(
    row: MappedEvent,
    f: RowFacts,
    actorKey: string,
    why: keyof OutputDisclosure["mediumOverflow"],
  ) {
    d.mediumOverflow[why]++;
    d.failedReads.folded++;
    const detailedKey = `budget|Medium|failedRead|${actorKey}`;
    if (aggregate(row, f, "Medium", detailedKey, FAILED_READ_REASON) === detailedKey) {
      const tally = failedReadGroups.get(detailedKey) ?? createFailedReadTally(clip(f.actor));
      failedReadGroups.set(detailedKey, tally);
      tally.add(clip(f.rule));
    }
    if (superUsed < b.superRows) {
      superUsed++;
      d.superIndividual++;
      d.failedReads.toSuper++;
      return "super+aggregate";
    }
    d.superBudgetExceeded++;
    return "aggregate";
  }

  function routeMedium(row: MappedEvent, f: RowFacts): RouteDecision {
    if (mediumKeys.has(row.aggKey)) {
      // Joins a detail row already kept: no new forensic row, so no budget is spent.
      d.individual.medium++;
      d.mediumMerged++;
      mediumAgg.add(row);
      return "forensic";
    }
    const subject = subjectOf(row, f);
    // A long caller keeps a digest of what is cut: two callers can differ only at the end (#4241).
    const pair = subject.key
      ? `${subject.by}|${subject.key}`
      : `${clip(f.rule)}|${boundedTextTo(f.actor, RULE_MAX)}`;
    const used = perRuleActor.get(pair) ?? 0;
    const page = f.page ? `${pair}|${f.page}` : "";
    const pageKept = pagesKept.has(page);
    // An empty actor never folds as a failed read: unknown principals keep the ordinary path.
    const failedActor = f.failedRead && f.actor ? f.actor.slice(0, ACTOR_KEY_MAX) : null;
    const failedUsed = failedActor === null ? 0 : (failedReadsKept.get(failedActor) ?? 0);
    const failedSpent = failedActor !== null && failedUsed >= b.failedReadsPerActor;
    if (!failedSpent && mediumKept < b.mediumMax && (pageKept || used < b.mediumPerRuleActor)) {
      if (!pageKept) perRuleActor.set(pair, used + 1);
      if (page) pagesKept.add(page);
      if (failedActor !== null) failedReadsKept.set(failedActor, failedUsed + 1);
      mediumKept++;
      d.individual.medium++;
      mediumKeys.add(row.aggKey);
      mediumAgg.add(row);
      return "forensic";
    }
    const actorSpent = !pageKept && used >= b.mediumPerRuleActor;
    if (failedActor !== null)
      return foldFailedRead(
        row,
        f,
        failedActor,
        failedSpent ? "failedReadBudget" : actorSpent ? "ruleActorBudget" : "importBudget",
      );
    if (!actorSpent) d.mediumOverflow.importBudget++;
    else if (subject.by === "alert") d.alertsPastBudget++;
    else if (subject.by === "finding") d.findingsPastBudget++;
    else d.mediumOverflow.ruleActorBudget++;
    const reason = actorSpent
      ? `Medium budget per ${BUDGET_WORDS[subject.by]} reached`
      : "Medium budget for this import reached";
    const detailedKey = actorSpent || subject.key ? `budget|Medium|${pair}` : null;
    aggregate(row, f, "Medium", detailedKey, reason, subject.key ? undefined : row.description);
    return "aggregate";
  }

  function routeLowInfo(row: MappedEvent, f: RowFacts, sev: Severity): RouteDecision {
    const hasRoom = superUsed < b.superRows;
    if (hasRoom) {
      superUsed++;
      d.superIndividual++;
    } else d.superBudgetExceeded++;
    if (sev === "Info" && hasRoom) return "super";
    const reason = sev === "Low" ? "Low rows are aggregated" : "super-timeline room for this import used";
    aggregate(row, f, sev, lowInfoGroupKey(sev, row.aggKey), reason);
    return hasRoom ? "super+aggregate" : "aggregate";
  }

  return {
    route(row, facts) {
      d.rowsRouted++;
      const sev = row.severity;
      if (SEVERITY_RANK[sev] > floorRank) {
        d.belowFloor++;
        return "below-floor";
      }
      if (sev === "Critical" || sev === "High") {
        if (sev === "Critical") d.individual.critical++;
        else d.individual.high++;
        if (isCallStage(row)) callRows.push(row);
        else if (row.alertSubject) {
          if (alertKeys.has(row.aggKey)) d.alertUpdatesJoined++;
          alertKeys.add(row.aggKey);
          alertAgg.add(row);
        } else individualAgg.add(row);
        return "forensic";
      }
      if (sev === "Medium") return routeMedium(row, facts);
      return routeLowInfo(row, facts, sev);
    },
    finish() {
      // Each aggregator sorts most-severe first; mediumAgg holds only Medium. Ids are given in this order.
      const calls = planAzureCalls(callRows);
      calls.rows.forEach((row) => callAgg.add(row));
      const severe = [
        ...individualAgg.finish().events,
        ...alertAgg.finish().events,
        ...callAgg.finish().events.map(calls.describe),
      ];
      severe.sort((x, y) => SEVERITY_RANK[x.severity] - SEVERITY_RANK[y.severity]);
      const individual = [...severe, ...mediumAgg.finish().events];
      d.callStagesJoined = calls.joined;
      const aggregates = aggregateAgg.finish().events.map((e) => {
        const failed = failedReadGroups.get(e.aggKey ?? "");
        return failed
          ? describeFailedReads(e, failed, FAILED_READ_REASON)
          : describeAggregate(e, tierOf.get(e.aggKey ?? ""));
      });
      d.groups = { detailed, coarse, catchAll };
      return {
        individual,
        aggregates,
        disclosure: {
          ...d,
          mediumOverflow: { ...d.mediumOverflow },
          failedReads: { ...d.failedReads },
          budgets: { ...b },
        },
      };
    },
  };
}

/** An aggregate's description says what it stands for; a coarse group's one example row is labelled as such. */
function describeAggregate(e: SiemEvent, tier: Group | undefined): SiemEvent {
  if (!tier) return e;
  const n = e.count ?? 1;
  // A group whose rows are all alike keeps its first row's words. For alerts: one name, one machine
  // (#4154); for findings: one type, one resource (#4210).
  const alike = tier.by === "ruleActor" ? tier.tier === "detailed" : !!tier.subject;
  // A one-row detailed group folded nothing in: it IS the original row, so no note (#2475).
  if (alike && n <= 1) return e;
  const span = e.endTimestamp && e.endTimestamp !== e.timestamp ? `, ${e.timestamp} → ${e.endTimestamp}` : "";
  const shown = tier.first?.differs ? "; the rows differ, the first one is shown" : "";
  // A row of several resources keeps no address, so it has none to explain.
  const remote =
    alike && tier.remote?.differs ? "; the remote addresses differ, this row keeps the first finding's" : "";
  const note = `[aggregated: ${n} row(s)${span} — ${tier.reason}${shown}${remote}]`;
  if (alike) return { ...e, description: `${e.description} ${note}` };
  if (tier.by !== "ruleActor") return describeMixedSubjects(e, MIXED_WORDS[tier.by], note);
  const scope =
    tier.tier === "coarse" ? `${tier.rule}${tier.ip ? ` from ${tier.ip}` : ""}` : "other operations";
  const { sourceRecordId: _drop, ...rest } = e;
  return {
    ...rest,
    description: `${scope}: ${n} ${e.severity} row(s) aggregated ${note}; example: ${e.description}`,
  };
}

const MIXED_WORDS = {
  alert: "Defender for Cloud alerts of several names or machines",
  finding: "GuardDuty findings of several types or resources",
} as const;

/**
 * A group that mixes alerts (#4154) or findings (#4210) names none of them, no machine and no address:
 * one of them would stand for the rest.
 */
function describeMixedSubjects(e: SiemEvent, words: string, note: string): SiemEvent {
  const { asset: _a, message: _m, srcIp: _i, canonical: _c, sourceRecordId: _s, ...rest } = e;
  return { ...rest, description: `${words} ${note}` };
}

/** How many distinct actions one actor's failed-read group tracks by name; past it, calls are counted. */
const FAILED_READ_ACTIONS_TRACKED = 200;
/** How many of those actions the group's description names. */
const FAILED_READ_ACTIONS_LISTED = 20;

interface FailedReadTally {
  actor: string;
  /** Calls per action, in first-seen order. */
  actions: Map<string, number>;
  /** Calls to actions past FAILED_READ_ACTIONS_TRACKED (their names are not kept). */
  untracked: number;
  add(action: string): void;
}

function createFailedReadTally(actor: string): FailedReadTally {
  const t: FailedReadTally = {
    actor,
    actions: new Map(),
    untracked: 0,
    add(action) {
      const n = t.actions.get(action);
      if (n !== undefined) t.actions.set(action, n + 1);
      else if (t.actions.size < FAILED_READ_ACTIONS_TRACKED) t.actions.set(action, 1);
      else t.untracked++;
    },
  };
  return t;
}

/**
 * A principal's folded failed reads (#2481): who, how many, across which actions, when — the actions
 * named with their counts, most-called first. Actor and action names are clipped like every rule name.
 */
function describeFailedReads(e: SiemEvent, t: FailedReadTally, reason: string): SiemEvent {
  const n = e.count ?? 1;
  // One folded call IS the original row: no note, the same rule as a one-row detailed group (#2475).
  if (n <= 1) return e;
  const span = e.endTimestamp && e.endTimestamp !== e.timestamp ? `, ${e.timestamp} → ${e.endTimestamp}` : "";
  const ranked = [...t.actions].sort((a, b) => b[1] - a[1]);
  const listed = ranked
    .slice(0, FAILED_READ_ACTIONS_LISTED)
    .map(([action, k]) => `${action} ×${k}`)
    .join(", ");
  const moreActions = ranked.length - Math.min(ranked.length, FAILED_READ_ACTIONS_LISTED);
  const more = [
    moreActions ? `+${moreActions} more action(s)` : "",
    t.untracked ? `${t.untracked} call(s) to further actions not named` : "",
  ]
    .filter(Boolean)
    .join("; ");
  const actions = `${t.untracked ? "at least " : ""}${t.actions.size} action(s)`;
  return {
    ...e,
    description:
      `${t.actor}: ${n} failed read-only call(s) across ${actions}${span} — ${listed}` +
      `${more ? ` (${more})` : ""} [aggregated: ${n} row(s) — ${reason}]`,
  };
}
