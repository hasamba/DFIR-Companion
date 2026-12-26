import { techniqueName } from "./attackTechniqueNames.js";
import { actorLabel, shownIn, type AutoRow } from "./autoFindingRows.js";
import type { AutoGroup } from "./autoFindingEpisodes.js";
import { isHostAddress, shortHostKey } from "./hostShortKey.js";
import { AUTO_FINDING_ID_PREFIX } from "./responseSchema.js";
import { AUTO_FINDING_REASON_LEAD, RULE_REASON_MARK, isAiWrittenEvent } from "./ruleFindingReasons.js";
import type { Finding, ForensicEvent, Severity } from "./stateTypes.js";

/**
 * The title and description of an automatic finding (#4169).
 *
 * A group with one wording reads as it always did. A group of several wordings is named by what it is,
 * where, by whom and when, and lists its different actions, actors, targets and outcomes.
 *
 * Every value here is attacker-controlled text copied from a row: it is listed whole or counted,
 * never cut inside (see wordSafeCap.ts), and the exporters escape it as they do any finding text.
 *
 * A target or an address is listed only when its own row's description shows it. Grounding lowers a
 * finding that names an address or a program its cited rows do not show (findingGrounding.ts), and
 * the anonymiser learns names from event text, not from the structured fields.
 */

const MAX_ACTIONS = 12;
const MAX_VALUES = 8;
const MAX_VALUE_LENGTH = 200;

const clean = (s: string | undefined): string => (s ?? "").replace(/\s+/g, " ").trim();

/** Distinct values, first spelling kept, in the order given. */
function distinct(values: readonly (string | undefined)[]): string[] {
  const seen = new Map<string, string>();
  for (const v of values.map(clean)) if (v && !seen.has(v.toLowerCase())) seen.set(v.toLowerCase(), v);
  return [...seen.values()];
}

export function listed(values: readonly string[], max: number, separator = ", "): string {
  const shown = values.filter((v) => v.length <= MAX_VALUE_LENGTH).slice(0, max);
  const more = values.length - shown.length;
  return [...shown, ...(more > 0 ? [`${more} more`] : [])].join(separator);
}

/** `value (N events)` per distinct value, in the order given. */
function counted(values: readonly string[], unit: string): string[] {
  const counts = new Map<string, number>();
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  return [...counts].map(([v, n]) => `${v} (${n} ${unit}${n === 1 ? "" : "s"})`);
}

function minuteOf(time: number): string | undefined {
  return Number.isNaN(time) ? undefined : new Date(time).toISOString().slice(0, 16).replace("T", " ");
}

export interface Facts {
  hosts: string[];
  actors: string[];
  first?: string;
  last?: string;
}

export function factsOf(rows: readonly AutoRow[]): Facts {
  const hosts = new Map<string, string>();
  const actors = new Map<string, string>();
  let first = NaN;
  let last = NaN;
  for (const r of rows) {
    const host = clean(r.event.asset);
    if (r.host && !hosts.has(r.host) && (!isHostAddress(r.host) || shownIn(r.event, host)))
      hosts.set(r.host, host);
    const actor = r.actor && !actors.has(r.actor) ? actorLabel(r) : undefined;
    if (actor) actors.set(r.actor, actor);
    if (Number.isNaN(r.time)) continue;
    first = Number.isNaN(first) ? r.time : Math.min(first, r.time);
    last = Number.isNaN(last) ? r.time : Math.max(last, r.time);
  }
  const usable = (v: string): boolean => v.length <= MAX_VALUE_LENGTH;
  return {
    hosts: [...hosts.values()].filter(usable),
    actors: [...actors.values()].filter(usable),
    first: minuteOf(first),
    last: minuteOf(last),
  };
}

const wordingsOf = (rows: readonly AutoRow[]): Set<string> => new Set(rows.map((r) => r.title));
const eventsOf = (g: AutoGroup): ForensicEvent[] => g.rows.map((r) => r.event);

function ownTitle(g: AutoGroup, facts: Facts): string {
  if (wordingsOf(g.rows).size === 1 || !g.technique) return representative(g).title;
  const on = facts.hosts[0] ? ` on ${facts.hosts[0]}` : "";
  const by = facts.actors[0] ? ` by ${facts.actors[0]}` : "";
  const from = facts.first ? `, from ${facts.first}` : "";
  // A technique the name table does not hold reads as a bare id, so the row's own words lead instead.
  const name = techniqueName(g.technique);
  const what = name === g.technique ? `${representative(g).title.replace(/\.$/, "")} (${name})` : name;
  return `${what}${on}${by}${from}`;
}

/** Tells a second finding of the same title apart: by host, actor and start time, then by its own id. */
function distinctTitle(title: string, g: AutoGroup, facts: Facts, taken: ReadonlySet<string>): string {
  if (!taken.has(title.toLowerCase())) return title;
  const host = facts.hosts[0];
  const on = host && !title.toLowerCase().includes(host.toLowerCase()) ? ` on ${host}` : "";
  const by = facts.actors[0] ? ` by ${facts.actors[0]}` : "";
  const from = facts.first ? `, from ${facts.first}` : "";
  const longer = `${title}${on}${by}${from}`;
  return taken.has(longer.toLowerCase()) ? `${longer} (${g.findingId})` : longer;
}

/**
 * The title a prior finding keeps: one a rule wrote, never one a model wrote, which must not get the
 * rule mark (#3227). Outcomes and false-positive marks match on it. A finding that copies AI-written
 * rows carries the rule's reason without the mark, so there the unmarked lead is the proof.
 */
function keptTitle(prior: Finding | undefined, events: readonly ForensicEvent[]): string | undefined {
  const reason = prior?.confidenceReason ?? "";
  const rule =
    reason.startsWith(AUTO_FINDING_REASON_LEAD) ||
    (reason.startsWith(AUTO_FINDING_REASON_LEAD.slice(RULE_REASON_MARK.length)) &&
      events.some(isAiWrittenEvent));
  return rule ? prior?.title || undefined : undefined;
}

/** Finding id -> title. Kept titles are taken first, so a new finding never renames an old one. */
export function autoFindingTitles(
  groups: readonly AutoGroup[],
  priors: ReadonlyMap<string, Finding>,
): Map<string, string> {
  const titles = new Map<string, string>();
  const unnamed: AutoGroup[] = [];
  for (const g of groups) {
    const kept = keptTitle(priors.get(g.findingId), eventsOf(g));
    if (kept) titles.set(g.findingId, kept);
    else unnamed.push(g);
  }
  const taken = new Set([...titles.values()].map((t) => t.toLowerCase()));
  for (const g of unnamed.sort((a, b) => a.findingId.localeCompare(b.findingId))) {
    const facts = factsOf(g.rows);
    const title = distinctTitle(ownTitle(g, facts), g, facts, taken);
    titles.set(g.findingId, title);
    taken.add(title.toLowerCase());
  }
  return titles;
}

/** The row a finding quotes: the one its id names, else (that row is covered now) the lowest id. */
export function representative(g: AutoGroup): AutoRow {
  const own = g.rows.find((r) => g.findingId === `${AUTO_FINDING_ID_PREFIX}${r.event.id}`);
  return own ?? g.rows.reduce((a, b) => (b.event.id.localeCompare(a.event.id) < 0 ? b : a));
}

function unnamedActorNote(rows: readonly AutoRow[]): string {
  const unnamed = rows.filter((r) => !r.actor).length;
  return unnamed && unnamed < rows.length
    ? `actor not recorded on ${unnamed} ${unnamed === 1 ? "row" : "rows"}`
    : "";
}

function sentence(label: string, value: string): string {
  return value ? ` ${label}: ${value}.` : "";
}

export function autoFindingDescription(g: AutoGroup, severity: Severity): string {
  const { rows } = g;
  const note = unnamedActorNote(rows);
  if (wordingsOf(rows).size === 1) {
    const suffix =
      rows.length > 1
        ? ` (auto-flagged; ${rows.length} similar ${severity}-severity events grouped under this title).`
        : ` (auto-flagged from a ${severity}-severity artifact row that had no finding).`;
    return `${representative(g).event.description}${suffix}${note ? ` The ${note}.` : ""}`;
  }
  const events = eventsOf(g);
  const facts = factsOf(rows);
  const ownHosts = new Set(rows.map((r) => r.host));
  const shown = (e: ForensicEvent, value: string | undefined): string | undefined =>
    value && shownIn(e, clean(value)) ? value : undefined;
  const targets = distinct(
    events.flatMap((e) => {
      const target = e.canonical?.target?.name;
      return [
        ownHosts.has(shortHostKey(target)) ? undefined : shown(e, target),
        shown(e, e.canonical?.cloud?.resource),
      ];
    }),
  );
  const sources = distinct(events.flatMap((e) => [shown(e, e.srcIp), shown(e, e.canonical?.actor?.address)]));
  const outcomes = counted(events.map((e) => clean(e.canonical?.event.outcome)).filter(Boolean), "event");
  const actions = counted(
    rows.map((r) => `"${clean(r.title)}"`),
    "event",
  );
  const critical = events.filter((e) => e.severity === "Critical").length;
  const severities = [critical ? `${critical} Critical` : "", `${rows.length - critical} High`]
    .filter((v) => v && v !== "0 High")
    .join(", ");
  const when = facts.first ? `, ${facts.first} to ${facts.last} UTC` : "";
  const what = g.technique ? `${techniqueName(g.technique)}: ` : "";
  return (
    `${what}${rows.length} events (${severities}) with ${actions.length} different descriptions${when} ` +
    `(auto-flagged; no other finding covers them).` +
    sentence("Actions", listed(actions, MAX_ACTIONS, "; ")) +
    sentence(facts.hosts.length > 1 ? "Hosts" : "Host", listed(facts.hosts, MAX_VALUES)) +
    sentence("Actors", [listed(facts.actors, MAX_VALUES), note].filter(Boolean).join("; ")) +
    sentence("Targets", listed(targets, MAX_VALUES)) +
    sentence("Source addresses", listed(sources, MAX_VALUES)) +
    sentence("Outcomes", listed(outcomes, MAX_VALUES))
  );
}
