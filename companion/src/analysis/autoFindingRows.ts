// What the automatic findings (f-auto-*) read off one High/Critical row before grouping it (#4169):
// its wording, host, actor, time and dominant technique. Pure; every fact is optional on a row.

import { shortHostKey } from "./hostShortKey.js";
import { recordedName, recordedSid, type AccountName, type AccountNames } from "./recordedAccountNames.js";
import { capAtWord } from "./wordSafeCap.js";
import type { ForensicEvent } from "./stateTypes.js";

export const ISO_TIMESTAMP = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g;

// A concise finding title from an event description: first sentence, capped in length without
// cutting inside a word (capAtWord), so the redacted export never meets a half-value it cannot match.
export function shortTitle(description: string, max = 90): string {
  const firstSentence = description.split(/(?<=[.!?])\s/)[0] ?? description;
  return capAtWord(firstSentence, max);
}

// The grouping title: a per-row timestamp (THOR quotes the logged time in every row) would make
// every row its own group, so it is cut before the first sentence is taken (#1556).
export function groupTitle(description: string): string {
  return shortTitle(description.replace(ISO_TIMESTAMP, "").replace(/\s{2,}/g, " "));
}

/** The actor key every spelling of a machine's own account shares. */
const SYSTEM_ACTOR = "system";
const SYSTEM_SID = "S-1-5-18";
// The SIDs a finding may write: the forms the anonymiser masks (a domain's or a computer's user, an Entra
// user), and the two service accounts it need not. Another SID would go out unmasked.
const WRITABLE_SID = /^S-1-(?:5-(?:19|20)|(?:5-21|12-1)(?:-\d{1,10}){4})$/;

const flat = (s: string | undefined): string => (s ?? "").replace(/\s+/g, " ").trim();
/**
 * The account a row records, split from its domain: a name, else the name the case has for its SID (#4234),
 * else the SID; undefined when it has neither.
 */
function recordedActor(e: ForensicEvent, linked: AccountName | undefined): AccountName | undefined {
  const known = recordedName(e) ?? linked;
  if (known) return known;
  const sid = recordedSid(e);
  return sid ? { name: sid === SYSTEM_SID ? SYSTEM_ACTOR : sid, domain: "" } : undefined;
}

const keyOf = (name: string, host: string): string =>
  host && name.toLowerCase() === `${host}$` ? SYSTEM_ACTOR : name.toLowerCase();

/**
 * The account key of a row whose act is one account's own (#4212): the SID when the row has one, or
 * the name the case has for that SID (#4234), else the actor key. "" when no account is recorded.
 */
export function accountKeyOf(row: AutoRow): string {
  const sid = recordedSid(row.event);
  if (!sid) return row.actor;
  if (row.linked) return keyOf(row.linked.name, row.host);
  return sid === SYSTEM_SID ? SYSTEM_ACTOR : sid.toLowerCase();
}

const WORD_CHAR = /[a-z0-9]/;

/** Whether the row's own description shows `value`, as a whole and not inside a longer one. */
export function shownIn(e: ForensicEvent, value: string): boolean {
  const text = flat(e.description).toLowerCase();
  const find = value.toLowerCase();
  if (!find) return false;
  for (let i = text.indexOf(find); i >= 0; i = text.indexOf(find, i + 1)) {
    const after = text.slice(i + find.length, i + find.length + 2);
    const longer = WORD_CHAR.test(after[0] ?? "") || (after[0] === "." && WORD_CHAR.test(after[1] ?? ""));
    if (!longer && !WORD_CHAR.test(text[i - 1] ?? "")) return true;
  }
  return false;
}

/**
 * How a finding may write the row's actor. The anonymiser learns accounts from event text and knows a
 * `DOMAIN\\user` or an address-like name by its shape, so a bare name that only a structured field
 * holds would leave the case unmasked in a finding's title: it is not written. A SID follows WRITABLE_SID,
 * and stands in for its linked name when that name may not be written.
 */
export function actorLabel(row: AutoRow): string | undefined {
  if (row.actor === SYSTEM_ACTOR) return "SYSTEM";
  const actor = recordedActor(row.event, row.linked);
  if (!actor) return undefined;
  const label = writable(row.event, actor);
  return label || !row.linked || recordedName(row.event) ? label : recordedSid(row.event);
}

function writable(e: ForensicEvent, actor: AccountName): string | undefined {
  if (actor.domain && !actor.name.includes("@")) return `${actor.domain}\\${actor.name}`;
  const maskable = /^\S+@\S+\.\S+$/.test(actor.name) || WRITABLE_SID.test(actor.name);
  return maskable || shownIn(e, actor.name) ? actor.name : undefined;
}

const ZONELESS = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;

/** A row's start time in ms; NaN when unreadable. A time with no zone is read as UTC. */
export function rowTime(timestamp: string): number {
  const t = (timestamp ?? "").trim();
  return Date.parse(ZONELESS.test(t) ? `${t.replace(" ", "T")}Z` : t);
}

export interface AutoRow {
  event: ForensicEvent;
  /** Position in the timeline, so groups and lists keep the timeline's order. */
  index: number;
  title: string;
  /** Short host key; "" when the row names no host. */
  host: string;
  /** Lower-case actor key; "" when the row names no actor. */
  actor: string;
  /** The name the case records for the row's SID, when `names` was given and is certain of it. */
  linked?: AccountName;
  time: number;
}

/** `names`: the case's recordedAccountNames, so a row with a SID meets the rows that name its account. */
export function autoRow(event: ForensicEvent, index: number, names?: AccountNames): AutoRow {
  const host = shortHostKey(event.asset);
  const sid = recordedSid(event);
  const linked = sid ? names?.(host, sid) : undefined;
  return {
    event,
    index,
    title: groupTitle(event.description),
    host,
    actor: keyOf(recordedActor(event, linked)?.name ?? "", host),
    ...(linked ? { linked } : {}),
    time: rowTime(event.timestamp),
  };
}

// Techniques too wide to say two differently worded rows are one act: "ran a script" or "came in
// through the web application" fits most of an intrusion. Sub-techniques are as wide as the parent.
const BROAD_TECHNIQUES = new Set([
  "T1059",
  "T1033",
  "T1204",
  "T1078",
  "T1105",
  "T1106",
  "T1027",
  "T1190",
  "T1082",
  "T1569",
]);
const TECHNIQUE_ID = /^T\d{4}(?:\.\d{3})?$/;

/** The most frequent specific technique of the rows; ties go to a sub-technique, then the lower id. */
export function dominantTechnique(rows: readonly AutoRow[]): string | undefined {
  const counts = new Map<string, number>();
  for (const r of rows) {
    for (const id of new Set(r.event.mitreTechniques)) {
      if (!TECHNIQUE_ID.test(id) || BROAD_TECHNIQUES.has(id.split(".")[0])) continue;
      counts.set(id, (counts.get(id) ?? 0) + 1);
    }
  }
  const rank = (a: [string, number], b: [string, number]): number =>
    b[1] - a[1] || Number(b[0].includes(".")) - Number(a[0].includes(".")) || a[0].localeCompare(b[0]);
  return [...counts].sort(rank)[0]?.[0];
}
