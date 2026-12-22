// An address the analyst labelled `attacker` raises its Low and Medium rows to High (#4029).
//
// The raise is a LAYER over the row's own grade, not a new grade: `attackerRaise` + one derived note +
// severity High. withoutAttackerRaise gives the own row back exactly, so removing the label restores
// what the row would have been without it, whatever happened in between. That only holds while every
// step that grades, folds or compares a stored row works on the OWN row, so:
//   - rewriteRows (forensicRowRewrite.ts) lifts and re-applies the layer around every row write;
//   - the three merges lift it when they copy the timeline and re-apply it to the survivors;
//   - the super-timeline store never keeps it (superTimelineStore.ts);
//   - a whole-timeline writer wraps its work in onOwnGrades.
// The case-wide sync (attackerAddressSync.ts) decides from the labels; everything here is pure.

import { isIP } from "node:net";
import { BUILD_TIME_MARKER } from "./buildTimeMerge.js";
import { isCoverageNote } from "./coverageEventTime.js";
import { appendLayerNote, removeLayerNote } from "./derivedNote.js";
import type { AttackerRaise, AttackerRaiseBasis } from "./eventRevisionTypes.js";
import { isManualId } from "./manualId.js";
import type { ForensicEvent, Severity } from "./stateTypes.js";

/** The registered note name (derivedNote.ts). */
export const ATTACKER_ADDRESS_MARKER = "[attacker address:";
const LAB_SETUP_NOTE = "[lab-setup:"; // labSetupTransfer.ts LAB_SETUP_MARKER; not imported (it reads findings)
const RAISED: Severity = "High";
const ANY_LAYER_NOTE = / ?\[attacker address: [^[\]]*\]/g;

/** Values of canonical.event.action / outcome that say a network connection was refused. */
const REFUSED: ReadonlySet<string> = new Set(
  (
    "deny denied drop dropped reject rejected refused block blocked " + "reset-both reset-client reset-server"
  ).split(" "),
);

// The order the reason is chosen in when several labelled addresses match one row.
const BASIS_ORDER: readonly AttackerRaiseBasis[] = ["observed", "destination", "unconfirmed", "claimed"];

/** An address as labels and rows are compared: trimmed, lower-cased, IPv4-mapped prefix off; "" if not an IP. */
export function normalizeAddress(value: string | undefined): string {
  if (!value) return "";
  const v = value.trim().toLowerCase();
  const bare = v.startsWith("::ffff:") && isIP(v.slice(7)) === 4 ? v.slice(7) : v;
  return isIP(bare) ? bare : "";
}

/** The label map (iocAttribution.ts), by the fields read here. */
export type AttackerLabels = Readonly<Record<string, { readonly value: string; readonly label: string }>>;

/** The addresses labelled `attacker`. A label on anything that is not one IP address matches no row. */
export function attackerAddresses(map: AttackerLabels): ReadonlySet<string> {
  const out = new Set<string>();
  for (const e of Object.values(map)) {
    const address = e.label === "attacker" ? normalizeAddress(e.value) : "";
    if (address) out.add(address);
  }
  return out;
}

interface AddressMatch {
  address: string;
  basis: AttackerRaiseBasis;
}

/** Every structured address of the row and how it is there. Description text is never read. */
function rowAddresses(e: ForensicEvent): AddressMatch[] {
  const net = e.canonical?.network;
  const observed = net?.source?.provenance === "edge-observed" ? normalizeAddress(net.source.address) : "";
  const out: AddressMatch[] = [];
  const add = (value: string | undefined, basis: AttackerRaiseBasis): void => {
    const address = normalizeAddress(value);
    if (address)
      out.push({ address, basis: basis === "unconfirmed" && address === observed ? "observed" : basis });
  };
  add(net?.source?.address, "unconfirmed");
  add(e.srcIp, "unconfirmed");
  add(e.canonical?.entraAppSignIn?.ip, "unconfirmed");
  add(net?.destination?.address, "destination");
  add(e.dstIp, "destination");
  for (const a of e.canonical?.labelAddresses ?? [])
    add(a.address, a.role === "source" ? "unconfirmed" : a.role);
  return out;
}

const refusedNetwork = (e: ForensicEvent): boolean => {
  const ev = e.canonical?.event;
  if (ev?.category !== "network") return false;
  return [ev.action, ev.outcome].some((v) => !!v && REFUSED.has(v.trim().toLowerCase()));
};

const isSource = (m: AddressMatch): boolean => m.basis === "observed" || m.basis === "unconfirmed";

/** The match the reason names, "refused" for an inbound connection the network refused, or null. */
export function matchAttackerAddress(
  e: ForensicEvent,
  addresses: ReadonlySet<string>,
): AddressMatch | "refused" | null {
  if (!addresses.size) return null;
  const hits = rowAddresses(e).filter((m) => addresses.has(m.address));
  if (!hits.length) return null;
  // Refused at the edge: scans of a public address must not fill the timeline with High rows.
  const counted = refusedNetwork(e) ? hits.filter((m) => !isSource(m)) : hits;
  if (!counted.length) return "refused";
  return counted.reduce((a, b) => {
    const d = BASIS_ORDER.indexOf(a.basis) - BASIS_ORDER.indexOf(b.basis);
    return d < 0 || (d === 0 && a.address <= b.address) ? a : b;
  });
}

/** An own row the raise may act on: graded Low or Medium, and not graded by hand, by a cap or by nature. */
export function canRaise(own: ForensicEvent): boolean {
  if (own.severity !== "Low" && own.severity !== "Medium") return false;
  if (isManualId(own.id) || isCoverageNote(own)) return false;
  // A build-time or lab-setup cap says why the row is low; a label does not overrule that.
  if (own.buildTime || (own as { labSetup?: unknown }).labSetup) return false;
  return !own.description.includes(BUILD_TIME_MARKER) && !own.description.includes(LAB_SETUP_NOTE);
}

function reasonOf(r: AttackerRaise): string {
  const by = "labelled attacker by the analyst";
  const head = `raised from ${r.from}:`;
  if (r.basis === "destination") return `${head} to ${r.address}, ${by}`;
  if (r.basis === "claimed") return `${head} claimed source ${r.address}, ${by}`;
  const text = `${head} from ${r.address}, ${by}`;
  return r.basis === "observed" ? text : `${text}; the log does not confirm who sent this address`;
}

/** The row with its own grade and text; the same object when it carries no raise. */
export function withoutAttackerRaise<E extends ForensicEvent>(e: E): E {
  if (!e.attackerRaise) return e;
  const { attackerRaise: raise, ...rest } = e;
  const exact = removeLayerNote(e.description, ATTACKER_ADDRESS_MARKER, reasonOf(raise));
  return {
    ...rest,
    // Not the grade the layer gives: a writer that bypassed the layer set it, so it is the row's own.
    severity: e.severity === RAISED ? raise.from : e.severity,
    // A text rewritten under the layer may no longer hold the exact note; then any copy goes.
    description: exact === e.description ? stripAttackerNotes(exact) : exact,
  } as unknown as E;
}

/** `text` without any attacker-address note: for text a model or agent wrote back (attackerRaiseMerge.ts). */
export function stripAttackerNotes(text: string): string {
  return text.includes(ATTACKER_ADDRESS_MARKER) ? text.replace(ANY_LAYER_NOTE, "") : text;
}

/** The OWN row raised for its labelled address; the same object when the raise does not apply. */
export function withAttackerRaise<E extends ForensicEvent>(own: E, addresses: ReadonlySet<string>): E {
  if (!addresses.size || !canRaise(own)) return own;
  const match = matchAttackerAddress(own, addresses);
  if (!match || match === "refused") return own;
  const attackerRaise: AttackerRaise = { from: own.severity, ...match };
  return {
    ...own,
    severity: RAISED,
    description: appendLayerNote(own.description, ATTACKER_ADDRESS_MARKER, reasonOf(attackerRaise)),
    attackerRaise,
  };
}

const sameLayer = (a: ForensicEvent, b: ForensicEvent): boolean =>
  a.severity === b.severity &&
  a.description === b.description &&
  a.attackerRaise?.address === b.attackerRaise?.address &&
  a.attackerRaise?.basis === b.attackerRaise?.basis &&
  a.attackerRaise?.from === b.attackerRaise?.from;

/** The stored row as the labels want it; the same object when it already reads so. */
export function reconcileRaise<E extends ForensicEvent>(stored: E, addresses: ReadonlySet<string>): E {
  const next = withAttackerRaise(withoutAttackerRaise(stored), addresses);
  return sameLayer(stored, next) ? stored : next;
}

/** The new row `fn` makes of the own row, with the raise the stored row carried laid back on it. */
export function onOwnGrade(stored: ForensicEvent, fn: (own: ForensicEvent) => ForensicEvent): ForensicEvent {
  const own = withoutAttackerRaise(stored);
  const next = fn(own);
  if (own === stored) return next;
  return next === own ? stored : withAttackerRaise(next, new Set([stored.attackerRaise!.address]));
}

/** The addresses each lifted row was raised for, by event id. */
export type RaiseMarks = ReadonlyMap<string, ReadonlySet<string>>;

/** The rows with their own grades, and what to lay back on them. Unraised rows are the same objects. */
export function liftRaises(events: readonly ForensicEvent[]): { events: ForensicEvent[]; marks: RaiseMarks } {
  const marks = new Map<string, Set<string>>();
  const own = events.map((e) => {
    if (!e.attackerRaise) return e;
    const seen = marks.get(e.id) ?? new Set<string>();
    marks.set(e.id, seen.add(e.attackerRaise.address));
    return withoutAttackerRaise(e);
  });
  return { events: own, marks };
}

/**
 * Lay the lifted raises back on. A row that absorbed others takes their addresses too, but is raised
 * only for one it still names in its own fields. A row never raised before is left to the sync.
 */
export function relayRaises(
  events: readonly ForensicEvent[],
  marks: RaiseMarks,
  absorbedInto: ReadonlyMap<string, string> = new Map(),
): ForensicEvent[] {
  if (!marks.size) return events as ForensicEvent[];
  const wanted = new Map<string, Set<string>>([...marks].map(([id, a]) => [id, new Set(a)]));
  for (const [from, to] of absorbedInto) {
    const theirs = marks.get(from);
    if (theirs) wanted.set(to, new Set([...(wanted.get(to) ?? []), ...theirs]));
  }
  return events.map((e) => {
    const addresses = wanted.get(e.id);
    return addresses ? withAttackerRaise(e, addresses) : e;
  });
}

/** Run a whole-timeline step on own grades and lay the raises back on its result. */
export function onOwnGrades(
  events: readonly ForensicEvent[],
  step: (own: ForensicEvent[]) => ForensicEvent[],
): ForensicEvent[] {
  const lifted = liftRaises(events);
  return relayRaises(step(lifted.events), lifted.marks);
}
