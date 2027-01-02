import { promptLine } from "./promptLine.js";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { isDeterministicFindingId } from "./responseSchema.js";
import type { Finding, InvestigationState } from "./stateTypes.js";
import { StateLock } from "./stateLock.js";
import { replaceStateFile } from "../storage/lenientRows.js";

// A kind of thing the client has confirmed is NOT a real threat — either because it's
// authorized/benign activity the client performed, or because a tool/rule mis-flagged it.
// The AI must exclude these from analysis entirely.
//   - "finding" : matched by the finding title/keyword; a finding a rule wrote needs its exact title
//                 (#4170), and its id too when the mark carries one (#4192)
//   - "ioc"     : matched by the exact IOC value
//   - "event"   : matched by the forensic event id — the raw event is PRESERVED in
//                 state (it's evidence) but hidden from the timeline view and
//                 excluded from synthesis input, so un-marking fully restores it.
export type FalsePositiveKind = "finding" | "ioc" | "event";

// A structured reason, so false positives can be aggregated/reported on (issue #227), not just
// read as free text. "other" requires the `note` free-text field to be non-empty.
export const FALSE_POSITIVE_REASONS = [
  "known-good-tool",
  "authorized-test",
  "detection-misfire",
  "duplicate",
  "other",
] as const;
export type FalsePositiveReason = (typeof FALSE_POSITIVE_REASONS)[number];

export interface FalsePositiveMarker {
  id: string; // natural key: `${kind}:${ref}`, plus `#${findingId}` when the mark carries one
  kind: FalsePositiveKind;
  ref: string; // IOC value | finding title/keyword | forensic event id
  // #4192: the id of the rule finding the mark was put on. Rules write one title for two acts (the same
  // host on two days, two accounts), so the title alone hid them all. Only a rule finding has a lasting
  // id; a mark on an AI finding, and a mark an older version saved, has none and matches by title.
  findingId?: string;
  reason: FalsePositiveReason;
  note: string; // free-text elaboration (required by callers when reason === "other")
  markedAt: string;
  markedBy: string; // analyst name/id; "anonymous" when not supplied
  label?: string; // optional human-readable label (e.g. an event's description) for display
  // Proactive FP-pattern propagation (investigation-guidance #15b): the normalized prevalence pattern key
  // of the anchor event, captured when an EVENT is marked false positive. After each import, new events
  // whose pattern key equals this are surfaced as a one-click bulk-mark suggestion (never auto-applied).
  // Only set for event markers; absent for finding/IOC markers and older files.
  patternFingerprint?: string;
  // #3233: set on markers an automatic sweep wrote (IOC whitelist, NSRL), never by an analyst. The
  // Handoff Brief lists the analyst's own dismissals and only counts these.
  source?: FalsePositiveSweep;
}

export type FalsePositiveSweep = "auto-whitelist" | "nsrl";
export const AUTO_WHITELIST_NOTE_PREFIX = "auto-whitelist: ";
export const NSRL_NOTE_PREFIX = "NSRL known-good ";

/**
 * True for a marker an automatic sweep wrote. Older sweep markers carry no `source`, so the exact shape
 * the sweeps have always written also counts (anonymous, known-good-tool, the generated note prefix).
 */
export function isSweepMarker(m: {
  source?: string;
  markedBy: string;
  reason: string;
  note: string;
}): boolean {
  if (m.source) return true;
  return (
    m.markedBy === "anonymous" &&
    m.reason === "known-good-tool" &&
    (m.note.startsWith(AUTO_WHITELIST_NOTE_PREFIX) || m.note.startsWith(NSRL_NOTE_PREFIX))
  );
}

export function markerId(kind: FalsePositiveKind, ref: string, findingId?: string): string {
  return `${kind}:${ref.trim().toLowerCase()}${findingId ? `#${findingId}` : ""}`;
}

// The set of forensic event ids the client confirmed false-positive (lowercased).
export function falsePositiveEventIds(markers: FalsePositiveMarker[]): Set<string> {
  return new Set(markers.filter((m) => m.kind === "event").map((m) => m.ref.trim().toLowerCase()));
}

// Drop forensic events the client confirmed false-positive, matched by event id. Pure and
// reversible: callers filter a COPY for the view/synthesis input; the raw timeline in persisted
// state is never mutated, so un-marking restores the event.
export function filterFalsePositiveEvents<T extends { id: string }>(
  events: readonly T[],
  markers: FalsePositiveMarker[],
): T[] {
  const ids = falsePositiveEventIds(markers);
  if (ids.size === 0) return [...events];
  return events.filter((e) => !ids.has(e.id.trim().toLowerCase()));
}

type FindingMark = Pick<FalsePositiveMarker, "ref" | "findingId">;

/** The finding marks with their title normalised. An empty one matches nothing, so it is dropped. */
function findingMarks(markers: readonly FalsePositiveMarker[]): FindingMark[] {
  return markers
    .filter((m) => m.kind === "finding")
    .map((m) => ({ ref: m.ref.trim().toLowerCase(), findingId: m.findingId }))
    .filter((m) => m.ref);
}

// The match, on a normalised mark and a normalised, non-empty title. A finding a rule wrote needs its
// exact title (#4170): rules write one title that contains another (the same wording, then the host,
// account and time; or WS-1 and WS-10), so a partial match hid another account's or host's finding.
// A mark that carries a finding id (#4192) needs that id on a rule finding AS WELL as the title: some
// ids are reused for a later act (f-waves, an Entra account's lead), so the id alone would hide it.
// On an AI finding such a mark needs the exact title: a rule title is long, and would contain the
// model's short one. public/js/dashboard-filters.js holds the same rule.
function markMatches(mark: FindingMark, title: string, id: string): boolean {
  const byRule = isDeterministicFindingId(id);
  if (title === mark.ref) return !mark.findingId || !byRule || mark.findingId === id;
  return !mark.findingId && !byRule && (title.includes(mark.ref) || mark.ref.includes(title));
}

/** Whether this mark hides this finding. */
export function markHidesFinding(mark: FalsePositiveMarker, finding: Pick<Finding, "id" | "title">): boolean {
  const title = finding.title.trim().toLowerCase();
  return title !== "" && findingMarks([mark]).some((m) => markMatches(m, title, finding.id));
}

// Drop findings/IOCs the client confirmed false-positive. IOCs match by exact value, findings by
// markMatches above. Forensic events are handled separately (filterFalsePositiveEvents) so the raw
// evidence is preserved rather than stripped from saved state.
export function applyFalsePositive(
  state: InvestigationState,
  markers: FalsePositiveMarker[],
): InvestigationState {
  if (markers.length === 0) return state;
  const iocRefs = new Set(markers.filter((m) => m.kind === "ioc").map((m) => m.ref.trim().toLowerCase()));
  const marks = findingMarks(markers);

  const iocs = state.iocs.filter((i) => !iocRefs.has(i.value.trim().toLowerCase()));
  const findings = state.findings.filter((f) => {
    const title = f.title.trim().toLowerCase();
    // KEEP AN UNTITLED FINDING (#457). The test below can be two-way substring, and "" is a substring
    // of every ref — so without this guard a finding with no title is dropped by whichever marker
    // happens to be first in the list, whatever that marker says.
    //
    // This is the half that mattered: `findingMarks` already drops an empty one, so an empty
    // MARKER cannot match everything, but nothing guarded the empty TITLE. And this filter does not
    // merely hide a row — it removes the finding from InvestigationState, which is what the report
    // is generated from, so the finding is erased from the exported report rather than hidden in
    // the UI. Hiding evidence is the wrong direction for this function to fail in.
    if (!title) return true;
    return !marks.some((m) => markMatches(m, title, f.id));
  });
  return { ...state, iocs, findings };
}

/** Mark id -> the host, account and time a mark on a rule finding covers (falsePositiveCover.ts). */
export type FalsePositiveCover = ReadonlyMap<string, string>;
const NO_COVER: FalsePositiveCover = new Map();

/** What a mark covers and the analyst's note, as they follow the title in a list for the AI. */
export function markDetail(m: FalsePositiveMarker, cover: FalsePositiveCover): string {
  const covers = cover.get(m.id);
  return `${covers ? ` (${covers})` : ""}${m.note ? ` — ${m.note}` : ""}`;
}

// A prompt block telling the model what to treat as benign/non-threat. Only finding/IOC markers
// are listed — false-positive EVENTS are already removed from the timeline the model is given, so
// naming their (opaque) ids here would add no signal.
export function buildFalsePositiveContext(
  markers: FalsePositiveMarker[],
  cover: FalsePositiveCover = NO_COVER,
): string {
  const relevant = markers.filter((m) => m.kind === "finding" || m.kind === "ioc");
  if (relevant.length === 0) return "";
  const lines = relevant
    .map((m) => promptLine(`- ${m.kind}: ${m.ref} [${m.reason}]${markDetail(m, cover)}`))
    .join("\n");
  return (
    "CONFIRMED NOT A REAL THREAT BY THE CLIENT (authorized activity or a detection error). Do NOT " +
    "report these as findings or IOCs, and EXCLUDE them from the attacker path, key questions, and severity:\n" +
    lines
  );
}

// Rabbit-hole detection (investigation-guidance #13): 'authorized-test' / 'known-good-tool' markers are
// not just noise to erase — a sanctioned pentest or admin tool running during the incident window is
// investigation-SHAPING context (it explains benign-looking activity AND is exactly what an attacker
// hides behind). Retain them as a one-line CONTEXT block fed to synthesis, distinct from the pure-
// exclusion block above. Returns "" when no such markers exist. Finding/IOC markers only (event markers
// are opaque ids already removed from the timeline).
export function buildAuthorizedContextBlock(
  markers: FalsePositiveMarker[],
  cover: FalsePositiveCover = NO_COVER,
): string {
  const relevant = markers.filter(
    (m) =>
      (m.reason === "authorized-test" || m.reason === "known-good-tool") &&
      (m.kind === "finding" || m.kind === "ioc"),
  );
  if (relevant.length === 0) return "";
  const lines = relevant
    .map((m) => promptLine(`- [${m.reason}] ${m.kind}: ${m.ref}${markDetail(m, cover)}`))
    .join("\n");
  return (
    "SANCTIONED ACTIVITY CONTEXT (authorized test / known-good tooling the client flagged — NOT the " +
    "incident, but it shapes it): treat matching activity as EXPECTED rather than malicious, yet REMEMBER " +
    "attackers hide inside sanctioned tooling — if real incident evidence overlaps this window or these " +
    "tools, call out the overlap explicitly instead of dismissing it:\n" +
    lines
  );
}

// One lock for false-positive.json, shared by EVERY FalsePositiveStore instance (the findings routes,
// createApp and the whitelist/NSRL sweeps each build their own) and keyed by the file's path (#1902).
// Unlocked load -> modify -> save let parallel marks/unmarks clobber each other: all answered 200 and
// the last write won. Deliberately NOT the state.json lock — a false-positive write can run inside a
// state-locked section, and sharing that lock would self-deadlock. In-process only, like StateLock.
const fileLock = new StateLock();

export interface FalsePositiveUpdate<T> {
  /** The new marker list to persist, or null to leave the file untouched. */
  next: FalsePositiveMarker[] | null;
  result: T;
}

export class FalsePositiveStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "false-positive.json");
  }

  private legacyPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), "legitimate.json");
  }

  async load(caseId: string): Promise<FalsePositiveMarker[]> {
    // Fast path without the lock: atomicWrite renames into place, so a read never sees a torn file.
    const current = await this.readCurrent(caseId);
    if (current) return current;
    // The legacy migration WRITES, so it runs under the lock — else it could overwrite an update().
    return fileLock.runExclusive(this.path(caseId), () => this.loadUnlocked(caseId));
  }

  /** Replace every marker. Prefer update() for a read-modify-write: save() alone cannot merge. */
  async save(caseId: string, markers: FalsePositiveMarker[]): Promise<void> {
    await fileLock.runExclusive(this.path(caseId), () => this.write(caseId, markers));
  }

  /**
   * Read-modify-write under the per-file lock (#1902): `fn` sees the current markers and returns the
   * list to persist (or null for no write) plus a result for the caller. Returns what is now stored.
   */
  async update<T>(
    caseId: string,
    fn: (current: FalsePositiveMarker[]) => FalsePositiveUpdate<T> | Promise<FalsePositiveUpdate<T>>,
  ): Promise<{ markers: FalsePositiveMarker[]; result: T }> {
    return fileLock.runExclusive(this.path(caseId), async () => {
      const current = await this.loadUnlocked(caseId);
      const { next, result } = await fn(current);
      if (next === null) return { markers: current, result };
      await this.write(caseId, next);
      return { markers: next, result };
    });
  }

  /** update() for the common case: `fn` maps the current markers to the list to persist. */
  async modify(
    caseId: string,
    fn: (current: FalsePositiveMarker[]) => FalsePositiveMarker[],
  ): Promise<FalsePositiveMarker[]> {
    return (await this.update(caseId, (current) => ({ next: fn(current), result: null }))).markers;
  }

  private async readCurrent(caseId: string): Promise<FalsePositiveMarker[] | null> {
    try {
      return JSON.parse(await readFile(this.path(caseId), "utf8")) as FalsePositiveMarker[];
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      return null;
    }
  }

  // Caller holds the lock.
  private async loadUnlocked(caseId: string): Promise<FalsePositiveMarker[]> {
    const current = await this.readCurrent(caseId);
    if (current) return current;
    // One-time migration: an older case may only have the pre-rename legitimate.json. Read it,
    // map each marker onto the new shape (reason defaults to "other", its old note preserved),
    // persist under the new filename, and leave the legacy file in place as a safety net.
    const migrated = await this.readLegacy(caseId);
    if (await this.legacyExists(caseId)) await this.write(caseId, migrated);
    return migrated;
  }

  /**
   * The markers as load() would return them, WITHOUT the legacy migration's write (#3233): the
   * false-positive preview must leave the case exactly as it found it.
   */
  async peek(caseId: string): Promise<FalsePositiveMarker[]> {
    return (await this.readCurrent(caseId)) ?? this.readLegacy(caseId);
  }

  private async legacyExists(caseId: string): Promise<boolean> {
    try {
      await readFile(this.legacyPath(caseId), "utf8");
      return true;
    } catch {
      return false;
    }
  }

  private async readLegacy(caseId: string): Promise<FalsePositiveMarker[]> {
    try {
      const legacyRaw = JSON.parse(await readFile(this.legacyPath(caseId), "utf8")) as Array<{
        id: string;
        kind: FalsePositiveKind;
        ref: string;
        note: string;
        markedAt: string;
        label?: string;
      }>;
      return legacyRaw.map((m) => ({
        id: m.id,
        kind: m.kind,
        ref: m.ref,
        reason: "other",
        note: m.note ?? "",
        markedAt: m.markedAt,
        markedBy: "anonymous",
        ...(m.label ? { label: m.label } : {}),
      }));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  private async write(caseId: string, markers: FalsePositiveMarker[]): Promise<void> {
    await replaceStateFile(this.path(caseId), JSON.stringify(markers, null, 2), Array.isArray);
  }
}
