import { groupIntoEpisodes, type AutoGroup } from "./autoFindingEpisodes.js";
import { ISO_TIMESTAMP } from "./autoFindingRows.js";
import { autoFindingDescription, autoFindingTitles } from "./autoFindingText.js";
import { AUTO_FINDING_REASON_LEAD, RULE_REASON_MARK, isAiWrittenEvent } from "./ruleFindingReasons.js";
import { AUTO_FINDING_ID_PREFIX } from "./responseSchema.js";
import { absorbedHighRowIds } from "./absorbedHighRows.js";
import { dismissedClusters, findDismissedCluster } from "./dismissedClusterFold.js";
import { followOf } from "./autoFindingFollow.js";
import { independentToolCount } from "./observationCount.js";
import { recordedAccountNames } from "./recordedAccountNames.js";
import type { InvestigationState, Finding, Severity, ForensicEvent } from "./stateTypes.js";

export { shortTitle } from "./autoFindingRows.js";

const HIGH_SEVERITY = new Set<Severity>(["Critical", "High"]);

// How many leading normalized path segments must match for an uncovered event to be considered
// "the same tool/corpus directory" as one a dismissed finding already cited. Chosen to reach past a
// bundled tool's own randomly-named temp-extraction directory (…\Tools\tmp<N>\chainsaw\…) while still
// requiring a real, specific shared ancestor — not just a common drive letter or vendor folder.
const DISMISSED_PATH_PREFIX_DEPTH = 6;

// Normalize a Windows/Unix path into comparable segments: lowercase, forward-slashed, and any
// segment that is a mix of letters + digits with at least one digit (tmp2370838011, tmp481774682,
// {a-guid-like-run-id}) collapsed to a stable placeholder — so the SAME bundled tool re-extracted
// into a fresh randomly-named temp directory on a later import still prefix-matches.
function normalizedPathSegments(path: string): string[] {
  return path
    .toLowerCase()
    .replace(/\\/g, "/")
    .split("/")
    .filter(Boolean)
    .map((seg) => (/\d/.test(seg) ? seg.replace(/\d+/g, "#") : seg));
}

// True when `path` shares at least DISMISSED_PATH_PREFIX_DEPTH leading normalized segments with
// `dismissedPath` — i.e. both files sit under the same specific tool/corpus directory (e.g.
// Velociraptor's bundled chainsaw test corpus) even though the leaf filenames differ.
function sharesDismissedDirectory(path: string, dismissedPath: string): boolean {
  const a = normalizedPathSegments(path);
  const b = normalizedPathSegments(dismissedPath);
  const depth = Math.min(DISMISSED_PATH_PREFIX_DEPTH, a.length, b.length);
  if (depth < DISMISSED_PATH_PREFIX_DEPTH) return false;
  for (let i = 0; i < depth; i++) if (a[i] !== b[i]) return false;
  return true;
}

// A dismissal must already have demonstrated the DIRECTORY is noise — not just one file in it —
// before it can suppress backfill for a sibling file it never looked at. Requiring this many DISTINCT
// cited paths rules out a single-event (or single-file-hit-many-times) dismissal acting as a
// directory-wide allowlist: dismissing "this one file is a false positive" must not silently cover an
// unrelated, genuinely malicious file planted in the same product/cache tree later. f7-shaped
// corpus dismissals (INC-2026-018: ~140 cited events across dozens of distinct chainsaw rule files)
// clear this bar by a wide margin; a one-off dismissal never does.
const MIN_DISMISSED_CORPUS_FILES = 3;

// Every distinct file path cited by an already-DISMISSED finding that has itself cited at least
// MIN_DISMISSED_CORPUS_FILES distinct paths (via relatedEventIds) — i.e. an established corpus-level
// dismissal, not a one-off. A fresh backfill candidate under the same directory as one of those paths
// is recognized as the same already-explained noise instead of raising a brand-new "open,
// undetermined" High finding for it (INC-2026-018: finding f7 dismissed a whole wave of THOR/YARA hits
// on Velociraptor's own bundled chainsaw test corpus, but 17 further events under that exact directory
// — never individually cited by f7 — were still backfilled as separate open High findings).
function dismissedEventPaths(state: InvestigationState): { path: string; findingId: string }[] {
  const eventById = new Map(state.forensicTimeline.map((e) => [e.id, e] as const));
  const out: { path: string; findingId: string }[] = [];
  for (const f of state.findings) {
    if (f.status !== "dismissed") continue;
    const paths = new Set<string>();
    for (const eid of f.relatedEventIds ?? []) {
      const path = eventById.get(eid)?.path;
      if (path) paths.add(path);
    }
    if (paths.size < MIN_DISMISSED_CORPUS_FILES) continue; // one-off dismissal — not a corpus allowlist
    for (const path of paths) out.push({ path, findingId: f.id });
  }
  return out;
}

// The dismissed finding (if any) that already explains `event`'s directory, so a backfill candidate
// under it can be folded in rather than raised as new open noise.
function findDismissingFinding(
  event: Pick<ForensicEvent, "path">,
  dismissed: { path: string; findingId: string }[],
): string | undefined {
  if (!event.path) return undefined;
  for (const d of dismissed) {
    if (sharesDismissedDirectory(event.path, d.path)) return d.findingId;
  }
  return undefined;
}

// ── Twins of an event a finding already cites (#1556) ──────────────────────────────────────────
//
// Coverage used to be exact event-id only. Two real shapes slipped through it and each minted an
// f-auto-* finding that repeated a fact the model had already reported:
//   - Chainsaw fires two Sigma rules on ONE process (Renamed AdFind + PUA AdFind). The model cites
//     one row; the sibling row is the same command, but counted as uncovered.
//   - THOR LogScan repeats a logged command line at SCAN time. Nothing tied the repeat to the
//     original Sysmon row a finding cites.
// So an uncovered event whose command line (or, when it has none, image + moment) matches an event
// a non-auto finding cites is linked onto THAT finding instead. Same host only, never onto a
// dismissed finding, and only a link is added — no event or finding changes severity.

// Shorter normalized command lines match too much by suffix (`/c`, `-enc x`) to prove a twin.
const MIN_COMMAND_KEY_LENGTH = 16;
// Chainsaw and THOR stamp the same logged record a few milliseconds apart (…35.254 vs …35.258).
const TWIN_MOMENT_TOLERANCE_MS = 1000;
const HOST_SUFFIX = /\s+@\s+\S+\s*$/;

type Twin = Pick<ForensicEvent, "description" | "commandLine" | "path" | "timestamp" | "asset">;

// The command line a row carries: Chainsaw's `CommandLine=` field, THOR's `lowfi: image(cmd)`, or the
// structured field an importer set.
function rawCommandLine(e: Twin): string | undefined {
  const text = e.description.replace(HOST_SUFFIX, "");
  const chainsaw = /(?<!Parent)CommandLine=(.+?)(?: - ParentImage=|$)/.exec(text);
  if (chainsaw) return chainsaw[1];
  const lowfi = /lowfi: [^(]*\((.*)\)/.exec(text);
  return lowfi ? lowfi[1] : e.commandLine;
}

// Comparable form: no Chainsaw `…` head, no executable path, no double quotes (THOR drops them),
// single spaces, lowercase.
function commandKey(e: Twin): string | undefined {
  const raw = rawCommandLine(e);
  if (!raw) return undefined;
  const key = raw
    .trim()
    .replace(/^…\s*/, "")
    .replace(/^"[^"]*"\s*|^\S+\.exe(?=\s|$)\s*/i, "")
    .replace(/"/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  return key.length >= MIN_COMMAND_KEY_LENGTH ? key : undefined;
}

// Chainsaw cuts the HEAD of a long command line, so the shorter key only has to end the longer one.
function sameCommand(a: string, b: string): boolean {
  return a.endsWith(b) || b.endsWith(a);
}

function imageOf(e: Twin): string | undefined {
  const image =
    /(?<!Parent)Image=(.+?)(?: - |$)/.exec(e.description.replace(HOST_SUFFIX, ""))?.[1] ??
    /lowfi: ([^(]+)\(/.exec(e.description)?.[1] ??
    e.path;
  return image?.trim().toLowerCase() || undefined;
}

// When the record happened: the logged time a scanner quotes in its text (THOR), else the row's own.
// A quoted time with no zone is the log's UTC.
function momentOf(e: Twin): number {
  const quoted = e.description.match(ISO_TIMESTAMP)?.[0];
  const iso = quoted && !/(?:Z|[+-]\d{2}:?\d{2})$/.test(quoted) ? `${quoted}Z` : (quoted ?? e.timestamp);
  return Date.parse(iso);
}

/** What the twin check reads from one row, each part worked out once and only when asked for. */
interface TwinFacts {
  host: string;
  command: () => string | undefined;
  image: () => string | undefined;
  moment: () => number;
}

function once<T>(work: () => T): () => T {
  let kept: { value: T } | undefined;
  return () => (kept ??= { value: work() }).value;
}

const twinFacts = (e: Twin): TwinFacts => ({
  host: (e.asset ?? "").trim().toLowerCase(),
  command: once(() => commandKey(e)),
  image: once(() => imageOf(e)),
  moment: once(() => momentOf(e)),
});

function isTwin(event: TwinFacts, cited: TwinFacts): boolean {
  if (event.host !== cited.host) return false;
  const a = event.command();
  const b = cited.command();
  if (a && b) return sameCommand(a, b);
  const image = event.image();
  if (!image || image !== cited.image()) return false;
  const gap = Math.abs(event.moment() - cited.moment());
  return Number.isFinite(gap) && gap <= TWIN_MOMENT_TOLERANCE_MS;
}

// Every event a live (not dismissed) non-auto finding cites, with the finding that cites it — from
// both directions of the link, as the synthesis merge reads them.
function citedEvents(state: InvestigationState): { event: ForensicEvent; findingId: string }[] {
  const live = new Set(
    state.findings
      .filter((f) => f.status !== "dismissed" && !f.id.startsWith(AUTO_FINDING_ID_PREFIX))
      .map((f) => f.id),
  );
  if (live.size === 0) return [];
  const eventById = new Map(state.forensicTimeline.map((e) => [e.id, e] as const));
  const out: { event: ForensicEvent; findingId: string }[] = [];
  for (const e of state.forensicTimeline) {
    for (const fid of e.relatedFindingIds) if (live.has(fid)) out.push({ event: e, findingId: fid });
  }
  for (const f of state.findings) {
    if (!live.has(f.id)) continue;
    for (const eid of f.relatedEventIds ?? []) {
      const event = eventById.get(eid);
      if (event) out.push({ event, findingId: f.id });
    }
  }
  return out;
}

/** A cited row with its facts, which every uncovered event is compared with. */
interface CitedRow {
  id: string;
  findingId: string;
  facts: TwinFacts;
}

function findTwinFinding(event: ForensicEvent, cited: readonly CitedRow[]): string | undefined {
  const facts = twinFacts(event);
  return cited.find((c) => c.id !== event.id && isTwin(facts, c.facts))?.findingId;
}

// Deterministic safety net for the heuristic "a Critical/High artifact row is almost
// always a finding". After synthesis, any eligible (in-scope, non-legitimate)
// Critical/High forensic event that synthesis left WITHOUT a linked finding gets an
// auto-generated finding, so a high-severity detection can never be silently missed.
//
// Events are GROUPED into episodes before creating findings (autoFindingEpisodes.ts, #4169): same
// host, same actor, close in time, and the same wording or the same specific technique. One attacker
// action that leaves nine differently worded rows is ONE finding + ONE playbook task, and the same
// action by another actor, on another host or hours later is its own.
//
// An event is NOT backfilled into a new open finding if it sits in the same directory as a file an
// already-DISMISSED finding cited — it's linked onto that finding instead (INC-2026-018: a finding
// explaining a bundled test-tool's own false-positive corpus by directory shouldn't leave a dozen more
// events from that same directory to resurface as separate, un-triaged open High findings).
//
// Nor when it is a child of a parent process a dismissed finding already explains as one cluster —
// same host, same ParentProcessGuid (or parent image + arguments); never a Critical row (#2092).
//
// Nor is it backfilled when it is the TWIN of an event a live non-auto finding cites — same host,
// same command line (or same image at the same moment). It is linked onto that finding (#1556).
//
// An f-auto-* id the analyst dismissed BEFORE this synthesis (`priorAutoFindings`) that the model did
// not re-issue is re-minted with that dismissal, not as open — synthesis replaces conclusions, so
// without this the next run brought every dismissed auto finding back (#2092). A re-issued id is
// already in `state` and the model's version stands.
//
// Pure: returns a new state (never mutates). Idempotent — a new finding's id is derived from the
// lex-first event id in its group, and a row a prior auto finding holds stays in it, so re-running
// over the same events, or over more events, keeps every id.
export function backfillHighSeverityFindings(
  state: InvestigationState,
  eligibleIds: ReadonlySet<string>,
  timestamp: string,
  priorAutoFindings: ReadonlyMap<string, Finding> = new Map(),
  markedIds: ReadonlySet<string> = new Set(), // prior auto findings marked false positive (#4169)
): InvestigationState {
  const { eligible, foldOnto } = partitionUncovered(state, eligibleIds);
  if (eligible.length === 0 && foldOnto.size === 0) return state;

  // The model may echo a finding a PREVIOUS backfill minted — retitled, re-graded — without citing
  // its events, so they read as uncovered again. Minting the same id a second time put two rows
  // with one id in the case (#1556); the events are linked onto the finding already there instead.
  const existingIds = new Set(state.findings.map((f) => f.id));
  const newFindings: Finding[] = [];
  const linkByEvent = new Map(foldOnto);
  const eventById = new Map(state.forensicTimeline.map((e) => [e.id, e] as const));
  const groups = groupIntoEpisodes(
    eligible,
    { findings: priorAutoFindings, markedIds },
    (id) => eventById.get(id),
    recordedAccountNames(state.forensicTimeline), // a SID and its name are one actor (#4234)
  );
  const titles = autoFindingTitles(groups, priorAutoFindings);
  for (const group of groups) {
    const { findingId } = group;
    if (!existingIds.has(findingId))
      newFindings.push(
        carryDismissal(buildFinding(group, titles.get(findingId)!, timestamp), priorAutoFindings),
      );
    for (const r of group.rows) linkByEvent.set(r.event.id, findingId);
  }

  return {
    ...state,
    findings: newFindings.length > 0 ? [...state.findings, ...newFindings] : state.findings,
    forensicTimeline: state.forensicTimeline.map((e) =>
      linkByEvent.has(e.id)
        ? { ...e, relatedFindingIds: [...e.relatedFindingIds, linkByEvent.get(e.id)!] }
        : e,
    ),
  };
}

// An f-auto-* finding's tags ARE the union of its cited events' tags (buildFinding below). Synthesis
// rebuilds findings from the model's delta, and the model may echo an f-auto id with other tags —
// the backfill then sees the id already present and does not rebuild it, so the model's tags won
// (#1684: T1021.002 + T1570 became T1105 + T1059.001 with no new evidence). This re-derives them
// from the events linked in either direction. A finding whose events carry no tags keeps what it
// has: there is nothing to derive from. Model findings are left alone. Pure.
export function rederiveAutoFindingTechniques(state: InvestigationState): InvestigationState {
  const eventById = new Map(state.forensicTimeline.map((e) => [e.id, e] as const));
  const derived = new Map<string, Set<string>>();
  const add = (findingId: string, e: ForensicEvent | undefined): void => {
    if (!e || !findingId.startsWith(AUTO_FINDING_ID_PREFIX)) return;
    const set = derived.get(findingId) ?? new Set<string>();
    for (const t of e.mitreTechniques) set.add(t);
    derived.set(findingId, set);
  };
  for (const e of state.forensicTimeline) for (const fid of e.relatedFindingIds) add(fid, e);
  for (const f of state.findings) for (const eid of f.relatedEventIds ?? []) add(f.id, eventById.get(eid));

  let changed = false;
  const findings = state.findings.map((f) => {
    const tags = derived.get(f.id);
    if (!tags?.size) return f;
    const next = [...tags];
    const same = next.length === f.mitreTechniques.length && next.every((t) => f.mitreTechniques.includes(t));
    if (same) return f;
    changed = true;
    return { ...f, mitreTechniques: next };
  });
  return changed ? { ...state, findings } : state;
}

// Uncovered eligible High/Critical events, split into the ones that need a new finding and the ones
// an existing finding already explains (event id -> that finding's id): a dismissed corpus-level
// finding over the same directory or the same parent process (#2092), or a live finding citing the event's twin (#1556). A cited row
// the citing finding absorbed without naming it (#1943) still counts as uncovered.
function partitionUncovered(
  state: InvestigationState,
  eligibleIds: ReadonlySet<string>,
): { eligible: ForensicEvent[]; foldOnto: Map<string, string> } {
  const dismissed = dismissedEventPaths(state);
  const clusters = dismissedClusters(state);
  const cited: CitedRow[] = citedEvents(state).map(({ event, findingId }) => ({
    id: event.id,
    findingId,
    facts: twinFacts(event),
  }));
  const absorbed = absorbedHighRowIds(state);
  const eligible: ForensicEvent[] = [];
  const foldOnto = new Map<string, string>();
  for (const e of state.forensicTimeline) {
    if (!HIGH_SEVERITY.has(e.severity)) continue;
    if (!eligibleIds.has(e.id)) continue;
    if (e.relatedFindingIds.length > 0 && !absorbed.has(e.id)) continue;
    const explainedBy =
      (dismissed.length > 0 ? findDismissingFinding(e, dismissed) : undefined) ??
      findDismissedCluster(e, clusters) ??
      (cited.length > 0 ? findTwinFinding(e, cited) : undefined);
    if (explainedBy && e.relatedFindingIds.includes(explainedBy)) continue;
    if (explainedBy) foldOnto.set(e.id, explainedBy);
    else eligible.push(e);
  }
  return { eligible, foldOnto };
}

// A re-minted auto finding keeps the analyst's earlier dismissal (#2092).
// A Watson dismissal is not carried here: its verdict is applied again at the save (#2682). Nor is
// one that only followed an AI finding (#3826): the follow pass decides it again at the save.
function carryDismissal(built: Finding, prior: ReadonlyMap<string, Finding>): Finding {
  const p = prior.get(built.id);
  const r = p?.watsonReview;
  const review = r && !r.newEventIds && !r.autoHeld ? r : undefined;
  const followed = p ? followOf(p) : undefined;
  const status = review ? review.fromStatus : followed ? followed.fromStatus : p?.status;
  return status === "dismissed" ? { ...built, status: "dismissed" } : built;
}

function buildFinding(group: AutoGroup, title: string, timestamp: string): Finding {
  const events = group.rows.map((r) => r.event);
  const severity: Severity = events.some((e) => e.severity === "Critical") ? "Critical" : "High";
  const firstSeen =
    events
      .map((e) => e.timestamp)
      .filter(Boolean)
      .sort()[0] || timestamp;
  // Two logs of one change, or two parsers of one record, are one observation (#3203, #4166).
  const sourceCount = independentToolCount(events).independent;
  const reason =
    sourceCount > 1
      ? `${AUTO_FINDING_REASON_LEAD} ${severity} event corroborated by ${sourceCount} distinct tools.`
      : `${AUTO_FINDING_REASON_LEAD} ${severity} event — a graded artifact row is treated as a confirmed finding.`;
  // #3227: the title and description copy the event's text. When an AI wrote that text (a screenshot
  // read or the MCP agent), the rule did not write the finding's prose, so it carries no rule mark.
  const confidenceReason = events.some(isAiWrittenEvent) ? reason.slice(RULE_REASON_MARK.length) : reason;
  return {
    id: group.findingId,
    severity,
    confidence: 100,
    confidenceReason,
    title,
    description: autoFindingDescription(group, severity),
    relatedIocs: [],
    mitreTechniques: [...new Set(events.flatMap((e) => e.mitreTechniques))],
    sourceScreenshots: [...new Set(events.flatMap((e) => e.sourceScreenshots))],
    firstSeen,
    lastUpdated: timestamp,
    status: "open",
  };
}
