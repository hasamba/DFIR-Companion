// Deterministic cross-source correlation: the same real-world artifact is often
// reported by more than one tool (e.g. a Velociraptor alert AND a THOR alert about the
// same downloaded file). Without correlation each tool produces its own timeline event
// and (via synthesis/backfill) its own finding — duplicating the same fact. This pass
// groups events that describe the SAME artifact and merges them into one canonical
// event that carries every tool as a source (corroboration raises confidence).
//
// Matching (per the chosen policy): two events correlate if they share a file HASH
// (sha256/md5 — exact), OR the same normalized file PATH with event timestamps within a
// small window (default ±2s; tools often differ by sub-second). Hashes are read from the
// structured fields first, then extracted from the description text as a fallback so a
// hash-bearing AI-extracted event still matches a structured THOR event. A dated event and an
// undated one never merge on either (#957): the survivor would carry a time the undated evidence
// never had.

import { foldGroup } from "./aiRows.js";
import {
  SEVERITY_RANK,
  worstSeverity,
  type ForensicEvent,
  type Severity,
  type TlpMarking,
} from "./stateTypes.js";
import { combineMarkings } from "./tlp.js";
import { trustForSources, type SourceTrustMap } from "./sourceTrust.js";
import { computeChainSignature, executionIdentity, legacyChainSignature } from "./chainSignature.js";
import { isHostAddress, shortHostKey } from "./hostShortKey.js";
import { DSU, networkPeerFacts, startPidFact, unionEligible, type UnionFacts } from "./correlateUnion.js";
import { mergedPathVolumes, rowPathFacts, shownPath } from "./correlatePath.js";
import { isLabProduced } from "./labIntel.js";
import { mergeGroupCanonical } from "./canonicalMerge.js";
import { DERIVED_NOTE_NAMES } from "./derivedNote.js";
import { mergeDerivedNotes } from "./buildTimeMerge.js";
import { collectorMergeView, splitCollectorHold } from "./collectorMerge.js";
import { gradeMarkUnion, partlyReadArtifactOf, promotionMarks, timeBasisOf } from "./promotionMerge.js";
import { scannedText } from "./correlateSpans.js";
import { realSources, recordKey, timeClusters, unionRecordCluster } from "./correlateRecordClusters.js";
import { mergedLineage, unionHiddenReadings } from "./correlateLineage.js";
import { logGroupFacts } from "./logLedgerGroup.js";
import { isDefenderLaunch, isOwnDefenderLaunch } from "./defenderLaunch.js";
import { compareTimes, earliestTime, latestTime } from "./timeOrder.js";
import {
  hostScopedGroups,
  machineFact,
  mostSpecificAsset,
  shortHost,
  splitByFullHost,
} from "./correlateHost.js";

export interface CorrelateOptions {
  windowSeconds?: number; // path+time match tolerance (default 2)
  pidWindowSeconds?: number; // host+pid (process-creation) match tolerance (default 120)
  cmdlineWindowSeconds?: number; // host+command-line (process-creation) match tolerance (default 60, #68)
  // Per-source trust weights (#66): when a group merges events from several tools, the canonical
  // description is taken from the highest-TRUST contributor (tie-broken by the old length rule), so a
  // noisy raw-artifact row never wins the shown text over a CrowdStrike/THOR detection of the same fact.
  sourceTrust?: SourceTrustMap;
  // The time each event is COMPARED at, for the windowed steps below. Defaults to its recorded
  // timestamp. Clock-skew alignment (#228) passes skew-corrected times here so a host running seven
  // minutes fast still correlates against the rest of the fleet — without touching the events
  // themselves, so what gets merged and persisted still carries the recorded time.
  epochOf?: (e: ForensicEvent) => number | undefined;
  // Let the hash and path steps group an artifact ACROSS hosts (default false — see hostScopedGroups).
  // Only clock-skew detection (#228) wants this: its anchors are, by definition, one artifact stamped
  // by two different machines' clocks. Merging must never use it, or the lateral movement between
  // those machines is collapsed into a single event (#345).
  crossHostArtifacts?: boolean;
  // Lowercased bare names the analyst dismissed as a different machine from an FQDN of that name
  // (Duplicate Hosts, #3248): such a bare row never joins an FQDN row. Ignored with crossHostArtifacts.
  distinctBareHosts?: ReadonlySet<string>;
}

const SHA256_RE = /\b[a-f0-9]{64}\b/i;
const MD5_RE = /\b[a-f0-9]{32}\b/i;
// Windows ("C:\…") or UNC ("\\host\…") or Unix ("/usr/…") paths. The Unix branch carries a
// negative lookbehind so it does NOT match a URL path (e.g. the "https://go.microsoft.com/fwlink"
// in a Windows Defender message): a "/seg/seg" preceded by a word char, "/", or ":" is part of a
// URL/host, not a filesystem path — matching it falsely correlated unrelated detections that merely
// shared a vendor URL in their text. (#102)
const PATH_RE = /(?:[A-Za-z]:\\|\\\\)[^\s"'|<>]+|(?<![\w/:])\/(?:[\w.\-]+\/)+[\w.\-]+/;

export function eventHashes(e: ForensicEvent): string[] {
  const out = new Set<string>();
  if (e.sha256) out.add(e.sha256.toLowerCase());
  if (e.md5) out.add(e.md5.toLowerCase());
  // Fallback: pull a hash out of the description (e.g. an AI-extracted Velociraptor row).
  const text = scannedText(e.description);
  const s256 = SHA256_RE.exec(text);
  if (s256) out.add(s256[0].toLowerCase());
  // Only treat a bare 32-hex as MD5 if no sha256 present in the text (avoid matching part of a sha).
  if (!s256) {
    const m = MD5_RE.exec(text);
    if (m) out.add(m[0].toLowerCase());
  }
  return [...out];
}

// A normalized file path for correlation, plus whether it came from a STRUCTURED field (`e.path`)
// or was scraped from the description. Free-text paths are weak — a process executable (e.g.
// powershell.exe) or a vendor URL recurs across unrelated detections — so they correlate ONLY
// against a structured path, never another free-text one (see the structured gate in step 2). (#102)
export function eventPath(e: ForensicEvent): { path: string; structured: boolean } | undefined {
  if (e.path && e.path.trim()) return { path: e.path.trim().toLowerCase(), structured: true };
  const m = PATH_RE.exec(scannedText(e.description))?.[0];
  return m ? { path: m.trim().toLowerCase(), structured: false } : undefined;
}

function epoch(ts: string): number | undefined {
  if (!ts) return undefined;
  const t = Date.parse(ts);
  return Number.isNaN(t) ? undefined : t;
}

// The guarded union-find (the facts a merged row must never contradict, #1476, #1557) and the
// bucketed pair walk that feeds it (#1483) live in correlateUnion.ts; the facts are read here.
// The full host is a fact (#3202) — except when clock skew asks for artifacts ACROSS hosts.
function unionFactsOf(e: ForensicEvent, crossHost: boolean, distinct?: ReadonlySet<string>): UnionFacts {
  const act = writeOrLaunch(e);
  return {
    fqdn: crossHost ? undefined : machineFact(e.asset, distinct),
    ...rowPathFacts(e), // the volume is its own fact (#4248)
    exec: executionIdentity(e) || undefined,
    record: e.sourceRecordId?.trim() || undefined,
    ...logGroupFacts(e.sourceRecords?.group), // two imports' records stay two rows (#3294, #3361)
    act,
    startPid: startPidFact(e.pid, act), // two process IDs are two starts (#4269)
    launch: isOwnDefenderLaunch(e) ? readingKey(e) : undefined,
    ...networkPeerFacts(e), // a connection's peer: two peers are two rows (#1922)
  };
}

// The act a typed row records, when it is a write of a file or the start of a process (#1557). The
// importer's own envelope says which — Sysmon EID 11 maps to file/create, EID 1 to process/start —
// so the signal is structural, never read from the wording. A Sysmon write of msxsl.exe and the
// launch of msxsl.exe 42 ms later shared a path and a host, and the path step folded them: the High
// write's text won the row while the launch's name, pid and command line filled its empty fields, so
// the launch's own row left the timeline and what the binary ran went with it. An untyped row (a
// legacy or AI-extracted one, whose envelope reads "observation") records no act and joins as before.
const FILE_WRITE_TYPES = new Set(["create", "write", "modify"]);
function writeOrLaunch(e: ForensicEvent): string | undefined {
  const ev = e.canonical?.event;
  if (ev?.category === "file" && FILE_WRITE_TYPES.has(ev.type)) return "file-write";
  if (ev?.category === "process" && ev.type === "start") return "process-start";
  return undefined;
}

// Host scoping — the short-host bucket key, the full-host split and the hash/path host groups —
// lives in correlateHost.ts (#345, #3202). shortHost stays exported from here for its callers.
export { shortHost };

// A dated event and an undated one never merge on an artifact alone (#957). mergeGroup gives the
// survivor the earliest time its members carry, so an undated YARA hit or memory finding that unioned
// with a dated file event on a shared hash or path came out saying the hit happened at the file
// event's time — a chronology the evidence never recorded. Undated rows still merge with each other
// (a re-import must not double them) and dated rows still merge with each other; only the mixed
// pair is refused, exactly as the record-id step already refuses an undated member. The pid and
// command-line steps apply the same rule pairwise (sameDatedness below).
function splitByDated(
  indices: number[],
  evs: ForensicEvent[],
  timeOf: (e: ForensicEvent) => number | undefined,
): number[][] {
  return partitionByDated(indices, evs, timeOf).filter((half) => half.length > 1);
}

function partitionByDated(
  indices: number[],
  evs: ForensicEvent[],
  timeOf: (e: ForensicEvent) => number | undefined,
): [number[], number[]] {
  const dated = indices.filter((i) => timeOf(evs[i]) !== undefined);
  const undated = indices.filter((i) => timeOf(evs[i]) === undefined);
  return [dated, undated];
}

// One hash on several structured paths is several files (#1476): the guard refuses every cross-path
// pair, so each path's rows walk on their own (#1483). With one path (or none) the group is whole.
function splitByPath(indices: number[], evs: ForensicEvent[], severalPaths: boolean): number[][] {
  if (!severalPaths) return [indices];
  const byPath = new Map<string, number[]>();
  for (const i of indices) {
    const p = evs[i].path?.trim().toLowerCase() ?? "";
    (byPath.get(p) ?? byPath.set(p, []).get(p)!).push(i);
  }
  return [...byPath.values()];
}

// The pairwise conditions of the two bucket walks (#1483), on the members' immutable signatures.
const SIG_SEP = "\u0002";
const sameClass = (a: string, b: string): boolean => a === b;
// Undated path pairs: same class, at least one structured path, corroborating sources.
function pathPairEligible(a: string, b: string): boolean {
  const [ka, sa, srcA] = a.split(SIG_SEP);
  const [kb, sb, srcB] = b.split(SIG_SEP);
  if (ka !== kb) return false;
  if (sa !== "s" && sb !== "s") return false;
  return corroboratingKeys(srcA, srcB);
}

// The pairwise form of the same rule, for the steps that walk a time-sorted chain (path, pid,
// command line): two undated events may union, two dated ones may union within the window, and a
// dated–undated pair never does.
function sameDatedness(a: number | undefined, b: number | undefined, windowMs: number): boolean {
  if (a === undefined && b === undefined) return true;
  if (a === undefined || b === undefined) return false;
  return Math.abs(b - a) <= windowMs;
}

// Path+time correlation (step 2) exists for CROSS-tool corroboration — the same file reported by two
// tools. It must NOT collapse many distinct rows from ONE tool that merely share a container path
// (e.g. every PSReadline command shares the history-file OSPath; every registry hit shares a hive).
// So a path merge requires the two events to add corroboration: one carries a source the other lacks.
// Unknown-source events keep the old behavior (back-compat). Hash/exact-dup merges are unaffected.
function corroborates(a: ForensicEvent, b: ForensicEvent): boolean {
  return corroboratingKeys(sourcesKey(a), sourcesKey(b));
}

// The real sources of an event as one canonical string ("" when it names none): blanks and
// "unknown source" dropped, de-duplicated, sorted. corroborates() and the undated path walk's
// bucket signature (#1483) both read it, so the two cannot drift.
function sourcesKey(e: ForensicEvent): string {
  const real = new Set((e.sources ?? []).filter((s) => s && s !== "unknown source"));
  return [...real].sort().join("\u0001");
}

function corroboratingKeys(a: string, b: string): boolean {
  return !a || !b || a !== b;
}

// A legacy "[corroborated by N sources: …]" suffix an earlier build appended to the
// description. Stripped so it (a) never pollutes the text and (b) doesn't change the
// dedup key — appending to the description used to break exact-duplicate re-matching.
const CORRO_NOTE = /(?<!\s)\s*\[corroborated by \d+ sources?:[^\]]*\]\s*$/i;
// The derived notes this codebase appends — `unexpected parent`, `sacrificial process`
// (processLifetime.ts), `timestomp corroboration`, the rest — ONE registry (derivedNote.ts), so a
// name added there is matched here too: a merge carries every note forward from every member, and the duplicate key is
// taken with every note stripped. Each note is matched on its own, bounded per note (a lazy
// `[\s\S]*?` with no closing bracket rescans to the end of the string from every marker start).
const NOTE_NAMES_RE = DERIVED_NOTE_NAMES.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
const DERIVED_NOTE = new RegExp(`\\[(?:${NOTE_NAMES_RE}):[\\s\\S]{0,1200}?\\]`, "u");
const DERIVED_NOTE_ALL = new RegExp(DERIVED_NOTE.source, "gu");
/** A LEAPP row: the importer's label opens the description. */
export const LEAPP_ROW = /^(?:i|A)?LEAPP\b/;
/** The origin tag a LEAPP row carries (#988) — part of the row's identity, stripped only for the legacy match above. */
export const MOBILE_ORIGIN_TAG = /\s*\[origin: [^\]]{0,260}\]/u;
/**
 * The per-user tag the Shellbags mapper adds (#908 item 10).
 *
 * Stripped before the duplicate key is taken, like every derived marker. Without this, re-importing
 * a Shellbags CSV into a case imported before that tag existed added every row a second time — the
 * description differed by the tag alone.
 */
// The marker body is BOUNDED. A lazy `[\s\S]*?` with no closing bracket present rescans to the end
// of the string from every marker start, so a description carrying repeated marker openings is
// quadratic — 288 KB of them took a second per regex, and cleanDescription runs once per event
// during correlation. No real marker body approaches this cap; every pass truncates well below it.
// `(?<!\s)` here and on CORRO_NOTE: same matches, linear on a long whitespace run (#3881).
const SHELLBAG_USER_TAG = /(?<!\s)\s*\[user:[^\]]*\]\s*$/u;

export function cleanDescription(d: string): string {
  // Two DERIVED notes are stripped before the key is taken, for the same reason the corroboration
  // suffix above is: neither existed before the change that added it, so a stored annotated event
  // and a freshly imported plain one would key differently and the row would duplicate on
  // re-import. Correlation can also pick an unannotated primary while keeping an annotated
  // member's fields, and stripping is what stops the next pass appending a second marker.
  const withoutDerived = d
    // Every registered derived note, each on its own (#909 item 6; the registry in derivedNote.ts).
    .replace(DERIVED_NOTE_ALL, "")
    // The malfind interpretation (#909 item 4).
    .replace(
      / — (?:writable and executable|executable but not writable|protection (?:recorded as|was not recorded)|private memory|file-backed|VAD tag|no content preview|the captured preview|the tool reported)[\s\S]*$/u,
      "",
    );
  return withoutDerived.replace(SHELLBAG_USER_TAG, "").replace(CORRO_NOTE, "").trim();
}

/** A row's exact key without the host — what step 0 matches and recordReadingKeys hashes (#3261). */
const readingKey = (e: ForensicEvent): string => `${e.timestamp} ${cleanDescription(e.description)}`;
const exactKey = (e: ForensicEvent): string => `${readingKey(e)} ${shortHost(e.asset)}`; // step 0's key
// Shown row: most SEVERE, COMMAND LINE (#1476, #1557), TRUST (#66), longest text, unmarked on a tie (#3760).
const primaryOf = (events: readonly ForensicEvent[], trustMap?: SourceTrustMap): ForensicEvent =>
  [...events].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      Number(executionIdentity(b) !== "") - Number(executionIdentity(a) !== "") ||
      trustForSources(b.sources, trustMap) - trustForSources(a.sources, trustMap) ||
      b.description.length - a.description.length ||
      Number(a.origin === "collector") - Number(b.origin === "collector"),
  )[0];

// Merge a group of events (≥1) into one canonical event. The PRIMARY's id is kept — the member whose
// text is shown, so an exact-id re-import of it restates the same content — and every other member's
// id is dropped (correlateEventsTracked reports which, #1714). Severity is the most severe;
// evidence/links/sources are unioned. The description is NOT mutated — corroboration is conveyed
// only via the `sources` field.
function mergeGroup(
  events: ForensicEvent[],
  trustMap: SourceTrustMap | undefined,
  windowMs: number,
  distinct?: ReadonlySet<string>,
): ForensicEvent {
  const primary = primaryOf(events, trustMap); // its description is the canonical shown text
  const uniq = <T>(xs: T[]): T[] => [...new Set(xs)];
  const sources = realSources(events);
  // By the moment, not the text: tools record one event with different precision (#4113).
  const start = earliestTime(events.map((e) => e.timestamp)) ?? primary.timestamp;
  const end = latestTime(events.flatMap((e) => [e.timestamp, e.endTimestamp]));

  // The primary is chosen for trust and length, not for which member carried a derived note. Two
  // things follow. Its description must keep any explanation the group carried — stripping it left
  // a raised severity with no stated reason — and a modification time only another member recorded
  // must survive, or the timestomp comparison loses its input at the merge.
  // Every registered note from every member, deduplicated, in member order — not one note from
  // one member: a non-primary row carrying two passes' notes used to keep only its first (#987).
  const { record, hold, donors } = collectorMergeView(primary, events, exactKey); // #1477, #3768; #1698
  const { buildTime, allNotes, notes } = mergeDerivedNotes(primary, events, DERIVED_NOTE_ALL, record);
  const fileModified = primary.fileModified ?? events.find((e) => e.fileModified)?.fileModified;
  // Combined across every correlated member, not just `primary` (#933 item 21) — same reasoning
  // as `sources`/`provenance` below: a marking on a non-primary member must not disappear just
  // because that row didn't win the description/severity vote.
  const sharingMarking = events.reduce<TlpMarking | undefined>(
    (acc, e) => combineMarkings(acc, e.sharingMarking),
    undefined,
  );
  const {
    buildTime: _primaryBuildTime,
    recordReaders: _primaryReaders,
    recordReadersRecordId: _primaryLineageId,
    recordReadingKeys: _primaryReadingKeys,
    ...primaryFields
  } = primary;
  // Which tools read THAT record (#3203, #3260), and the readings it hides (#3261): correlateLineage.ts.
  const lineage = mergedLineage(primary, events, windowMs, readingKey);
  const merged: ForensicEvent = {
    ...primaryFields,
    ...(buildTime ? { buildTime } : {}),
    description: allNotes.length
      ? `${cleanDescription(primary.description)} ${notes.join(" ")}`.trim()
      : primary.description,
    ...(fileModified ? { fileModified } : {}),
    severity: hold?.severity ?? events.reduce<Severity>((acc, e) => worstSeverity(acc, e.severity), "Info"),
    ...(hold ? { origin: hold.origin } : {}),
    timestamp: start,
    mitreTechniques: uniq(events.flatMap((e) => e.mitreTechniques)),
    relatedFindingIds: uniq(events.flatMap((e) => e.relatedFindingIds)),
    sourceScreenshots: uniq(events.flatMap((e) => e.sourceScreenshots)),
    sources: sources.length ? sources : undefined,
    ...(sharingMarking ? { sharingMarking } : {}),
    // Provenance markers are a UNION, not the primary's: an analyst's "[promoted]" on a lab row must
    // survive a merge with an incidental (explain / starred-report) copy of the same sample whose
    // longer description wins primary, or second-look would treat their choice as pending again
    // (#932 item 5 part B). promotedAt is the LATEST of any member for the same reason (#1586).
    ...promotionMarks(events), // promotionMerge.ts
    ...gradeMarkUnion(events), // #2891/#2909: any member pending → pending; "held" wins (promotionMerge.ts)
    // artifactName, unlike the fields below, is an ATTRIBUTION of the shown description (which artifact
    // produced this text) — not a neutral shared fact about the underlying process/host/connection — so
    // it must come from the SAME event as `description` (primary), never borrowed from a different
    // contributor. A same-tool duplicate merge that splits artifactName across near-identical rows
    // legitimately loses it here (falls back to that source's own sources[0] in the UI); the alternative
    // — a genuinely cross-tool correlation (e.g. a Chainsaw/Sigma detection + a Velociraptor Pstree
    // record sharing host+pid) — otherwise showed the WRONG artifact next to the detection's own text.
    artifactName: primary.artifactName,
    // Same reasoning as artifactName: the record id belongs to the row whose text is shown. A group
    // merged on hash/path can hold members from different records, and claiming a borrowed one
    // would let a later import correlate onto a record this row never came from.
    sourceRecordId: primary.sourceRecordId,
    ...lineage,
    // The name the record wrote (#1495) follows the shown row, else the first member that kept it
    // for the SAME asset — a legacy row re-imported beside its own re-read must not lose the
    // provenance a later rename recomputes from; a member on another asset never lends it.
    assetRecord:
      primary.assetRecord ??
      events.find((e) => e.assetRecord && (e.asset ?? "") === (primary.asset ?? ""))?.assetRecord,
    callerName: primary.callerName, // the suffix the caller-name carry wrote follows the shown text (#2490)
    message: primary.message ?? donors.find((e) => e.message)?.message,
    veloUrl: primary.veloUrl ?? events.find((e) => e.veloUrl)?.veloUrl,
    partlyReadArtifact: partlyReadArtifactOf(events), // every member, not the primary (#1651)
    timeBasis: timeBasisOf(events, start), // follows the kept time (#2684)
    sha256: events.find((e) => e.sha256)?.sha256,
    md5: events.find((e) => e.md5)?.md5,
    fileIdentity: primary.fileIdentity, // #2731: the hash, size and signer of the row that is shown
    transfer: primary.transfer, // #3235: the shown row's counters; byte rows carry no correlation key
    path: shownPath(primary, events), // a drive letter over a device form (#4248)
    ...mergedPathVolumes(events), // ...and the volume it does not show, for the next merge
    asset: mostSpecificAsset(primary.asset, events, distinct) ?? events.find((e) => e.asset)?.asset, // #3202
    processName: primary.processName ?? donors.find((e) => e.processName)?.processName,
    parentName: primary.parentName ?? donors.find((e) => e.parentName)?.parentName,
    pid: primary.pid ?? events.find((e) => e.pid !== undefined)?.pid,
    commandLine: primary.commandLine ?? donors.find((e) => e.commandLine)?.commandLine,
    chainSignature: primary.chainSignature ?? donors.find((e) => e.chainSignature)?.chainSignature,
    chainCheck: primary.chainCheck ?? donors.find((e) => e.chainCheck)?.chainCheck,
    action: primary.action ?? events.find((e) => e.action)?.action,
    srcIp: primary.srcIp ?? events.find((e) => e.srcIp)?.srcIp,
    dstIp: primary.dstIp ?? events.find((e) => e.dstIp)?.dstIp,
    port: primary.port ?? events.find((e) => e.port !== undefined)?.port,
    deobfuscated: primary.deobfuscated ?? donors.find((e) => e.deobfuscated)?.deobfuscated,
    // The typed envelope is a union too (#965): the primary is picked for severity and trust, and a
    // High Sigma hit over a Defender record carries no envelope of its own — spreading only the
    // primary threw away the importer's action/outcome/object the episode pass reads.
    ...(events.some((e) => e.canonical) ? { canonical: mergeGroupCanonical(primary, events) } : {}),
  };
  if (end && compareTimes(end, start) > 0) merged.endTimestamp = end;
  else delete merged.endTimestamp;
  // `count` is OCCURRENCES of the underlying activity (see ForensicEvent.count), not how many rows
  // reported it — so merging deliberately does NOT sum it. Two tools describing one event, and a
  // re-import of a file already in the case, both arrive here as separate members; summing would show
  // the first as "×2" and would make every re-import inflate the timeline, which is the exact
  // idempotence step 0 exists to guarantee. The primary's count is carried through by the spread above.
  //
  // A count genuinely CAN be lost here — two aggregated groups that merge keep only one group's total —
  // but the answer is to stop distinct findings from merging at all (they collide when a clipped
  // description makes two different rows look identical), not to add their occurrences together.
  return merged;
}

// Group events that describe the same artifact and merge each group into one event.
// Idempotent: re-running on already-merged events is a no-op (a merged event's keys
// only match itself). Preserves input order and ids for events that don't correlate,
// so callers/tests that don't rely on correlation see unchanged output.
// Stamp a chainSignature onto a process-creation event (#68) when it lacks one, so the field is
// populated even for importers that don't set it and old state self-heals. Idempotent: an event that
// already carries a signature (or isn't a process creation) is returned unchanged.
// A signature stored by the pre-#3317 rule (an IP-named host cut at its first dot, so two hosts in one
// /8 shared it) is replaced the same way; any other stored signature is kept as it is.
// Only a dotted address host computes differently under the two rules — skip the extra hash otherwise.
const addressNamed = (e: ForensicEvent): boolean => {
  const k = shortHostKey(e.asset);
  return k.includes(".") && isHostAddress(k);
};
export function withSignature(e: ForensicEvent): ForensicEvent {
  if (e.pid === undefined) return e;
  if (e.chainSignature && !(addressNamed(e) && e.chainSignature === legacyChainSignature(e))) return e;
  const sig = computeChainSignature(e);
  return sig && sig !== e.chainSignature ? { ...e, chainSignature: sig } : e;
}

// The grouping half of correlateEvents: decide WHICH events describe the same real-world artifact,
// without merging them. Returns the signature-stamped working copy plus each group's member indices
// in first-appearance order (singletons included). Split out so clock-skew detection (#228) can read
// the groups BEFORE mergeGroup collapses them — a group whose members were recorded by different
// tools is exactly the "same event, two clocks" anchor the skew detector needs, and after the merge
// only one timestamp survives. correlateEvents is the sole other caller; the two must stay in step.
function groupEvents(
  events: readonly ForensicEvent[],
  opts: CorrelateOptions,
): { evs: ForensicEvent[]; groups: number[][] } {
  const windowMs = (opts.windowSeconds ?? 2) * 1000;
  const timeOf = opts.epochOf ?? ((e: ForensicEvent) => epoch(e.timestamp));
  const crossHostArtifacts = opts.crossHostArtifacts === true;
  const n = events.length;
  // Work over a copy with chainSignature populated so step 4 can key on it and every emitted
  // process-creation event carries the field (satisfying the importer-agnostic path).
  const evs = events.map(withSignature);
  const distinct = crossHostArtifacts ? undefined : opts.distinctBareHosts; // #3248
  const split = (idxs: readonly number[]): number[][] => splitByFullHost(idxs, evs, distinct);
  const dsu = new DSU(evs.map((e) => unionFactsOf(e, crossHostArtifacts, distinct)));
  // A LAB row (a sandbox detonation) is never unioned with a HOST observation, whatever they share
  // (#932 item 5). The hash step below groups on `sha256:action` with no time bound, and mergeGroup
  // makes the most severe member primary — so a CAPE "injects into explorer.exe" at High used to
  // swallow a KAPE "file created X.exe" at Info and a real host event came out described as an
  // injection. New lab rows never reach this function (ingest sends them to the super-timeline);
  // this guard is for rows persisted before that, and for any future producer that forgets.
  // Lab-with-lab unions stay allowed: two copies of one report should still dedup.
  // A WIRE row (a sensor's request or transfer record, #993) is never unioned with a host
  // observation either: the transfer that carried a file and the endpoint event that wrote it are
  // two facts joined by a hash, and folding them would give the wire row the endpoint's path and
  // the endpoint row the sensor's time. Wire with wire unions only through step 0 (the same record
  // re-imported): two transfers of one file at two times are two transfers, so the hash and path
  // steps below skip wire rows altogether.
  const klass = evs.map((e) => (isLabProduced(e) ? "lab" : e.origin === "wire" ? "wire" : "host"));
  const union = (a: number, b: number): boolean => klass[a] === klass[b] && dsu.union(a, b);

  // 0) EXACT duplicates → union. Same event time + same description ON THE SAME HOST is the same
  // observation — this collapses re-imports of the SAME file (and any event type that
  // lacks a hash/path), so importing a report twice never doubles the timeline.
  //
  // The host is part of the key (#345): a fleet-wide sweep reports identical text at the identical
  // second for every machine it hits, and those are as many findings as there are machines, not one.
  // A re-import always carries the same asset, so dedup is unaffected. Unlike the artifact steps
  // below this is never relaxed by crossHostArtifacts — two hosts' rows are not one observation, no
  // matter who is asking.
  const byExact = new Map<string, number[]>();
  // A LEAPP row imported before the origin tag existed (#988) and its tagged re-import are one
  // observation. LEAPP-only, one-way and non-transitive: an untagged LEAPP row joins a tagged
  // row only when EXACTLY ONE tagged row has that legacy key (its key with the tag removed) — two
  // readings of one content (a local and a synced row) leave the legacy row alone, and tagged
  // rows never meet each other through a legacy key.
  const taggedByLegacy = new Map<string, number[]>();
  const legacyRows = new Map<string, number[]>();
  evs.forEach((e, i) => {
    const cleaned = cleanDescription(e.description);
    const k = `${e.timestamp} ${cleaned} ${shortHost(e.asset)}`;
    (byExact.get(k) ?? byExact.set(k, []).get(k)!).push(i);
    if (!LEAPP_ROW.test(cleaned)) return;
    if (MOBILE_ORIGIN_TAG.test(cleaned)) {
      const legacy = `${e.timestamp} ${cleaned.replace(MOBILE_ORIGIN_TAG, "")} ${shortHost(e.asset)}`;
      (taggedByLegacy.get(legacy) ?? taggedByLegacy.set(legacy, []).get(legacy)!).push(i);
    } else (legacyRows.get(k) ?? legacyRows.set(k, []).get(k)!).push(i);
  });
  // Same short host is not same machine: each bucket is split by full host first (#3202).
  for (const idxs of byExact.values()) {
    if (idxs.length < 2) continue;
    for (const [first, ...rest] of split(idxs)) for (const i of rest) union(first, i);
  }
  unionHiddenReadings(evs, readingKey, split, union); // a re-import of a reading a merged row hides (#3261)
  for (const [k, olds] of legacyRows) {
    const tagged = new Set(taggedByLegacy.get(k) ?? []);
    if (!tagged.size) continue;
    for (const group of split([...olds, ...tagged])) {
      const t = group.filter((i) => tagged.has(i));
      if (t.length === 1) for (const i of group) if (i !== t[0]) union(t[0], i);
    }
  }

  // 0b) SAME SOURCE LOG RECORD, seen by DIFFERENT parsers → union. `sourceRecordId` names one
  // physical Windows event record (channel + EventRecordID), so a Hayabusa run and a Chainsaw run
  // over the same Security.evtx are two readings of ONE observation and belong in one timeline row
  // carrying both tools — not two rows that double the timeline every time the analyst re-parses
  // the same evidence with a second tool (#688). Step 0 cannot catch this: the two parsers word
  // their descriptions completely differently.
  //
  // The host is part of the key for the reason step 0 gives — every machine's own log has a record
  // 4711, and those are different records.
  //
  // A row only ever merges with one that adds a parser it does not already carry. A single parser
  // legitimately emits several detections for one record (two Sigma rules matching the same 4688),
  // and those are distinct findings — merging them would delete one.
  //
  // The test is OVERLAP against the sources already gathered, not equality of the two source sets,
  // because this step has to survive being run again. After the first pass the Hayabusa+Chainsaw row
  // carries both tools while the second Hayabusa detection carries one; comparing whole source sets
  // makes those two look like different parsers, and the next state merge would absorb the surviving
  // detection and silently delete it. Overlap keeps the second pass a no-op.
  //
  // TIME IS PART OF THE MATCH. EventRecordID is a per-channel counter that RESTARTS when the log is
  // cleared, so a capture taken before a clear and one taken after can hold the same host, channel
  // and record number for entirely unrelated events — which is exactly the pair an analyst holds
  // when investigating a log-clear. Two parsers reading one record both report that record's own
  // TimeCreated, so requiring the times to agree (within the same window the other steps use) costs
  // the real case nothing and refuses the reused-number case. An undated event is not merged here at
  // all: nothing is left to tell the two apart.
  const byRecord = new Map<string, number[]>();
  evs.forEach((e, i) => {
    if (!e.sourceRecordId) return;
    if (timeOf(e) === undefined) return;
    // A row with no attributable parser cannot make a cross-parser claim.
    if (!realSources([e]).length) return;
    const k = `${recordKey(e)} ${shortHost(e.asset)}`;
    (byRecord.get(k) ?? byRecord.set(k, []).get(k)!).push(i);
  });
  const timeAt = (i: number): number => timeOf(evs[i]) as number;
  for (const idxs of byRecord.values()) {
    if (idxs.length < 2) continue;
    // Both sides of a log clear may each be read by two parsers: cut the bucket by time first (#3201).
    // ...and two machines with one short name are two logs, each with its own record 783 (#3202).
    for (const cluster of timeClusters(idxs, timeAt, windowMs)) {
      for (const g of split(cluster)) unionRecordCluster(g, evs, timeAt, windowMs, union);
    }
  }

  // 1) Same hash → union. Events with different `action` values (e.g. a write and an
  //    execute of the same binary) are keyed separately so they remain distinct events —
  //    they are two causal steps, not duplicates — and file_lineage edges can be derived.
  //    Events without an action (the common case) all share the "" bucket and correlate
  //    as before, so this is fully backward-compatible.
  const byHash = new Map<string, number[]>(); // "hash:action" → every index with that pair
  evs.forEach((e, i) => {
    // Process-CREATION events (a `pid`, or a Defender launch, which has none, #4112) are skipped: a hash
    // identifies the BINARY, not the activity, and an interpreter's image hash (powershell.exe / cmd.exe
    // / rundll32.exe) is identical across EVERY invocation — so hash-merging here collapsed all of a
    // host's distinct PowerShell commands (a benign cmdlet, `Compress-Archive` collection and
    // `Invoke-RestMethod` exfil) into one row. Step 0 covers a re-import, step 3 a cross-tool pair.
    if (e.pid !== undefined || klass[i] === "wire" || isDefenderLaunch(e)) return;
    for (const h of eventHashes(e)) {
      const key = `${h}:${e.action ?? ""}`;
      (byHash.get(key) ?? byHash.set(key, []).get(key)!).push(i);
    }
  });
  for (const idxs of byHash.values()) {
    if (idxs.length < 2) continue;
    for (const group of hostScopedGroups(idxs, evs, crossHostArtifacts, distinct)) {
      // One hash on several structured paths is several FILES (a renamed-binary campaign is exactly
      // this, #1476). Each path's rows may still merge among themselves; a pathless member could
      // belong to any of them, so it stays on its own rather than joining whichever came first.
      const paths = new Set(group.map((i) => evs[i].path?.trim().toLowerCase()).filter(Boolean));
      const members = paths.size > 1 ? group.filter((i) => evs[i].path?.trim()) : group;
      // Every compatible pair is reached, never enumerated (#1483): each path's rows on their own
      // (a cross-path pair is refused anyway), then unionEligible over each datedness half, with
      // the correlation class as the one pairwise condition the guard does not carry.
      for (const perPath of splitByPath(members, evs, paths.size > 1)) {
        for (const half of splitByDated(perPath, evs, timeOf)) {
          unionEligible(
            half.map((i) => ({ i, sig: klass[i] })),
            dsu,
            sameClass,
            "forward",
          );
        }
      }
    }
  }

  // 2) Same normalized path with timestamps within the window → union — but only when at least one
  //    side carries the path as a STRUCTURED field. Two free-text path mentions are too weak (a
  //    shared process exe or vendor URL would falsely merge distinct same-tool detections, #102);
  //    a structured path matching a text path still corroborates (AI-extracted event ↔ import).
  const byPath = new Map<string, { i: number; structured: boolean }[]>();
  evs.forEach((e, i) => {
    if (klass[i] === "wire") return;
    const p = eventPath(e);
    if (p) (byPath.get(p.path) ?? byPath.set(p.path, []).get(p.path)!).push({ i, structured: p.structured });
  });
  for (const entries of byPath.values()) {
    if (entries.length < 2) continue;
    const structuredBy = new Map(entries.map((x) => [x.i, x.structured]));
    // Same path on two machines is two files, not one (#345) — so pair within a host, exactly like
    // the hash step above.
    for (const group of hostScopedGroups(
      entries.map((x) => x.i),
      evs,
      crossHostArtifacts,
      distinct,
    )) {
      if (group.length < 2) continue;
      // A dated and an undated member never merge on a path alone (#957), so the two halves walk
      // apart. Undated members have no time to disprove a pair, so every eligible pair among them
      // is reached through the bucket walk (#1483) — the signature carries what the pairwise checks
      // below read: the class, whether the path is structured, and the real sources.
      const [datedMembers, undatedMembers] = partitionByDated(group, evs, timeOf);
      unionEligible(
        undatedMembers.map((i) => ({
          i,
          sig: `${klass[i]}${SIG_SEP}${structuredBy.get(i) === true ? "s" : "t"}${SIG_SEP}${sourcesKey(evs[i])}`,
        })),
        dsu,
        pathPairEligible,
        "nearest", // the tie-break of the time-sorted walk below: a wildcard joins the latest earlier row
      );
      const dated = datedMembers
        .map((i) => ({
          i,
          structured: structuredBy.get(i) === true,
          t: timeOf(evs[i]) as number,
          sources: sourcesKey(evs[i]),
        }))
        .sort((a, b) => a.t - b.t);
      // Each dated member against every earlier member still inside the window — not only its
      // neighbour. The union guard (DSU) refuses two different launches of the file, and with a
      // neighbour-only walk a refused pair stopped the chain so a compatible pair beyond it was never
      // compared (a parser's row order then decided the result, #1476). The window is a temporal
      // filter, not a bound: rows that all fall inside one window still pair in full, so the
      // per-pair checks read precomputed keys.
      for (let k = 1; k < dated.length; k++) {
        const b = dated[k];
        for (let j = k - 1; j >= 0; j--) {
          const a = dated[j];
          if (b.t - a.t > windowMs) break; // sorted: everything earlier is further away
          if (!a.structured && !b.structured) continue; // both free-text → too weak to merge
          if (!corroboratingKeys(a.sources, b.sources)) continue; // same tool sharing a container path → keep distinct
          union(a.i, b.i);
        }
      }
    }
  }

  // 3) Same host + created-process PID within a window → union. Cross-tool corroboration for a process
  //    CREATION: the EDR (ECAR) and the Windows log (Security 4688 / Sysmon 1) both record the same
  //    creation with the same pid on the same host, but with different wording + no shared hash/path, so
  //    steps 0–2 miss it. pids recycle over time, so a window bounds the match; corroboration is required
  //    (one side carries a source the other lacks) so two creations from ONE tool that happen to reuse a
  //    pid never merge — only genuine cross-tool pairs do. Only process-creation events carry `pid`.
  const pidWindowMs = (opts.pidWindowSeconds ?? 120) * 1000;
  const byPid = new Map<string, number[]>();
  evs.forEach((e, i) => {
    if (e.pid === undefined || !e.asset) return;
    const key = `${shortHost(e.asset)}|${e.pid}`;
    (byPid.get(key) ?? byPid.set(key, []).get(key)!).push(i);
  });
  for (const idxs of [...byPid.values()].flatMap((b) => (b.length < 2 ? [] : split(b)))) {
    if (idxs.length < 2) continue;
    const dated = idxs
      .map((i) => ({ i, t: timeOf(evs[i]) }))
      .sort((a, b) => (a.t ?? Infinity) - (b.t ?? Infinity));
    for (let k = 1; k < dated.length; k++) {
      const a = dated[k - 1],
        b = dated[k];
      if (!corroborates(evs[a.i], evs[b.i])) continue;
      if (!sameDatedness(a.t, b.t, pidWindowMs)) continue; // an undated finding never borrows a time (#957)
      union(a.i, b.i);
    }
  }

  // 4) Same host + normalized COMMAND LINE within a window → union. Cross-tool corroboration for a
  //    process CREATION that steps 0–3 miss: two tools word it differently, share no file hash, and
  //    step 3 cannot pair them by process ID. Two TYPED starts with different IDs are never joined,
  //    in this or any step (`startPid`, #4269). Keyed on the time-independent `chainSignature`
  //    (command line + parent + host); corroboration is required (one side carries a source the other
  //    lacks) so two DISTINCT commands from ONE tool never merge — only genuine cross-tool pairs
  //    do — and a genuine re-run of the same command later is kept apart by the window. (#68)
  const cmdWindowMs = (opts.cmdlineWindowSeconds ?? 60) * 1000;
  const bySig = new Map<string, number[]>();
  evs.forEach((e, i) => {
    if (e.pid === undefined || !e.chainSignature) return;
    (bySig.get(e.chainSignature) ?? bySig.set(e.chainSignature, []).get(e.chainSignature)!).push(i);
  });
  // The signature bakes in the SHORT host: split by full host, or a refused cross-domain neighbour
  // pair stalls the walk and two same-domain readings are never compared (#3202).
  for (const idxs of [...bySig.values()].flatMap((b) => (b.length < 2 ? [] : split(b)))) {
    if (idxs.length < 2) continue;
    const dated = idxs
      .map((i) => ({ i, t: timeOf(evs[i]) }))
      .sort((a, b) => (a.t ?? Infinity) - (b.t ?? Infinity));
    for (let k = 1; k < dated.length; k++) {
      const a = dated[k - 1],
        b = dated[k];
      if (!corroborates(evs[a.i], evs[b.i])) continue;
      if (!sameDatedness(a.t, b.t, cmdWindowMs)) continue; // as in step 3 (#957)
      union(a.i, b.i);
    }
  }

  // Collect groups, preserving first-appearance order.
  const byRoot = new Map<number, number[]>();
  for (let i = 0; i < n; i++) {
    const r = dsu.find(i);
    (byRoot.get(r) ?? byRoot.set(r, []).get(r)!).push(i);
  }
  const groups: number[][] = [];
  const emitted = new Set<number>();
  for (let i = 0; i < n; i++) {
    const r = dsu.find(i);
    if (emitted.has(r)) continue;
    emitted.add(r);
    groups.push(byRoot.get(r)!);
  }
  return { evs, groups };
}

// Groups of events that describe the SAME real-world artifact, un-merged, in first-appearance order.
// Singleton groups are included so a caller can tell "seen once" from "not seen". The events carry a
// populated chainSignature (as correlateEvents emits them) but are otherwise untouched. Used by
// clock-skew detection (#228) — see groupEvents above for why the pre-merge view matters.
export function correlationGroups(
  events: readonly ForensicEvent[],
  opts: CorrelateOptions = {},
): ForensicEvent[][] {
  if (events.length === 0) return [];
  if (events.length < 2) return [[withSignature(events[0])]];
  const { evs, groups } = groupEvents(events, opts);
  return groups.map((members) => members.map((m) => evs[m]));
}

// #3764: a group a collector row would hold splits in two, each side grouped again (no collector-only link).
function collectorParts(members: number[], evs: ForensicEvent[], opts: CorrelateOptions): ForensicEvent[][] {
  const group = members.map((m) => evs[m]);
  const sides = splitCollectorHold(group, (g) => primaryOf(g, opts.sourceTrust), exactKey);
  return sides.length < 2 ? sides : sides.flatMap((side) => correlationGroups(side, opts));
}

/** correlateEvents, plus every folded-away member id → the id of the event that kept it (#1714). */
export function correlateEventsTracked(
  events: readonly ForensicEvent[],
  opts: CorrelateOptions = {},
): { events: ForensicEvent[]; absorbedInto: Map<string, string> } {
  const absorbedInto = new Map<string, string>();
  // Even a single event has a legacy corroboration note stripped: old state self-heals on merge.
  if (events.length < 2)
    return {
      events: events.map((e) =>
        withSignature(
          CORRO_NOTE.test(e.description) ? { ...e, description: cleanDescription(e.description) } : e,
        ),
      ),
      absorbedInto,
    };
  const { evs, groups } = groupEvents(events, opts);
  const out: ForensicEvent[] = [];
  const windowMs = (opts.windowSeconds ?? 2) * 1000;
  const parts = groups.flatMap((members) => collectorParts(members, evs, opts));
  // A singleton still has any legacy corroboration note stripped, so old state self-heals.
  const merge = ([...group]: readonly ForensicEvent[]): ForensicEvent => {
    if (group.length > 1) return mergeGroup(group, opts.sourceTrust, windowMs, opts.distinctBareHosts);
    const [e] = group;
    return CORRO_NOTE.test(e.description) ? { ...e, description: cleanDescription(e.description) } : e;
  };
  const regroup = (es: readonly ForensicEvent[]): ForensicEvent[][] => correlationGroups(es, opts);
  for (const { row, members } of parts.flatMap((g) => foldGroup(g, regroup, merge))) {
    for (const e of members) if (e.id !== row.id) absorbedInto.set(e.id, row.id);
    out.push(row);
  }
  return { events: out, absorbedInto };
}

export function correlateEvents(
  events: readonly ForensicEvent[],
  opts: CorrelateOptions = {},
): ForensicEvent[] {
  return correlateEventsTracked(events, opts).events;
}
