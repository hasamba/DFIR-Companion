import { GAP_FINDING_ID_PREFIX, WAVES_FINDING_ID } from "./responseSchema.js";
import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";
import type { TimelineGap } from "./gapDetect.js";
import type { WavePattern } from "./activityWaves.js";
import { scopeBoundaryLabel } from "./gapScope.js";
import { shortHostKey } from "./hostShortKey.js";

// What sits on either side of a silence (#1503).
//
// gapDetect.ts finds the silences and activityWaves.ts decides which of them separate two bursts of
// activity. Neither asks WHAT the bursts contain. A lab VM's build history — install media, base
// image, Vagrant/Chocolatey provisioning, then the first session months later — is four bursts of
// Info-graded OS rows separated by months, which is exactly the shape the wave detector was built
// to flag. Scenario 017 got five "dwell interval" findings, three Medium, describing the image
// build, and an open thread asking the analyst to resolve them.
//
// Two edge readings, both deterministic and both pure:
//   • PROVISIONING edges — both rows bounding the silence are OS servicing / image-build artifacts
//     (Windows Update, servicing stack, Chocolatey, sysprep…) graded Info/Low with no technique and
//     no finding of their own. The silence is idle time between two maintenance events, not a lead.
//   • ATTACKER edges — the two waves a dwell interval separates BOTH hold a High/Critical row, on the
//     same asset when the rows name one. Only such an interval earns the Medium dwell finding; a
//     quiet stretch between two benign bursts stays a panel row.
//
// The patterns are deliberately narrow. `msiexec.exe` and `setup.exe` are NOT here: an attacker
// installs things too, and an Amcache row proves presence, not provenance. A dual-use name only
// ever reads as provisioning when it sits under a servicing path, carries no grade and no finding.

const PROVISIONING_PATTERNS: ReadonlyArray<{ reason: string; re: RegExp }> = [
  { reason: "chocolatey", re: /\\programdata\\chocolatey\\|\bchoco(?:latey)?(?:\.exe)?\b/ },
  { reason: "vagrant", re: /\bvagrant\b/ },
  { reason: "sysprep/unattend", re: /\bsysprep\b|\\windows\\panther\\|\bunattend\.xml\b/ },
  {
    reason: "windows-update",
    re: /\\windows\\softwaredistribution\\|\bwuauclt\.exe\b|\bwusa\.exe\b|\bmousocoreworker\.exe\b|\busoclient\.exe\b|\bwindows update\b/,
  },
  {
    reason: "servicing",
    re: /\\windows\\servicing\\|\\windows\\winsxs\\|\btiworker\.exe\b|\btrustedinstaller\.exe\b/,
  },
  { reason: "installer/driverstore", re: /\\windows\\installer\\|\\windows\\system32\\driverstore\\/ },
];

// A finding minted BY gap analysis (a gap or waves finding from an earlier run) must not stop a
// row from reading as provisioning on the next run — that would let a wrong finding defend itself.
export function hasOwnFinding(e: ForensicEvent): boolean {
  return e.relatedFindingIds.some((id) => id !== WAVES_FINDING_ID && !id.startsWith(GAP_FINDING_ID_PREFIX));
}

// Why an event reads as an OS servicing / image-build artifact, or null when it does not. A row
// graded above Low, tagged with a technique, or backing a real finding never qualifies, whatever
// its name — the guard against suppressing a silence bounded by dual-use tooling.
export function provisioningReason(e: ForensicEvent): string | null {
  if (SEVERITY_RANK[e.severity] < SEVERITY_RANK.Low) return null;
  if (e.mitreTechniques.length > 0 || hasOwnFinding(e)) return null;
  const hay = `${e.path ?? ""} ${e.processName ?? ""} ${e.description}`.toLowerCase();
  for (const p of PROVISIONING_PATTERNS) if (p.re.test(hay)) return p.reason;
  return null;
}

// Attacker-graded: High or Critical. The product's own grade (importer + content tagger), which is
// what the forensic timeline is built on — findings are the OUTPUT of this pass, so gating on them
// would be circular.
function isSevere(e: ForensicEvent): boolean {
  return SEVERITY_RANK[e.severity] <= SEVERITY_RANK.High;
}

// The short host key, upper-cased — the key hostIdentity.shortHostName compares on. An address is kept
// whole (#3317): two IP-named hosts are two assets in a wave.
export function assetKey(e: ForensicEvent): string {
  return shortHostKey(e.asset).toUpperCase();
}

// The assets that carry a High/Critical row in one wave. "" stands for rows that name no asset.
export function severeAssetsOf(wave: readonly ForensicEvent[]): Set<string> {
  const out = new Set<string>();
  for (const e of wave) if (isSevere(e)) out.add(assetKey(e));
  return out;
}

// Do two adjacent waves both hold attacker-graded activity on a common footing? Same asset when
// both sides name one; a side whose severe rows name no asset is environment-wide and matches any.
// A High on host A and a High on host B do not make a dwell interval between them.
export function attackerGradedInterval(before: ReadonlySet<string>, after: ReadonlySet<string>): boolean {
  if (before.size === 0 || after.size === 0) return false;
  if (before.has("") || after.has("")) return true;
  for (const a of before) if (after.has(a)) return true;
  return false;
}

// Corroboration for a complete gap (#1942). A silence alone is a lead: an idle lab VM between two
// runs is as dark as a cleared log. A complete gap earns High only when a Medium-or-higher row sits
// at either edge, or the case records a real anti-forensic event — a log clear (EID 1102 / 104) or an
// audit-policy change (EID 4719, T1562.002). The clear-text matcher is a copy of the one in
// collectionInventory.ts: that module sits in analysis/ai, which this detect-layer file may not
// import. A row that RECORDS a clear counts; a Prefetch row showing wevtutil.exe ran does not.
const CLEAR_TEXT_RE =
  /\b(?:security\s+audit\s+log\s+(?:was\s+)?cleared|event\s*log\s+(?:was\s+)?cleared|log\s+file\s+was\s+cleared|(?:security|system|application)\s+log\s+(?:was\s+)?cleared)\b/i;
// "EID 1102", "EventID: 104", "Event ID 4719", "(1102)". The digit guard keeps 11020 out.
const eidRe = (ids: string): RegExp =>
  new RegExp(String.raw`\b(?:eid|event\s*id)\s*[:#=]?\s*(?:${ids})(?!\d)|\((?:${ids})\)`, "i");
const CLEAR_EID_RE = eidRe("1102|104");
const AUDIT_OFF_EID_RE = eidRe("4719");
// A reboot or shutdown: 1074 (shutdown initiated), 6006 / 6005 (event-log service stop / start),
// 6008 (unexpected shutdown), 6009 / 4608 (boot) — or the canonical `boot` type objectAccess.ts sets.
const REBOOT_EID_RE = eidRe("1074|6005|6006|6008|6009|4608");
const REBOOT_TEXT_RE = /\bhas initiated the (?:restart|power off|shutdown)\b/i;

function rowText(e: ForensicEvent): string {
  return `${e.description} ${e.message ?? ""}`;
}

export function isAntiForensicRow(e: ForensicEvent): boolean {
  const text = rowText(e);
  if (CLEAR_TEXT_RE.test(text) || CLEAR_EID_RE.test(text) || AUDIT_OFF_EID_RE.test(text)) return true;
  return e.mitreTechniques.includes("T1562.002");
}

export function isRebootRow(e: ForensicEvent): boolean {
  if (e.canonical?.event.type === "boot") return true;
  const text = rowText(e);
  return REBOOT_EID_RE.test(text) || REBOOT_TEXT_RE.test(text);
}

// A logging service that stopped (#2684): EID 1100 (the event logging service shut down), or a
// 7036 / 7034-style record naming Sysmon, the Windows Event Log service or auditd as stopped. Narrow
// on purpose; a false match only keeps the stricter grade. 6006 is a reboot and handled above.
const LOG_SERVICE_DOWN_EID_RE = eidRe("1100");
const LOG_SERVICE_STOP_RE =
  /\b(?:sysmon(?:64)?|eventlog|windows event log|auditd)\b[^\n]{0,80}?\b(?:entered the stopped state|terminated unexpectedly|stopped)\b/i;

export function isStoppedLogServiceRow(e: ForensicEvent): boolean {
  const text = rowText(e);
  return LOG_SERVICE_DOWN_EID_RE.test(text) || LOG_SERVICE_STOP_RE.test(text);
}

// The collection's own row (#2684): a row the import attributed to the case's collector, or one
// whose timestamp is the scanner's time rather than the artifact's (`timeBasis: "scan"`). Both are
// structured marks set by importers — never a name list read from event content an intruder writes.
export function isCollectionRow(e: ForensicEvent): boolean {
  return e.origin === "collector" || e.timeBasis === "scan";
}

// How a panel or report names the closing row: source, id and time. Never the description — it is
// adversary-influenced text, and this label rides into the dashboard and the report.
function collectionEdgeLabel(e: ForensicEvent): string {
  const source = e.sources?.[0] ?? (e.origin === "collector" ? "collector" : "scan");
  return `${source} row ${e.id} at ${e.timestamp}`;
}

const atLeastMedium = (e: ForensicEvent | undefined): boolean =>
  e !== undefined && SEVERITY_RANK[e.severity] <= SEVERITY_RANK.Medium;

// Grade one complete, non-wave gap. A reboot at either edge explains the silence, so it stays Low
// whatever else the case holds — the clear or the attack row is a finding of its own. So does a gap
// whose two edges sit in separate cloud accounts/tenants (#2606): a hole between two independent
// log sources cannot be cleared logs or a stopped collector, and a log clear in one account says
// nothing about it, so the case-wide anti-forensic flag does not lift it either.
// A gap that closes on the collection's own row (#2684) is the wait before collection: Info, and the
// case-wide flag does not lift it — only a log clear or a stopped logging service at the edge that
// opens the silence keeps today's grade. A Medium+ grade on the closing row is the scanner's verdict
// on something it found, dated when it looked, so it corroborates nothing about the silence.
type CompleteGapGrade = Pick<
  TimelineGap,
  | "severity"
  | "corroborated"
  | "rebootEdge"
  | "scopeBoundary"
  | "scopeBoundaryLabel"
  | "collectionEdge"
  | "collectionEdgeEventId"
  | "collectionEdgeLabel"
>;
function gradeCompleteGap(
  before: ForensicEvent | undefined,
  after: ForensicEvent | undefined,
  antiForensic: boolean,
): CompleteGapGrade {
  const reboot = (before !== undefined && isRebootRow(before)) || (after !== undefined && isRebootRow(after));
  const boundary = reboot ? null : scopeBoundaryLabel(before, after);
  if (boundary === null && after !== undefined && collectionClosesSilence(before, after)) {
    return collectionEdgeGrade(after);
  }
  const corroborated =
    !reboot && boundary === null && (antiForensic || atLeastMedium(before) || atLeastMedium(after));
  return {
    severity: corroborated ? "High" : "Low",
    corroborated,
    ...(reboot ? { rebootEdge: true } : {}),
    ...(boundary !== null ? { scopeBoundary: true, scopeBoundaryLabel: boundary } : {}),
  };
}

// The #2684 rule in one place (#2688): the silence ends on the collection's own row, no reboot sits
// at either edge, and the edge that opens it records no log clear, audit-policy change or stopped
// logging service. Used for a complete gap inside one wave (gradeCompleteGap), for a wait of 6h or
// more that separates two waves (classifyGapEdges), and by activityWaves.ts, which stops counting
// such an interval as attacker activity — the after-wave is the scanner's own verdicts, dated when
// it looked. A cross-scope boundary is checked by each caller first; it wins over this reading.
export function collectionClosesSilence(
  before: ForensicEvent | undefined,
  after: ForensicEvent | undefined,
): boolean {
  if (after === undefined || !isCollectionRow(after)) return false;
  if (isRebootRow(after)) return false;
  if (before === undefined) return true;
  return !isRebootRow(before) && !isAntiForensicRow(before) && !isStoppedLogServiceRow(before);
}

type CollectionEdgeGrade = Pick<
  TimelineGap,
  "severity" | "corroborated" | "collectionEdge" | "collectionEdgeEventId" | "collectionEdgeLabel"
>;
function collectionEdgeGrade(after: ForensicEvent): CollectionEdgeGrade {
  return {
    severity: "Info",
    corroborated: false,
    collectionEdge: true,
    collectionEdgeEventId: after.id,
    collectionEdgeLabel: collectionEdgeLabel(after),
  };
}

// Classify every gap's edges. Pure: returns new gap objects.
//   • `hostHistory` — the silence opens on a row of a renamed host's pre-provisioning history
//     (gapHostHistory.ts); `historyIds` are those rows.
//   • `attackerEdges` — set on a `betweenWaves` gap when the interval it marks is attacker-graded
//     (activityWaves.ts computes that per interval from the wave contents).
//   • `provisioningEdges` / `provisioningReason` — both bounding rows are servicing artifacts.
//     Two High waves around two idle edge rows are still two visits: attackerEdges wins, so the
//     dwell finding and the waves finding never disagree about the same window.
//   • `severity` / `corroborated` / `rebootEdge` / `scopeBoundary` — on a complete, non-wave gap
//     (#1942, #2606); see gradeCompleteGap. `collectionEdge` (#2684) on any complete gap, wave
//     boundary included (#2688), that collectionClosesSilence reads as the wait before collection.
//     Partial gaps and dwell intervals keep their grade, except a `betweenWaves` gap whose interval
//     activityWaves.ts marks crossScope (#2610): it gets `scopeBoundary` + label and Low, the same
//     as a boundary gap outside a wave, so the panel, the report and the AI gap prompt label it the
//     way the (withheld) finding reads it. Never T1070.
export function classifyGapEdges(
  gaps: readonly TimelineGap[],
  events: readonly ForensicEvent[],
  pattern: WavePattern | null,
  historyIds: ReadonlySet<string> = new Set(),
): TimelineGap[] {
  // Only the gaps' edge ids are looked up; the last row with an id wins, as a full map would (#3672).
  const wantIds = new Set(gaps.flatMap((g) => [g.beforeEventId, g.afterEventId]));
  const byId = new Map<string, ForensicEvent>();
  if (wantIds.size) for (const e of events) if (wantIds.has(e.id)) byId.set(e.id, e);
  // A between-waves gap resumes at wave k's first event; the interval before it is intervals[k-1].
  const gradedByResume = new Map<string, boolean>();
  const crossScopeByResume = new Map<string, string>();
  if (pattern) {
    pattern.waves.slice(1).forEach((w, i) => {
      const iv = pattern.intervals[i];
      gradedByResume.set(w.firstEventId, iv?.attackerGraded === true);
      if (iv?.crossScope) crossScopeByResume.set(w.firstEventId, iv.crossScopeLabel ?? "different scopes");
    });
  }
  const antiForensic = gaps.some((g) => g.complete) && events.some(isAntiForensicRow);
  return gaps.map((g) => {
    const before = byId.get(g.beforeEventId);
    const after = byId.get(g.afterEventId);
    const reasonBefore = before ? provisioningReason(before) : null;
    const reasonAfter = after ? provisioningReason(after) : null;
    const next: TimelineGap = { ...g };
    if (g.complete && !g.betweenWaves) Object.assign(next, gradeCompleteGap(before, after, antiForensic));
    if (historyIds.has(g.beforeEventId)) next.hostHistory = true;
    if (g.betweenWaves) next.attackerEdges = gradedByResume.get(g.afterEventId) === true;
    const crossLabel = g.betweenWaves ? crossScopeByResume.get(g.afterEventId) : undefined;
    if (crossLabel !== undefined) {
      const boundary: Pick<TimelineGap, "severity" | "scopeBoundary" | "scopeBoundaryLabel"> = {
        severity: "Low",
        scopeBoundary: true,
        scopeBoundaryLabel: crossLabel,
      };
      Object.assign(next, boundary);
    } else if (after && g.betweenWaves && g.complete && collectionClosesSilence(before, after)) {
      // A wait of 6h or more before collection (#2688): the same reading as inside one wave.
      Object.assign(next, collectionEdgeGrade(after));
    }
    if (reasonBefore && reasonAfter && !next.attackerEdges) {
      next.provisioningEdges = true;
      next.provisioningReason =
        reasonBefore === reasonAfter ? reasonBefore : `${reasonBefore} → ${reasonAfter}`;
    }
    return next;
  });
}
