// Known unknowns (#165 + investigation-guidance #9): the evidence we'd EXPECT in an intrusion but
// don't yet have — the gaps in the story. Synthesis and hunt suggestions report what the evidence
// shows; this surfaces what it DOESN'T, so the model treats the holes as open questions to
// investigate/hunt instead of glossing over them ("ransomware deployed but no initial-access vector
// identified", "lateral movement seen but no persistence", "a 3h window where every source went
// silent").
//
// #9 made this DIRECT collection instead of only naming a phase: it now returns STRUCTURED items
// (buildKnownUnknownItems) carrying, per uncovered kill-chain phase, a deterministic collection
// directive — WHICH log source / Velociraptor artifact on WHICH host would answer it (TACTIC_EVIDENCE
// + per-tactic host selection). The GET /cases/:id/known-unknowns route and the dashboard "Evidence
// gaps" panel render the same items the synthesis prompt does (renderKnownUnknowns), so the human and
// the model look at one list. Still PURE and OFFLINE — it consolidates signals the codebase already
// derives (gapDetect, tacticForTechniques over findings, adversaryEmulation, hostRanking,
// iocAnchors, evidenceGraph); no new detection, no AI, no I/O. Every line is a LEAD, not proof.

import type { CollectDirective, ForensicEvent, InvestigationState } from "./stateTypes.js";
import { type GapOptions } from "./gapDetect.js";
import { detectGapsWithWaves } from "./activityWaves.js";
import { tacticForTechniques, type IrisTactic } from "./mitreTactics.js";
import type { NextTechnique } from "./adversaryEmulation.js";
import type { PlaybookMatch, PlaybookStepMatch } from "./playbookMatch.js";
import { rankHosts } from "./hostRanking.js";
import { rankConnectiveIocs } from "./iocAnchors.js";
import type { AssetGraph } from "./assetGraph.js";
import { buildEvidenceGraph, type EvidenceGraph } from "./evidenceGraph.js";
import { byEventTime } from "./forensicSort.js";
import type { ImportYieldWarning } from "./importMeta.js";
import { resolveHost, type HostAliasIndex } from "./hostAlias.js";
import { isCloudOnlyCase } from "./cloudOnlyCase.js";
import { evidenceNames, hasNonEvidenceName } from "./evidenceNames.js";

// The kill-chain phases an intrusion usually touches. A case with real (Critical/High) findings that
// has NO finding covering one of these is a conspicuous gap worth calling out ("how did they get
// in?", "where's the persistence?"). Defense Evasion / Discovery / Collection are intentionally
// omitted — their absence is rarely a meaningful lead on its own.
const CORE_TACTICS: readonly IrisTactic[] = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Lateral Movement",
  "Command and Control",
  "Exfiltration",
  "Impact",
];

export interface KnownUnknownsOptions {
  gapOptions?: GapOptions; // forwarded to detectGapsWithWaves
  nextTechniques?: readonly NextTechnique[]; // from adversaryEmulation — caller supplies (needs the offline dataset)
  playbookMatch?: PlaybookMatch | null; // #230 top playbook match — caller supplies (needs the offline catalog)
  yieldWarning?: ImportYieldWarning | null; // source-yield #10 trigger (a): a zero-yield AI import (caller loads importMeta)
  maxGaps?: number; // cap on coverage-gap lines (default 3)
  maxNextTechniques?: number; // cap on likely-next-technique lines (default 5)
  maxPlaybookSteps?: number; // cap on unobserved-playbook-step lines (default 4)
  max?: number; // hard cap on TOTAL bullets in the rendered block (default 10)
  aliasIndex?: HostAliasIndex; // resolve short-name/FQDN spellings onto one host before ranking
}

const DEFAULT_MAX_GAPS = 3;
const DEFAULT_MAX_NEXT = 5;
const DEFAULT_MAX_PLAYBOOK_STEPS = 4;
const DEFAULT_MAX_TOTAL = 10;
const MAX_HOSTS_PER_TACTIC = 3;

export type KnownUnknownKind =
  "uncovered_tactic" | "silence_gap" | "likely_next_technique" | "yield_gap" | "playbook_step";

// One structured gap the case is missing. `collect` carries deterministic "where to look" directives
// (for uncovered_tactic and playbook_step — silence gaps link to the existing Timeline Gaps panel, and
// likely-next techniques are predictive hunt priorities, not a specific collection).
export interface KnownUnknownItem {
  kind: KnownUnknownKind;
  label: string; // the human sentence
  tactic?: IrisTactic; // uncovered_tactic / likely_next_technique / playbook_step
  technique?: { id: string; name?: string }; // likely_next_technique / playbook_step
  window?: { start: string; end: string; durationLabel: string; complete: boolean }; // silence_gap
  playbook?: { name: string; score: number; reference?: string }; // playbook_step
  collect: CollectDirective[]; // deployable collection directives (may be empty)
}

// What log source / Velociraptor artifact would answer "did this kill-chain phase happen". The first
// entry is the PRIMARY (used to build the deploy directive); the rest enrich the human label. Artifact
// names are real Velociraptor built-ins (resolveCollectVql maps them; #8).
interface TacticEvidenceSpec {
  logSource: string;
  artifact?: string;
}
const TACTIC_EVIDENCE: Partial<Record<IrisTactic, readonly TacticEvidenceSpec[]>> = {
  "Initial Access": [
    {
      logSource: "mail-gateway / web-proxy logs + browser history",
      artifact: "Windows.Applications.Chrome.History",
    },
    { logSource: "VPN / RDP-gateway auth logs" },
  ],
  Execution: [
    { logSource: "Security.evtx 4688 + Sysmon EID 1 (process creation)", artifact: "Windows.EventLogs.Evtx" },
  ],
  Persistence: [
    {
      logSource: "scheduled tasks / services / run keys / WMI subscriptions",
      artifact: "Windows.Persistence.PermanentWMIEvents",
    },
  ],
  "Privilege Escalation": [
    { logSource: "Security.evtx 4672/4673 + token/UAC events", artifact: "Windows.EventLogs.Evtx" },
  ],
  "Lateral Movement": [
    {
      logSource: "Security.evtx 4624 type-3/10 + 4648 (network/RDP logon)",
      artifact: "Windows.EventLogs.Evtx",
    },
  ],
  "Command and Control": [
    { logSource: "DNS + web-proxy logs for the connective IOCs", artifact: "Windows.Network.Netstat" },
  ],
  Exfiltration: [
    { logSource: "SRUM network-usage + USN journal for staged archives", artifact: "Windows.Forensics.SRUM" },
  ],
  Impact: [
    {
      logSource: "Security.evtx + VSS/backup-deletion + ransom-note artifacts",
      artifact: "Windows.EventLogs.Evtx",
    },
  ],
  // The three below are NOT in CORE_TACTICS — their absence is rarely a lead on its own, so they
  // never raise an "uncovered phase". They are here because a PLAYBOOK step can land on them (#230):
  // once a named chain says credential theft happened at this point, "no LSASS-access telemetry" is
  // a specific, collectable gap rather than a generic observation.
  "Credential Access": [
    {
      logSource: "Sysmon EID 10 LSASS access + Security.evtx 4656/4663 on lsass.exe",
      artifact: "Windows.EventLogs.Evtx",
    },
  ],
  Discovery: [
    {
      logSource: "Security.evtx 4688 + Sysmon EID 1 for net/nltest/AdFind-style enumeration",
      artifact: "Windows.EventLogs.Evtx",
    },
  ],
  "Defense Evasion": [
    {
      logSource: "Security.evtx 1102 / Sysmon EID 1 for AV-tamper + log-clear activity",
      artifact: "Windows.EventLogs.Evtx",
    },
  ],
};

function uniq(arr: readonly (string | undefined)[]): string[] {
  return [...new Set(arr.filter((s): s is string => !!s && s.trim().length > 0))];
}

function earliestAsset(scopedEvents: readonly ForensicEvent[]): string | undefined {
  const dated = [...scopedEvents].sort(byEventTime);
  return dated.find((e) => !!e.asset)?.asset;
}

// Host endpoints of lateral_move edges (the hosts a pivot ran between). Host node ids are
// "host:<name>"; we read the node label to preserve the display case. A shared-account edge runs
// account → host, so only HOST nodes count — an account name is not a collection target (#3024).
function lateralHosts(state: InvestigationState, prebuilt?: EvidenceGraph): string[] {
  const graph = prebuilt ?? buildEvidenceGraph(state);
  const labelById = new Map(
    graph.nodes.filter((n) => n.kind === "host").map((n) => [n.id, n.label] as const),
  );
  const out: string[] = [];
  for (const e of graph.edges) {
    if (e.type !== "lateral_move") continue;
    for (const id of [e.source, e.target]) {
      const label = labelById.get(id);
      if (label) out.push(label);
    }
  }
  return uniq(out);
}

/**
 * What connectiveHosts would otherwise build itself (#3664): the RAW asset graph of the state
 * (buildAssetGraph(state), no alias index: this branch resolves aliases afterwards, see below) and
 * the corroboration maps over (state.iocs, state.forensicTimeline). The playbook derive builds them
 * once, in slices. Anything else gives a different answer.
 */
export interface ConnectiveInputs {
  graph: AssetGraph;
  sources: Record<string, string[]>;
  independent: Record<string, number>;
}

/**
 * What the collect directives would otherwise build themselves, when a caller built it ahead (in
 * slices): `connective` for the C2 branch (see ConnectiveInputs) and `evidenceGraph` for the Lateral
 * Movement branch (#3667), which is buildEvidenceGraph(state) of the same state, no window. Anything
 * else gives a different answer.
 */
export interface CollectPrebuilt {
  connective?: ConnectiveInputs;
  evidenceGraph?: EvidenceGraph;
}

// Hosts touched by the case's connective (cross-host / multi-tool) IOCs — where a C2 channel would show.
function connectiveHosts(state: InvestigationState, prebuilt?: ConnectiveInputs): string[] {
  const out: string[] = [];
  for (const a of rankConnectiveIocs(state, state.forensicTimeline, { max: 20, ...prebuilt }))
    out.push(...a.hosts);
  return uniq(out);
}

// The hosts to point an uncovered-tactic collection at, tactic-specific where the case's own structure
// says where to look, else the top signal-carrying hosts. Always non-empty when the case has any host.
//
// Three of the four branches (earliestAsset / lateralHosts / connectiveHosts) read RAW host names —
// threading an aliasIndex into each of them separately (and into buildEvidenceGraph, which doesn't
// accept one) is out of scope, so instead every branch is resolved through the SAME aliasIndex at this
// one return point, collapsing a merged host ("WIN11" / "WIN11.windomain.local") onto one spelling
// before anything downstream sees it. `topHosts` is the exception: callers already build it via
// rankHosts(state, { aliasIndex }), so it arrives pre-resolved — resolving it again here is a no-op
// (resolveHost is idempotent on an already-canonical name), never a double-transform.
//
// MUST resolve+dedupe BEFORE the MAX_HOSTS_PER_TACTIC slice, not after: slicing first can capture both
// spellings of one merged host, which then collapse into a single entry post-slice and silently drop a
// distinct host that would otherwise have made the cut. Resolving first means the slice always picks
// MAX_HOSTS_PER_TACTIC *distinct* hosts (when that many exist), never fewer.
function targetHostsForTactic(
  tactic: IrisTactic,
  state: InvestigationState,
  scopedEvents: readonly ForensicEvent[],
  topHosts: readonly string[],
  aliasIndex?: HostAliasIndex,
  prebuilt?: CollectPrebuilt,
): string[] {
  const resolve = (raw: string): string => (aliasIndex ? resolveHost(aliasIndex, raw) : raw);
  const resolveUniq = (hosts: readonly (string | undefined)[]): string[] =>
    uniq(hosts.map((h) => (h ? resolve(h) : h)));

  const fallback = resolveUniq(topHosts).slice(0, MAX_HOSTS_PER_TACTIC);
  switch (tactic) {
    case "Initial Access":
      return resolveUniq([earliestAsset(scopedEvents), ...topHosts]).slice(0, MAX_HOSTS_PER_TACTIC);
    case "Lateral Movement": {
      const l = resolveUniq(lateralHosts(state, prebuilt?.evidenceGraph));
      return (l.length ? l : fallback).slice(0, MAX_HOSTS_PER_TACTIC);
    }
    case "Command and Control": {
      const c = resolveUniq(connectiveHosts(state, prebuilt?.connective));
      return (c.length ? c : fallback).slice(0, MAX_HOSTS_PER_TACTIC);
    }
    default:
      return fallback;
  }
}

// The deployable collection directives for one uncovered tactic: the primary artifact on each target
// host, expected-outcome set to the phase it would confirm. Empty when the tactic has no evidence spec
// or the case has no host to point at. `aliasIndex` is optional and trailing so every existing
// positional call site keeps compiling untouched; omitted, host names pass through completely raw (see
// targetHostsForTactic — resolveHost lowercases even with an empty index, so this must stay a true
// no-op rather than resolve through an implicit empty one).
export function tacticCollectDirectives(
  tactic: IrisTactic,
  state: InvestigationState,
  scopedEvents: readonly ForensicEvent[],
  topHosts: readonly string[],
  aliasIndex?: HostAliasIndex,
  prebuilt?: CollectPrebuilt,
): CollectDirective[] {
  const specs = TACTIC_EVIDENCE[tactic];
  if (!specs || !specs.length) return [];
  const primary = specs[0];
  const hosts = targetHostsForTactic(tactic, state, scopedEvents, topHosts, aliasIndex, prebuilt);
  return hosts.map((host) => ({
    host,
    logSource: primary.logSource,
    ...(primary.artifact ? { artifact: primary.artifact } : {}),
    expectedOutcome: `evidence of ${tactic} (currently unexplained by any finding)`,
  }));
}

/** One tactic's collect directives, as tacticCollectDirectives gives them for this build. */
export type TacticDirectives = (tactic: IrisTactic) => readonly CollectDirective[];

// One tacticCollectDirectives call per tactic per build (#3666), shared by the uncovered-phase items
// and the playbook-step items. tacticCollectDirectives is pure, so the memo only removes repeat work.
// Not playbook.ts's memoDirectives: that one passes state.forensicTimeline as the scoped events, and
// here they are the scope- and false-positive-filtered list Initial Access reads (earliestAsset).
export function memoTacticDirectives(
  state: InvestigationState,
  scopedEvents: readonly ForensicEvent[],
  topHosts: readonly string[],
  aliasIndex?: HostAliasIndex,
  prebuilt?: CollectPrebuilt,
): TacticDirectives {
  const cache = new Map<IrisTactic, readonly CollectDirective[]>();
  return (tactic) => {
    const hit = cache.get(tactic);
    if (hit) return hit;
    const dirs = tacticCollectDirectives(tactic, state, scopedEvents, topHosts, aliasIndex, prebuilt);
    cache.set(tactic, dirs);
    return dirs;
  };
}

// Each item gets its own directive array and objects, as it did before the memo: two items never
// share one, so a caller that edits one item's list cannot change another's.
function copyDirectives(dirs: readonly CollectDirective[]): CollectDirective[] {
  return dirs.map((d) => ({ ...d }));
}

/**
 * What buildKnownUnknownItems computes before it builds items (#3666), when the caller already
 * computed it over this state and these options: buildKnownUnknownItemsYielding does, in slices. One
 * options bag, so a later prebuilt input (an evidence graph, #3667) is a new field, not a new argument.
 */
export interface KnownUnknownsPrebuilt {
  /** rankHosts(state, { aliasIndex: opts.aliasIndex }).topHosts */
  topHosts: readonly string[];
  /** memoTacticDirectives(state, scopedEvents, topHosts, opts.aliasIndex, prebuilt?) */
  directivesFor: TacticDirectives;
}

// The tactics whose collect directives buildKnownUnknownItems asks for, in the order it asks: the
// uncovered core phases (not on a cloud-only case, which gets no host directive), then the tactic of
// each listed missing playbook step (those are asked for on a cloud-only case too).
export function directiveTactics(
  state: InvestigationState,
  scopedEvents: readonly ForensicEvent[],
  opts: KnownUnknownsOptions = {},
): IrisTactic[] {
  const cloudOnly = isCloudOnlyCase({ events: scopedEvents });
  const out: IrisTactic[] = cloudOnly ? [] : uncoveredCoreTactics(state);
  for (const s of missingPlaybookSteps(opts)) if (s.tactic) out.push(s.tactic);
  return [...new Set(out)];
}

function missingPlaybookSteps(opts: KnownUnknownsOptions): PlaybookStepMatch[] {
  const pb = opts.playbookMatch;
  if (!pb) return [];
  const maxSteps = Math.max(0, opts.maxPlaybookSteps ?? DEFAULT_MAX_PLAYBOOK_STEPS);
  return pb.steps.filter((x) => x.status === "missing").slice(0, maxSteps);
}

// The core kill-chain phases with NO covering finding — only once the case has a real (Critical/High)
// finding, so a low-signal case doesn't spuriously claim "missing initial access". Pure over state.
export function uncoveredCoreTactics(state: InvestigationState): IrisTactic[] {
  const serious = state.findings.some((f) => f.severity === "Critical" || f.severity === "High");
  if (!serious) return [];
  const covered = new Set<IrisTactic>();
  for (const f of state.findings) {
    const tac = tacticForTechniques(f.mitreTechniques ?? [], `${f.title} ${f.description}`);
    if (tac) covered.add(tac);
  }
  return CORE_TACTICS.filter((t) => !covered.has(t));
}

// A human label for one uncovered tactic, including its evidence hint (what to collect).
function uncoveredTacticLabel(tactic: IrisTactic): string {
  const specs = TACTIC_EVIDENCE[tactic];
  const where = specs?.map((s) => s.logSource).join("; ");
  return `No finding yet explains ${tactic}${where ? ` — collect ${where}` : ""}.`;
}

// The tenant logs that would answer each phase on a cloud-only case (#2555). No artifact: there is no
// host to deploy to. Execution is absent on purpose — a process on a host has no tenant-log meaning.
const CLOUD_TACTIC_EVIDENCE: Partial<Record<IrisTactic, string>> = {
  "Initial Access":
    "Entra sign-in logs and UAL UserLoggedIn / UserLoginFailed (source IPs, user agents, MFA)",
  Persistence:
    "inbox/transport rules, mail forwarding, OAuth consents, new accounts and role grants in the UAL",
  "Privilege Escalation": "directory role assignments and app-role grants in the Entra audit log / UAL",
  "Lateral Movement":
    "internal mail sent from the account and access to other mailboxes or SharePoint sites in the UAL",
  "Command and Control":
    "sign-in source IPs and user agents (attacker infrastructure) in the Entra sign-in logs",
  Exfiltration:
    "MailItemsAccessed, FileDownloaded / FileSyncDownloaded and message trace for the incident window",
  Impact: "mass delete (HardDelete / SoftDelete), sharing changes and sent-mail fraud in the UAL",
};

function cloudTacticLabel(tactic: IrisTactic): string {
  return `No finding yet explains ${tactic} — review ${CLOUD_TACTIC_EVIDENCE[tactic]}.`;
}

// One uncovered-phase item per core tactic. A cloud-only case gets the tenant-log wording, no host
// directive, and skips the phases with no tenant-log meaning.
function uncoveredTacticItems(
  state: InvestigationState,
  directivesFor: TacticDirectives,
  cloudOnly: boolean,
): KnownUnknownItem[] {
  const tactics = uncoveredCoreTactics(state);
  if (cloudOnly) {
    return tactics
      .filter((t) => !!CLOUD_TACTIC_EVIDENCE[t])
      .map((tactic) => ({ kind: "uncovered_tactic", tactic, label: cloudTacticLabel(tactic), collect: [] }));
  }
  return tactics.map((tactic) => ({
    kind: "uncovered_tactic",
    tactic,
    label: uncoveredTacticLabel(tactic),
    collect: copyDirectives(directivesFor(tactic)),
  }));
}

// Source-yield trigger (c) (investigation-guidance #10): the case carries network telemetry (Zeek /
// proxy / firewall / netflow) but NO endpoint-detector feed (EDR / Sigma / AV / EVTX-rule engine), so
// on-host execution/persistence is likely invisible. A soft LEAD, gated on a real finding so a quiet
// case doesn't nag. Heuristic over event sources/artifact names; conservative (needs net present AND
// detector fully absent). "" when it doesn't apply.
const NETWORK_TELEMETRY_RE =
  /zeek|\bbro\b|conn\.log|proxy|squid|bluecoat|firewall|netflow|\bflow\b|\bpcap\b|http[_-]?access/i;
const DETECTOR_RE =
  /sigma|\bedr\b|velociraptor|\bthor\b|crowdstrike|defender|carbonblack|sentinel|hayabusa|chainsaw|\byara\b|antivirus|\bav\b|snort|suricata|\bids\b|sysmon|evtx|security\.evtx|windows event/i;

function sourceText(e: ForensicEvent): string {
  return `${(e.sources ?? []).join(" ")} ${e.artifactName ?? ""} ${e.description ?? ""}`;
}

// #4208: a transcript's computer name and command text, or a scan template's name, are not telemetry.
function networkText(e: ForensicEvent): string {
  if (hasNonEvidenceName(e)) return "";
  return `${evidenceNames(e).join(" ")} ${e.description ?? ""}`;
}

export function networkTelemetryWithoutDetector(state: InvestigationState): string | null {
  const serious = state.findings.some((f) => f.severity === "Critical" || f.severity === "High");
  if (!serious) return null;
  let hasNet = false;
  let hasDetector = false;
  for (const e of state.forensicTimeline ?? []) {
    const t = sourceText(e);
    if (!hasNet && NETWORK_TELEMETRY_RE.test(networkText(e))) hasNet = true;
    if (!hasDetector && DETECTOR_RE.test(t)) hasDetector = true;
    if (hasNet && hasDetector) return null;
  }
  if (hasNet && !hasDetector) {
    return "Network telemetry is present but NO endpoint-detector feed (EDR / Sigma / Sysmon / EVTX rules) — on-host execution and persistence may be invisible; collect endpoint detections on the active hosts to corroborate the network activity.";
  }
  return null;
}

// The STRUCTURED known-unknowns for a case: uncovered kill-chain phases (each with a collection
// directive), silence gaps, source-yield gaps, and lookalike-actor likely-next techniques. Pure + offline.
export function buildKnownUnknownItems(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  opts: KnownUnknownsOptions = {},
  prebuilt?: KnownUnknownsPrebuilt,
): KnownUnknownItem[] {
  const topHosts = prebuilt?.topHosts ?? rankHosts(state, { aliasIndex: opts.aliasIndex }).topHosts;
  const directivesFor =
    prebuilt?.directivesFor ?? memoTacticDirectives(state, scopedEvents, topHosts, opts.aliasIndex);

  // 1. Uncovered ATT&CK phases — one item per phase, each carrying its collection directive.
  // A tenant-log case has no host to collect from (#2555): no Windows wording, no endpoint-feed nag.
  const cloudOnly = isCloudOnlyCase({ events: scopedEvents });
  const items: KnownUnknownItem[] = uncoveredTacticItems(state, directivesFor, cloudOnly);

  // 2. Coverage gaps — silent windows (complete = every source dark, the strongest log-tampering
  //    lead). No `collect` here: the dashboard links these to the existing Timeline Gaps panel, which
  //    already owns the shadow-artifact deploy UI.
  // A dwell interval between two benign bursts is a panel row, not an unknown to chase (#1503):
  // listed here it reads "collection gap or cleared logs?" straight into the synthesis prompt.
  // The wait before collection (#2684) is not an unknown either: the silence ends on our own row.
  const gaps = detectGapsWithWaves(scopedEvents, opts.gapOptions).gaps.filter(
    (g) => (!g.betweenWaves || g.attackerEdges) && !g.collectionEdge,
  );
  const maxGaps = Math.max(0, opts.maxGaps ?? DEFAULT_MAX_GAPS);
  const orderedGaps = [...gaps.filter((g) => g.complete), ...gaps.filter((g) => !g.complete)].slice(
    0,
    maxGaps,
  );
  for (const g of orderedGaps) {
    const who = g.complete ? "ALL sources silent" : `silent: ${g.silentSources.join(", ") || "some sources"}`;
    // A reboot at the edge explains the silence (#1942); asking "cleared logs?" would steer the reader.
    // Likewise a gap between two separate cloud accounts/tenants (#2606): two log sources, not one hole.
    const ask = g.rebootEdge
      ? "a reboot or shutdown bounds it"
      : g.scopeBoundary
        ? "the edges sit in separate accounts/tenants"
        : "collection gap or cleared logs?";
    items.push({
      kind: "silence_gap",
      label: `No telemetry from ${g.startTimestamp} to ${g.endTimestamp} (${g.durationLabel}; ${who}) — ${ask}`,
      window: {
        start: g.startTimestamp,
        end: g.endTimestamp,
        durationLabel: g.durationLabel,
        complete: g.complete,
      },
      collect: [],
    });
  }

  // 3. Source-yield gaps (investigation-guidance #10) — a source the case has but can't SEE.
  //    (a) a large file that produced ZERO events via AI triage (caller supplies the classified
  //    warning from importMeta — the northpeak proxy-log failure); (b) network telemetry present but no
  //    endpoint-detector feed. Both are coverage blind spots: the collection ran, the signal didn't land.
  if (opts.yieldWarning) {
    const w = opts.yieldWarning;
    const phases = w.inferredPhases.length
      ? ` This source would typically evidence ${w.inferredPhases.join(", ")}.`
      : "";
    items.push({ kind: "yield_gap", label: `${w.message}.${phases}`, collect: [] });
  }
  const netGap = cloudOnly ? null : networkTelemetryWithoutDetector(state);
  if (netGap) items.push({ kind: "yield_gap", label: netGap, collect: [] });

  // 4. Unobserved playbook steps (#230) — the case's technique sequence resembles a published
  //    playbook, but these steps of it were never evidenced. That is a sharper gap than an uncovered
  //    tactic: it names the specific stage the chain implies happened but nothing recorded, with the
  //    same deterministic collection directive. `out-of-order` steps are deliberately excluded — the
  //    evidence EXISTS there, only the ordering is off, which is a chronology question (clock skew,
  //    collection lag) rather than something to go collect.
  const pb = opts.playbookMatch;
  if (pb) {
    const where = pb.scope === "host" && pb.host ? ` on ${pb.host}` : "";
    for (const s of missingPlaybookSteps(opts)) {
      items.push({
        kind: "playbook_step",
        ...(s.tactic ? { tactic: s.tactic } : {}),
        technique: { id: s.step.technique, name: s.step.name },
        playbook: { name: pb.name, score: pb.score, ...(pb.reference ? { reference: pb.reference } : {}) },
        label:
          `Not observed: ${s.step.technique} (${s.step.name})${s.tactic ? ` [${s.tactic}]` : ""} — ` +
          `a step of the ${pb.name} playbook, which this case${where} otherwise matches ${pb.score}%. ` +
          `Either it did not happen, or the evidence for it was not collected.`,
        collect: s.tactic ? copyDirectives(directivesFor(s.tactic)) : [],
      });
    }
  }

  // 5. Likely-next techniques — what lookalike actors use that this case hasn't shown (predictive hunt
  //    priorities; statistical similarity, NOT attribution). Caller supplies them.
  const maxNext = Math.max(0, opts.maxNextTechniques ?? DEFAULT_MAX_NEXT);
  for (const nt of (opts.nextTechniques ?? []).slice(0, maxNext)) {
    items.push({
      kind: "likely_next_technique",
      tactic: nt.tactic as IrisTactic,
      technique: { id: nt.id, name: nt.name },
      label: `Not yet observed: ${nt.id}${nt.name ? ` (${nt.name})` : ""} [${nt.tactic}] — used by ${nt.groupCount} lookalike group(s).`,
      collect: [],
    });
  }

  return items;
}

// Render the known-unknowns items as the synthesis-prompt preamble block (or "" when none). Combines
// the per-tactic uncovered items into ONE bullet (the model reads phases as a set), keeps gaps + next
// as their own lines, and caps the total. This is what the prompt path used to build directly, so the
// human panel and the model see the same underlying items.
export function renderKnownUnknowns(
  items: readonly KnownUnknownItem[],
  max: number = DEFAULT_MAX_TOTAL,
): string {
  const bullets: string[] = [];

  const uncovered = items
    .filter((i) => i.kind === "uncovered_tactic")
    .map((i) => i.tactic)
    .filter(Boolean) as IrisTactic[];
  if (uncovered.length) bullets.push(`No finding yet explains these ATT&CK phases: ${uncovered.join(", ")}.`);

  for (const i of items) {
    if (
      i.kind === "silence_gap" ||
      i.kind === "likely_next_technique" ||
      i.kind === "yield_gap" ||
      i.kind === "playbook_step"
    ) {
      bullets.push(i.label);
    }
  }

  if (!bullets.length || max <= 0) return "";
  const capped = bullets.slice(0, max);
  return (
    "KNOWN UNKNOWNS / OPEN GAPS (evidence we'd expect in an intrusion but don't yet have — treat each " +
    "as an open question to investigate or hunt; an absence is a lead, not proof):\n" +
    capped.map((b) => `- ${b}`).join("\n") +
    "\n\n"
  );
}

// Backward-compatible text builder: structured items → prompt block. Existing callers keep working.
export function buildKnownUnknowns(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  opts: KnownUnknownsOptions = {},
): string {
  return renderKnownUnknowns(
    buildKnownUnknownItems(state, scopedEvents, opts),
    opts.max ?? DEFAULT_MAX_TOTAL,
  );
}
