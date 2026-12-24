// Pure mappers: Companion investigation data → DFIR-IRIS request bodies and note markdown.
// No I/O — every function is deterministic and unit-tested. The orchestrator (irisPush.ts)
// wires these to the live IrisClient. IRIS type IDs vary per install, so callers pass a
// resolved name→id map (built at runtime from the client's iocTypeMap/assetTypeMap).

import type {
  InvestigationState,
  IOC,
  IocEnrichment,
  ForensicEvent,
  Severity,
  Finding,
  Technique,
  InvestigationQuestion,
  NextStep,
  Thread,
} from "../../analysis/stateTypes.js";
import type { GraphAsset } from "../../analysis/assetGraph.js";
import type { ReportMeta } from "../../reports/reportMeta.js";
import { oneLineMd, reportQuestionText } from "../../reports/mdText.js";
import { malwareFamilies } from "../../reports/stixMalwareFamilies.js";
import type { IrisAssetBody, IrisIocBody, IrisEventBody, IrisTaskBody } from "./irisClient.js";
import type { PlaybookTask, PlaybookStatus } from "../../analysis/playbook.js";
import { tacticForTechniques } from "../../analysis/mitreTactics.js";
import { attackTechniqueMd, attackTechniqueUrl } from "../../analysis/attack.js";
import { mostRestrictive, hasUnmarkedOrUnrecognized, atLeastAsRestrictive } from "../../analysis/tlp.js";
import type { TlpLabel } from "../../analysis/stateTypes.js";

export const CLIENT_REPORTED_LINE =
  "Client-reported: value read from a sender-controlled header (X-Originating-IP / Received hop), not an observed network fact.";
// #1471 finding 6: a value read out of free text (#1461 network, #1459 hash). One line for both
// types — the IRIS IOC type sits beside it, so the reader knows which half applies.
export const MENTIONED_LINE =
  "Mentioned: value read from free text (a command line, a script block, a log message), not observed by a sensor — no network record / no file with this hash.";

const TAG = "dfir-companion";

// ---- dates -----------------------------------------------------------------

// IRIS timeline wants `%Y-%m-%dT%H:%M:%S.%f` (microseconds, NO trailing Z / offset; the tz is
// carried separately in event_tz). We normalize to UTC and report event_tz "+00:00".
export function irisEventDate(iso: string): string | null {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString().slice(0, -1) + "000"; // "...123Z" → "...123000"
}

// ---- IOCs ------------------------------------------------------------------

// Candidate IRIS type names (MISP taxonomy) for a Companion IOC, most-specific first.
function iocTypeCandidates(ioc: IOC): string[] {
  switch (ioc.type) {
    case "ip":
      return ["ip-dst", "ip-src", "ip"];
    case "domain":
      return ["domain", "hostname"];
    case "url":
      return ["url", "uri"];
    case "hash": {
      const hex = ioc.value.replace(/[^a-f0-9]/gi, "");
      if (hex.length === 32) return ["md5"];
      if (hex.length === 40) return ["sha1"];
      if (hex.length === 64) return ["sha256"];
      if (hex.length === 128) return ["sha512"];
      return ["sha256", "sha1", "md5"];
    }
    case "file":
      return ["filename"];
    case "process":
      return ["filename", "process-state"];
    case "other":
      return ["other", "text", "comment"];
    default:
      return ["other"];
  }
}

export function resolveIocTypeId(ioc: IOC, typeMap: ReadonlyMap<string, number>): number | undefined {
  for (const name of iocTypeCandidates(ioc)) {
    const id = typeMap.get(name);
    if (id !== undefined) return id;
  }
  return undefined;
}

const VERDICT_ORDER = ["malicious", "suspicious", "harmless", "unknown"];
function worstVerdict(enrichments: readonly IocEnrichment[]): string | undefined {
  let best: string | undefined;
  for (const e of enrichments) {
    if (best === undefined || VERDICT_ORDER.indexOf(e.verdict) < VERDICT_ORDER.indexOf(best))
      best = e.verdict;
  }
  return best;
}

// IRIS's own real tlp_id scale (#933 item 21), verified against IRIS's own public source
// (dfir-iris/iris-web's post_init.py, create_safe_tlp() insertion order) — 1-indexed by
// insertion, not guessed. `2` (amber) is this codebase's own existing default for an IOC whose
// evidence never carried any real marking — unchanged behavior, not something this item asks to
// revisit.
const IRIS_TLP_ID: Record<TlpLabel, number> = { RED: 1, AMBER: 2, GREEN: 3, CLEAR: 4, AMBER_STRICT: 5 };
const IRIS_DEFAULT_TLP_ID = 2; // amber

// The real tlp_id for an IOC, computed from its own linked events' sharingMarking (via
// IOC.extractedFrom — the same authoritative link iocProvenanceChain.ts already uses; the
// approximate value-match fallback that function also has is deliberately NOT used here, since a
// guessed link is the wrong foundation for a sharing-restriction decision).
//
// Floors at amber whenever some linked evidence carries no marking at all or an unrecognized
// one — but a floor is a MINIMUM, not a replacement: an Ollama code review caught an earlier
// version of this function that unconditionally returned the amber default in that case, which
// silently LOOSENED a genuinely RED- or AMBER_STRICT-marked IOC down to amber the moment any
// OTHER linked event happened to be unmarked. `atLeastAsRestrictive` keeps whichever of the real
// strictest label and amber is more restrictive.
export function resolveIocTlpId(ioc: IOC, eventById: ReadonlyMap<string, ForensicEvent>): number {
  const markings = (ioc.extractedFrom ?? []).map((id) => eventById.get(id)?.sharingMarking);
  const strictest = mostRestrictive(markings);
  if (!strictest) return IRIS_DEFAULT_TLP_ID; // nothing rankable at all — unchanged default
  const label = hasUnmarkedOrUnrecognized(markings) ? atLeastAsRestrictive(strictest, "AMBER") : strictest;
  return IRIS_TLP_ID[label];
}

// Providers whose tags only describe the network or the file (country, owner, ports). They go last.
const CONTEXT_SOURCES = new Set(["GeoIP", "AbuseIPDB", "Shodan", "WHOIS", "Reverse DNS", "Hashlookup"]);

// IRIS splits ioc_tags on commas, so a comma inside one tag is replaced.
// Families first, then other intel tags, then context, so the cap never drops a family for context.
function irisEnrichTags(enr: readonly IocEnrichment[]): string[] {
  const families = enr.flatMap((e) => malwareFamilies(e));
  const intel = enr.filter((e) => !CONTEXT_SOURCES.has(e.source)).flatMap((e) => e.tags ?? []);
  const context = enr.filter((e) => CONTEXT_SOURCES.has(e.source)).flatMap((e) => e.tags ?? []);
  const safe = [...families, ...intel, ...context].map((t) => t.replace(/\s*,\s*/g, ";").trim());
  return [...new Set(safe.filter(Boolean))].slice(0, 5);
}

// Build an IRIS add-ioc body, or null when no IRIS type matches (caller records it as skipped).
export function mapIoc(
  ioc: IOC,
  typeMap: ReadonlyMap<string, number>,
  eventById: ReadonlyMap<string, ForensicEvent>,
): IrisIocBody | null {
  const typeId = resolveIocTypeId(ioc, typeMap);
  if (typeId === undefined) return null;

  const enr = ioc.enrichments ?? [];
  const verdict = worstVerdict(enr);
  const enrichTags = irisEnrichTags(enr);
  const tags = [
    TAG,
    ioc.type,
    ...(ioc.provenance === "client-reported" ? ["client-reported"] : []),
    ...(ioc.provenance === "mentioned" ? ["mentioned"] : []),
    ...(verdict ? [verdict] : []),
    ...enrichTags,
  ];

  return {
    ioc_value: ioc.value,
    ioc_type_id: typeId,
    ioc_tlp_id: resolveIocTlpId(ioc, eventById),
    ioc_description: iocDescription(ioc, enr),
    ioc_tags: [...new Set(tags)].join(","),
  };
}

// The IOC description: the intel block when there is one, else a one-line sighting. The
// provenance line is said FIRST on both branches (#1266) — "Observed by" would otherwise be
// exactly the wrong claim for a value read from a sender-controlled header. A mentioned value
// (#1471) goes further: the sighting sentence itself says "Mentioned in free text", because
// "Observed by DFIR Companion" under a line that denies observation contradicts itself.
function iocDescription(ioc: IOC, enr: readonly IocEnrichment[]): string {
  const intelLines = enr.map(
    (e) => `- ${e.source}: ${e.verdict}${e.score ? ` (${e.score})` : ""}${e.link ? ` ${e.link}` : ""}`,
  );
  const mentioned = ioc.provenance === "mentioned";
  const base = intelLines.length
    ? `Threat intel:\n${intelLines.join("\n")}`
    : mentioned
      ? `Mentioned in free text (first seen ${ioc.firstSeen}).`
      : `Observed by DFIR Companion (first seen ${ioc.firstSeen}).`;
  if (ioc.provenance === "client-reported") return `${CLIENT_REPORTED_LINE}\n${base}`;
  return mentioned ? `${MENTIONED_LINE}\n${base}` : base;
}

// ---- assets ----------------------------------------------------------------

function assetTypeCandidates(asset: GraphAsset): string[] {
  switch (asset.type) {
    case "host":
      return ["windows - computer", "windows - server", "linux - computer"];
    case "account":
      return /[\\@]/.test(asset.name) ? ["windows account - ad", "account"] : ["account"];
    default:
      return ["account"];
  }
}

export function resolveAssetTypeId(
  asset: GraphAsset,
  typeMap: ReadonlyMap<string, number>,
): number | undefined {
  for (const name of assetTypeCandidates(asset)) {
    const id = typeMap.get(name);
    if (id !== undefined) return id;
  }
  return undefined;
}

const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

export function mapAsset(asset: GraphAsset, typeMap: ReadonlyMap<string, number>): IrisAssetBody | null {
  const typeId = resolveAssetTypeId(asset, typeMap);
  if (typeId === undefined) return null;

  const body: IrisAssetBody = {
    asset_name: asset.name,
    asset_type_id: typeId,
    analysis_status_id: 1,
    asset_description: `DFIR Companion: ${asset.compromised ? "compromised" : "observed"}; max severity ${asset.maxSeverity}; ${asset.eventCount} event(s); ${asset.iocIds.length} linked IoC(s).`,
    asset_compromise_status_id: asset.compromised ? 1 : 3, // 1 compromised, 3 unknown
    asset_tags: [TAG, asset.maxSeverity.toLowerCase(), asset.type].join(","),
  };
  if (IP_RE.test(asset.name)) body.asset_ip = asset.name;
  else if (asset.type === "host" && asset.name.includes(".")) body.asset_domain = asset.name;
  return body;
}

// ---- timeline --------------------------------------------------------------

const SEV_COLOR: Record<Severity, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#3b82f6",
  Info: "#6b7280",
};

function firstLine(s: string): string {
  return (s.split(/\r?\n/)[0] ?? s).trim();
}

// IRIS event_title is an unbounded Text column, so we keep the full first line; we only trim
// a runaway one-line description (on a word boundary, with an ellipsis) to keep the row sane.
function eventTitle(description: string, max = 300): string {
  const line = firstLine(description);
  if (line.length <= max) return line || "(event)";
  const cut = line.slice(0, max);
  const lastSpace = cut.lastIndexOf(" ");
  return (lastSpace > max * 0.6 ? cut.slice(0, lastSpace) : cut).trimEnd() + "…";
}

// Resolve which IRIS IOC ids an event references: by structured hash/path/process fields, by
// value appearing in the description, and (extraValues) by IOCs linked through the event's
// findings — all looked up in a lowercased value→id map of already-created IOCs.
function eventIocIds(
  event: ForensicEvent,
  iocByValue: ReadonlyMap<string, number>,
  extraValues: readonly string[] = [],
): number[] {
  const ids = new Set<number>();
  const tryAdd = (v?: string) => {
    if (v) {
      const id = iocByValue.get(v.toLowerCase());
      if (id !== undefined) ids.add(id);
    }
  };
  tryAdd(event.sha256);
  tryAdd(event.md5);
  tryAdd(event.path);
  if (event.path) tryAdd(event.path.split(/[\\/]/).pop());
  tryAdd(event.processName);
  for (const v of extraValues) tryAdd(v);
  const desc = event.description.toLowerCase();
  for (const [value, id] of iocByValue) if (value.length >= 5 && desc.includes(value)) ids.add(id);
  return [...ids];
}

export interface MapEventContext {
  assetByName: ReadonlyMap<string, number>; // lowercased asset name → iris asset id
  iocByValue: ReadonlyMap<string, number>; // lowercased ioc value → iris ioc id
  categoryByName?: ReadonlyMap<string, number>; // lowercased IRIS event-category name → id (MITRE tactics)
  findingIocValues?: (event: ForensicEvent) => string[]; // IOC values linked to the event via its findings
}

// Build an IRIS add-event body, or null when the event has no parseable timestamp. The event
// category (MITRE tactic) is auto-assigned from the event's techniques/description.
export function mapEvent(event: ForensicEvent, ctx: MapEventContext): IrisEventBody | null {
  const date = irisEventDate(event.timestamp);
  if (!date) return null;

  const tactic = tacticForTechniques(event.mitreTechniques, event.description);
  const categoryId = (tactic && ctx.categoryByName?.get(tactic.toLowerCase())) ?? 1; // 1 = Unspecified

  const parts: string[] = [event.description];
  if (event.count && event.count > 1)
    parts.push(`Occurrences: ${event.count}${event.endTimestamp ? ` (until ${event.endTimestamp})` : ""}`);
  if (event.asset) parts.push(`Asset: ${event.asset}`);
  if (event.sources?.length) parts.push(`Sources: ${event.sources.join(", ")}`);
  if (event.sha256) parts.push(`SHA256: ${event.sha256}`);
  if (event.md5) parts.push(`MD5: ${event.md5}`);
  if (event.path) parts.push(`Path: ${event.path}`);
  if (event.mitreTechniques?.length) parts.push(`MITRE: ${event.mitreTechniques.join(", ")}`);

  const assetIds = event.asset
    ? [ctx.assetByName.get(event.asset.trim().toLowerCase())].filter((x): x is number => x !== undefined)
    : [];

  return {
    event_title: eventTitle(event.description),
    event_date: date,
    event_tz: "+00:00",
    event_content: parts.join("\n"),
    event_in_graph: true,
    event_in_summary: event.severity === "Critical" || event.severity === "High",
    event_category_id: String(categoryId),
    event_color: SEV_COLOR[event.severity],
    event_tags: [TAG, event.severity.toLowerCase(), ...(event.mitreTechniques ?? [])].join(","),
    event_assets: assetIds,
    event_iocs: eventIocIds(event, ctx.iocByValue, ctx.findingIocValues?.(event)),
  };
}

// ---- tasks (Recommended Next Steps → IRIS tasks) ---------------------------

// Build the title/description/tags of an IRIS task from a recommended next step. The caller
// adds task_status_id (resolved "To do") and task_assignees_id ([] = unassigned).
export function mapNextStepTask(step: NextStep): IrisTaskBody {
  const title = `[${step.priority}] ${step.action}`.trim();
  const description = [step.rationale, step.pointer ? `Where: ${step.pointer}` : ""]
    .filter(Boolean)
    .join("\n\n");
  return {
    task_title: title.length >= 2 ? title : `${title} (next step)`, // IRIS requires ≥2 chars
    task_description: description,
    task_tags: [TAG, step.priority].join(","),
  };
}

// Build an IRIS task from a Response Playbook task (issue #36). Same shape as a next-step task —
// `[priority] title`, so a playbook task derived from a next step dedupes against it — but it also
// carries the analyst's assignee/due/notes into the description and its status/source into the
// tags. The caller resolves task_status_id from `playbookStatusCandidates` against the install's
// status map and adds task_assignees_id.
export function mapPlaybookTask(task: PlaybookTask): IrisTaskBody {
  const title = `[${task.priority}] ${task.title}`.trim();
  const description = [
    task.description,
    task.assignee ? `Assignee: ${task.assignee}` : "",
    task.dueDate ? `Due: ${task.dueDate}` : "",
    task.notes ? `Notes: ${task.notes}` : "",
  ]
    .filter(Boolean)
    .join("\n\n");
  return {
    task_title: title.length >= 2 ? title : `${title} (task)`,
    task_description: description,
    task_tags: [TAG, task.priority, task.status, task.source].join(","),
  };
}

// Candidate IRIS task-status names (lowercased), best→fallback, for a playbook status. IRIS
// status ids vary per install, so the push resolves these against the live taskStatusMap.
export function playbookStatusCandidates(status: PlaybookStatus): string[] {
  switch (status) {
    case "done":
      return ["done", "completed", "closed"];
    case "in_progress":
      return ["in progress", "in_progress", "wip", "open"];
    case "skipped":
      return ["canceled", "cancelled", "done", "closed"];
    default:
      return ["to do", "open", "todo", "not started"];
  }
}

// ---- summary & notes -------------------------------------------------------

// The case summary (executive summary): a human-authored override wins over the AI summary.
export function executiveSummaryMarkdown(state: InvestigationState, meta: ReportMeta): string {
  return (meta.executiveSummary || "").trim() || state.lastSummary || "_No executive summary yet._";
}

export interface IrisNote {
  title: string;
  content: string;
}

function findingsNote(findings: readonly Finding[]): string {
  return findings
    .map(
      (f) =>
        `### [${f.severity}] ${f.title}\n\n${f.description}\n` +
        (f.mitreTechniques.length
          ? `\n**MITRE:** ${f.mitreTechniques.map(attackTechniqueMd).join(", ")}`
          : "") +
        (f.relatedIocs.length ? `\n**Related IOCs:** ${f.relatedIocs.join(", ")}` : "") +
        `\n**Status:** ${f.status}`,
    )
    .join("\n\n---\n\n");
}

function mitreNote(techniques: readonly Technique[]): string {
  return techniques
    .map((t) => {
      const url = attackTechniqueUrl(t.id);
      const label = url ? `[${t.id}](${url})` : t.id;
      return `- **${label}** ${t.name}${t.findingIds.length ? ` (${t.findingIds.length} finding(s))` : ""}`;
    })
    .join("\n");
}

function questionsNote(qs: readonly InvestigationQuestion[]): string {
  return qs
    .map(
      (q) =>
        `### ${oneLineMd(reportQuestionText(q))}\n\n- **Status:** ${q.status}\n- **Answer:** ${oneLineMd(q.answer) || "—"}\n- **Pointer:** ${oneLineMd(q.pointer) || "—"}`,
    )
    .join("\n\n");
}

function threadsNote(threads: readonly Thread[]): string {
  return threads
    .map(
      (t) =>
        `- [${t.status}] ${t.description} _(opened ${t.openedAt}${t.closedAt ? `, closed ${t.closedAt}` : ""})_`,
    )
    .join("\n");
}

// Assemble the "everything else" notes — one per non-empty section. Order is report-friendly.
export function buildNotes(state: InvestigationState, meta: ReportMeta): IrisNote[] {
  const notes: IrisNote[] = [];
  const push = (title: string, content: string) => {
    if (content && content.trim()) notes.push({ title, content });
  };

  if (state.attackerPath) push("Attack Path", state.attackerPath);
  if (state.findings.length) push("Findings", findingsNote(state.findings));
  if (state.mitreTechniques.length) push("MITRE ATT&CK", mitreNote(state.mitreTechniques));
  if (state.keyQuestions.length) push("Key Investigative Questions", questionsNote(state.keyQuestions));
  // Recommended Next Steps are pushed as IRIS tasks (not notes) — see pushCaseToIris.
  if (state.openThreads.length) push("Open Threads", threadsNote(state.openThreads));

  // Human-authored report-meta sections.
  push("Business Impact Analysis", meta.businessImpact);
  push("Investigation Limitations", meta.investigationLimitations);
  push("Investigation Goals & Targets", meta.investigationGoals);
  push("Conclusions", meta.conclusions);
  if (meta.recommendations.length)
    push("Recommendations", meta.recommendations.map((r) => `- ${r}`).join("\n"));
  if (meta.glossary.length)
    push("Glossary", meta.glossary.map((g) => `- **${g.term}** — ${g.explanation}`).join("\n"));

  return notes;
}
