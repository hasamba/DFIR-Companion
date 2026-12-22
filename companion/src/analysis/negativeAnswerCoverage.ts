// Negative-answer coverage backstop (#1588). A "no" is only as good as the evidence that could have
// said "yes". On the INC-2026-005 lab — a ransomware simulation that DID encrypt files — synthesis
// answered q_impact "No confirmed data encryption was observed." The case held only Chainsaw/Sigma
// hits built on Sysmon: no raw Sysmon events and no file listing of the victim folder, so nothing
// that COULD have shown the encryption. A rule feed's silence is the ruleset's silence, not the
// artifact's. The same run's next step n6 asked for Security 4624/4625 although the case itself
// recorded that the Security log had been cleared — a collection that would return nothing from the
// period that mattered.
//
// This is a PURE, deterministic post-synthesis pass over the collection inventory built in code
// (collectionInventory.ts). No AI call. Two passes:
//   A. An ANSWERED keyQuestion whose answer asserts an absence, about an evidence class the subject
//      hosts never collected raw, is downgraded to "partial": the answer gets one qualification
//      sentence, a collect directive when the model gave none, and ONE next step to settle it (or to
//      search the archive, when the artifact is already there).
//   B. A next step that asks for a log the case shows was cleared is demoted to "low" and warned —
//      never dropped — with the un-cleared alternative named when there is one.
// keyQuestions only, by design: they carry a status to downgrade and a collect to fill. Findings and
// uncertainties get the prompt rule (NEGATIVE_ANSWER_RULES) instead — rewriting their prose would
// compete with grounding and the second-opinion diff. Running the pass twice changes nothing more.

import { collectionHostKey } from "./collectionTimeRows.js";
import { assertsAbsence } from "./answerContradiction.js";
import type { MainSourceResult, SourceFamily } from "./caseMainSource.js";
import { isCloudOnlyCase } from "./cloudOnlyCase.js";
import { questionFamily, searchRemedy, type SearchRemedy } from "./coverageRemedy.js";
import { canonicalHostName } from "./hostAlias.js";
import { launchKnown } from "./huntSettleTime.js";
import {
  CLASS_COLLECTION,
  CLASS_SETTLING_ARTIFACTS,
  emptySettledClasses,
  type ClearedLog,
  type CollectionInventory,
} from "./collectionInventory.js";
import { requiredEvidenceClasses, type EvidenceClass } from "./refutationGate.js";
import type {
  CollectDirective,
  ForensicEvent,
  InvestigationQuestion,
  InvestigationState,
  NextStep,
} from "./stateTypes.js";

export interface NegativeAnswerCoverageOptions {
  /** Resolve an event's raw `asset` to the inventory's canonical host (alias index). */
  hostOf?: (raw: string) => string;
  /** The events synthesis reasoned over (in scope, not dismissed); the host fallback reads these. */
  scopedEvents?: readonly ForensicEvent[];
  /** The case's main evidence source (#2559): an EDR/SIEM case is told to search that tool instead. */
  mainSource?: Pick<MainSourceResult, "effective">;
  /** The case scope window's end (#3204): an empty hunt launched before it settles nothing. */
  windowEnd?: string;
}

const STEP_ID_PREFIX = "ns-coverage-";
const QUALIFICATION_MARK = "Not settled — ";
const CLEAR_WARNING_MARK = "⚠ The case shows the ";
const SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational";
const SECURITY_ASK_RE = /\bsecurity\b|\b(4624|4625|4634|4648|4672|4688|4720|4732|4768|4769|4776)\b/i;

const lower = (s: string | undefined): string => (s ?? "").trim().toLowerCase();
const slug = (s: string): string =>
  lower(s)
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "any";
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// A whole-word match that also refuses "ws01" inside "ws010" or "ws01-backup".
const namesWord = (text: string, word: string): boolean =>
  !!word && new RegExp(`(?:^|[^\\w.-])${escapeRe(word)}(?![\\w-])`, "i").test(text);

// ---- A. subject hosts ----------------------------------------------------------------------------

function uniqueHosts(events: readonly ForensicEvent[], hostOf: (raw: string) => string): string[] {
  const out = new Set<string>();
  for (const e of events) {
    const raw = (e.asset ?? "").trim();
    const h = raw ? hostOf(raw) : "";
    if (h) out.add(h);
  }
  return [...out].sort();
}

function hostsNamedIn(text: string, inv: CollectionInventory): string[] {
  return inv.hosts.filter((h) => namesWord(text, h) || namesWord(text, h.split(".")[0]));
}

function hostsOfCitedEvents(
  q: InvestigationQuestion,
  state: InvestigationState,
  hostOf: (raw: string) => string,
): string[] {
  const findingIds = new Set(q.relatedFindingIds ?? []);
  if (!findingIds.size) return [];
  const eventIds = new Set(
    state.findings.filter((f) => findingIds.has(f.id)).flatMap((f) => f.relatedEventIds ?? []),
  );
  return uniqueHosts(
    state.forensicTimeline.filter((e) => eventIds.has(e.id)),
    hostOf,
  );
}

// Named in the text → hosts of the events the answer's findings cite → hosts with High/Critical
// activity → every host. Coverage must then hold on EVERY one, like refutationGate.
function subjectHosts(
  q: InvestigationQuestion,
  state: InvestigationState,
  inv: CollectionInventory,
  hostOf: (raw: string) => string,
  scopedEvents: readonly ForensicEvent[],
): string[] {
  const named = hostsNamedIn(`${q.question} ${q.answer}`, inv);
  if (named.length) return named;
  const cited = hostsOfCitedEvents(q, state, hostOf);
  if (cited.length) return cited;
  // The events synthesis reasoned over (in scope, not dismissed) — not the whole stored timeline.
  const hot = uniqueHosts(
    scopedEvents.filter((e) => e.severity === "High" || e.severity === "Critical"),
    hostOf,
  ).filter((h) => inv.hosts.includes(h));
  return hot.length ? hot : [...inv.hosts];
}

// ---- A. the gap and its remedy -------------------------------------------------------------------

interface CoverageGap {
  missing: EvidenceClass[];
  uncoveredHosts: string[];
  artifact: string;
  logSource: string;
  archiveOnly: boolean;
  /** The first missing class is held on every host lacking it only from this partly read artifact (#1651). */
  partlyRead?: string;
  /** Search the case's main-source tool instead of collecting with Velociraptor (#2559). */
  search?: SearchRemedy;
  /** An empty hunt would settle the first missing class, but it ran before the window end (#3204). */
  early?: EarlyHunt;
}

interface EarlyHunt {
  artifact: string;
  windowEnd: string;
  /** Every uncovered host's launch time is recorded, so "ran before" is a fact, not a maybe. */
  known: boolean;
}

const EARLY_LOG_SOURCE = "a fresh collection launched after the end of the case window";

/**
 * The empty, fleet-wide hunt that would settle `c` on every host lacking it if the case had no window
 * end (#3204), or undefined when any such host has none — then the plain "not collected" text holds.
 */
function earlyHunt(
  inv: CollectionInventory,
  hosts: string[],
  c: EvidenceClass,
  windowEnd: string | undefined,
): EarlyHunt | undefined {
  if (!hosts.length || !windowEnd) return undefined;
  const lines = hosts.map((host) => {
    const h = canonicalHostName(host);
    const hit = inv.hunts
      .filter((l) => l.state === "empty" && l.fleetWide && !l.bounded && l.reached.includes(h))
      .filter((l) => CLASS_SETTLING_ARTIFACTS[c].includes(l.artifact))
      .sort((a, b) => a.artifact.localeCompare(b.artifact))[0];
    return hit ? { hit, known: launchKnown(hit.reachedAt, h) } : undefined;
  });
  if (!lines.every(Boolean)) return undefined;
  const found = lines.filter((l): l is NonNullable<typeof l> => !!l);
  return { artifact: found[0].hit.artifact, windowEnd, known: found.every((l) => l.known) };
}

const PARTLY_LOG_SOURCE = "every source of the artifact (its source list could not be looked up last time)";

/**
 * The partly read artifact behind `c` on every host that lacks full coverage of it (#1651), or
 * undefined when any such host holds no rows of the class at all. Sorted, so the choice is stable.
 */
function partlyReadArtifact(inv: CollectionInventory, hosts: string[], c: EvidenceClass): string | undefined {
  if (!hosts.length) return undefined;
  const per = hosts.map((h) => [...(inv.partlyByHost.get(h)?.get(c) ?? [])].sort());
  return per.every((a) => a.length) ? per[0][0] : undefined;
}

function coverageGap(
  q: InvestigationQuestion,
  hosts: string[],
  inv: CollectionInventory,
  family: SourceFamily | null = null,
  windowEnd?: string,
): CoverageGap | null {
  const required = requiredEvidenceClasses(`${q.question} ${q.answer}`);
  if (!required.length) return null;
  // Per host and class: collected raw there, or settled there by a clean zero-row fleet-wide hunt of
  // a single-record-type artifact that finished on that host (#1625). No subject host: nothing holds.
  const settled = new Map(hosts.map((h) => [h, emptySettledClasses(inv, h, windowEnd)]));
  const holds = (h: string, c: EvidenceClass): boolean =>
    !!inv.byHost.get(h)?.has(c) || !!settled.get(h)?.has(c);
  const missing = required.filter((c) => !hosts.length || !hosts.every((h) => holds(h, c)));
  if (!missing.length) return null;
  const uncoveredHosts = hosts.filter((h) => missing.some((c) => !holds(h, c)));
  const partly = partlyReadArtifact(
    inv,
    hosts.filter((h) => !holds(h, missing[0])),
    missing[0],
  );
  // A partly read class is collected again: promoting its archived rows cannot complete the read.
  if (partly)
    return {
      missing,
      uncoveredHosts,
      artifact: partly,
      logSource: PARTLY_LOG_SOURCE,
      archiveOnly: false,
      partlyRead: partly,
    };
  const early = earlyHunt(
    inv,
    hosts.filter((h) => !holds(h, missing[0])),
    missing[0],
    windowEnd,
  );
  if (early)
    return {
      missing,
      uncoveredHosts,
      artifact: early.artifact,
      logSource: EARLY_LOG_SOURCE,
      archiveOnly: false,
      early,
    };
  const { artifact, logSource } = CLASS_COLLECTION[missing[0]];
  // A super-only artifact the shared cap cut (#1982) is NOT all in the archive: collect it again.
  const archiveOnly =
    inv.hunts.some((h) => h.state === "archive-only" && h.artifact === artifact) &&
    !inv.hunts.some((h) => h.state === "super-capped" && h.artifact === artifact);
  const search = archiveOnly ? undefined : searchRemedy(family, missing[0]);
  return { missing, uncoveredHosts, artifact, logSource, archiveOnly, ...(search ? { search } : {}) };
}

function hostsText(gap: CoverageGap, none: string): string {
  return gap.uncoveredHosts.join(", ") || none;
}

function qualification(gap: CoverageGap): string {
  if (gap.partlyRead) {
    const [first, ...rest] = gap.missing;
    return (
      `${QUALIFICATION_MARK}${first} evidence on ${hostsText(gap, "any host in this case")} comes only from ` +
      `${gap.partlyRead}, which was only partly read (its source list could not be looked up); ` +
      `collect ${gap.partlyRead} again.${rest.length ? ` Also not collected raw in full: ${rest.join(", ")}.` : ""}`
    );
  }
  if (gap.early) return earlyQualification(gap, gap.early);
  if (gap.search)
    return (
      `${QUALIFICATION_MARK}${gap.missing.join(", ")} evidence was not collected raw on ` +
      `${hostsText(gap, "any host in this case")}; search ${gap.search.tool} for it (${gap.search.what}).`
    );
  const verb = gap.archiveOnly ? "search the archive for" : "collect";
  return (
    `${QUALIFICATION_MARK}${gap.missing.join(", ")} evidence was not collected raw on ` +
    `${hostsText(gap, "any host in this case")}; ${verb} ${gap.artifact} (${gap.logSource}).`
  );
}

function earlyQualification(gap: CoverageGap, early: EarlyHunt): string {
  const when = early.known
    ? `ran before the end of the case window (${early.windowEnd})`
    : `has no recorded launch time, so it may have run before the end of the case window (${early.windowEnd})`;
  const rest = gap.missing.slice(1);
  return (
    `${QUALIFICATION_MARK}the empty ${early.artifact} hunt on ${hostsText(gap, "any host in this case")} ` +
    `${when}; hunt ${early.artifact} again on every client, launched after ${early.windowEnd}, with the time ` +
    `scope set to All time (a time-bounded empty settles nothing).` +
    `${rest.length ? ` Also not collected raw in full: ${rest.join(", ")}.` : ""}`
  );
}

function directive(gap: CoverageGap): CollectDirective {
  const host = gap.uncoveredHosts[0];
  return {
    ...(host ? { host } : {}),
    artifact: gap.artifact,
    logSource: gap.logSource,
    expectedOutcome: `would show whether ${gap.missing[0]} activity occurred`,
  };
}

function coverageStep(q: InvestigationQuestion, gap: CoverageGap): NextStep {
  const where = hostsText(gap, "the affected hosts");
  if (gap.partlyRead) return partlyReadStep(q, gap, where);
  if (gap.early) return earlyHuntStep(q, gap, where);
  if (gap.search) return searchStep(q, gap, gap.search, where);
  const action = gap.archiveOnly
    ? `Search the archive for ${gap.artifact} on ${where} and promote the relevant rows to settle: ${q.question}`
    : `Collect ${gap.artifact} (${gap.logSource}) on ${where} to settle: ${q.question}`;
  return {
    id: `${STEP_ID_PREFIX}${slug(q.id)}-${slug(gap.uncoveredHosts[0] ?? "")}`,
    priority: "high",
    action,
    rationale:
      `The answer says the activity was not observed, but the ${gap.missing.join(", ")} evidence that ` +
      `could have shown it was not collected raw on ${where}; a detection feed's silence is not evidence of absence.`,
    pointer: gap.logSource,
    ...(gap.archiveOnly ? {} : { collect: directive(gap) }),
    relatedFindingIds: [...(q.relatedFindingIds ?? [])],
  };
}

function searchStep(
  q: InvestigationQuestion,
  gap: CoverageGap,
  search: SearchRemedy,
  where: string,
): NextStep {
  return {
    id: `${STEP_ID_PREFIX}${slug(q.id)}-${slug(gap.uncoveredHosts[0] ?? "")}`,
    priority: "high",
    action: `Search ${search.tool} for ${gap.missing[0]} evidence (${search.what}) on ${where} to settle: ${q.question}`,
    rationale:
      `The answer says the activity was not observed, but the ${gap.missing.join(", ")} evidence that ` +
      `could have shown it was not collected raw on ${where}; a detection feed's silence is not evidence of absence.`,
    pointer: search.what,
    relatedFindingIds: [...(q.relatedFindingIds ?? [])],
  };
}

function partlyReadStep(q: InvestigationQuestion, gap: CoverageGap, where: string): NextStep {
  return {
    id: `${STEP_ID_PREFIX}${slug(q.id)}-${slug(gap.uncoveredHosts[0] ?? "")}`,
    priority: "high",
    action: `Collect ${gap.artifact} again on ${where} — it was only partly read — to settle: ${q.question}`,
    rationale:
      `The answer says the activity was not observed, but the ${gap.missing[0]} evidence on ${where} comes ` +
      `only from ${gap.artifact}, whose named sources were never read; its silence is not evidence of absence.`,
    pointer: gap.artifact,
    collect: directive(gap),
    relatedFindingIds: [...(q.relatedFindingIds ?? [])],
  };
}

function earlyHuntStep(q: InvestigationQuestion, gap: CoverageGap, where: string): NextStep {
  const known = gap.early?.known !== false;
  const ran = known ? "ran before" : "may have run before";
  const launched = known ? "launched before" : "with no recorded launch time, possibly launched before";
  return {
    id: `${STEP_ID_PREFIX}${slug(q.id)}-${slug(gap.uncoveredHosts[0] ?? "")}`,
    priority: "high",
    action:
      `Hunt ${gap.artifact} again on every client, with the time scope set to All time — the empty hunt on ` +
      `${where} ${ran} the end of the case window — to settle: ${q.question}`,
    // #3269: only an empty from a hunt to every client with no time window settles; the run form
    // fills the window from the case scope (#1969) and a bounded empty settles nothing (#1604).
    rationale:
      `The answer says the activity was not observed, but the only ${gap.missing[0]} evidence on ${where} is an ` +
      `empty ${gap.artifact} hunt ${launched} the case window ended; it may not have seen what came after. ` +
      `The hunt run form fills its time scope from the case window: set it to All time, because a ` +
      `time-bounded empty, or an empty collection on one host, settles nothing.`,
    pointer: gap.artifact,
    collect: directive(gap),
    relatedFindingIds: [...(q.relatedFindingIds ?? [])],
  };
}

const GENERIC_EVTX = "windows.eventlogs.evtx";

// The model paraphrases log sources ("Sysmon EID 11"), so a duplicate is the same host and artifact.
// The generic EVTX artifact carries any channel, so there it must also be about Sysmon — a model
// step for Security EVTX on the same host is a different collection (and may be a cleared log).
function sameTarget(existing: NextStep, host: string, artifact: string): boolean {
  const c = existing.collect;
  if (!c || lower(c.host) !== lower(host) || lower(c.artifact) !== lower(artifact)) return false;
  if (lower(artifact) !== GENERIC_EVTX) return true;
  return /sysmon/i.test(`${c.logSource ?? ""} ${existing.action} ${existing.pointer}`);
}

// An archive search has no collect; it is a duplicate when another search names the same artifact
// and host.
function sameArchiveSearch(existing: NextStep, host: string, artifact: string): boolean {
  const text = lower(`${existing.action} ${existing.pointer}`);
  return /\bsearch\b/.test(text) && text.includes(lower(artifact)) && (!host || text.includes(lower(host)));
}

function isDuplicateStep(step: NextStep, gap: CoverageGap, steps: readonly NextStep[]): boolean {
  const host = gap.uncoveredHosts[0] ?? "";
  if (gap.search) return steps.some((s) => s.id === step.id || s.action === step.action);
  return steps.some(
    (s) =>
      s.id === step.id ||
      (gap.archiveOnly ? sameArchiveSearch(s, host, gap.artifact) : sameTarget(s, host, gap.artifact)),
  );
}

function qualifyQuestion(q: InvestigationQuestion, gap: CoverageGap): InvestigationQuestion {
  const answer = q.answer.includes(QUALIFICATION_MARK)
    ? q.answer
    : `${q.answer.trimEnd()} ${qualification(gap)}`;
  const collect = q.collect ?? (gap.archiveOnly || gap.search ? undefined : directive(gap));
  return { ...q, status: "partial", answer, ...(collect ? { collect } : {}) };
}

// An answered negative, or one answerContradiction already downgraded to partial because a
// detection contradicts it — that detection is still no raw collection, so the gap stands (#1588
// review). A model-authored partial answer is left alone: the model already owes it a collect.
function isCandidate(q: InvestigationQuestion): boolean {
  if (!assertsAbsence(q.answer)) return false;
  return q.status === "answered" || (q.status === "partial" && !!q.contradicted);
}

function applyUncoveredNegatives(
  state: InvestigationState,
  inv: CollectionInventory,
  hostOf: (raw: string) => string,
  scopedEvents: readonly ForensicEvent[],
  mainSource?: Pick<MainSourceResult, "effective">,
  windowEnd?: string,
): Pick<InvestigationState, "keyQuestions" | "nextSteps"> {
  // A tenant-log case has no host to collect from (#2555): every remedy here is a host artifact
  // (Sysmon EVTX, Autoruns), and the cloud absence caveats already reach the model elsewhere.
  if (isCloudOnlyCase({ events: scopedEvents, hosts: inv.hosts })) {
    return { keyQuestions: state.keyQuestions, nextSteps: [...state.nextSteps] };
  }
  const nextSteps = [...state.nextSteps];
  const keyQuestions = state.keyQuestions.map((q) => {
    if (!isCandidate(q)) return q;
    const family = questionFamily(q, state, mainSource);
    const gap = coverageGap(q, subjectHosts(q, state, inv, hostOf, scopedEvents), inv, family, windowEnd);
    if (!gap) return q;
    const step = coverageStep(q, gap);
    if (!isDuplicateStep(step, gap, nextSteps)) nextSteps.push(step);
    return qualifyQuestion(q, gap);
  });
  return { keyQuestions, nextSteps };
}

// ---- B. steps that ask for a cleared log ---------------------------------------------------------

function asksForChannel(text: string, channel: string): boolean {
  return lower(channel) === "security" ? SECURITY_ASK_RE.test(text) : namesWord(text, channel);
}

function stepText(step: NextStep): string {
  return [step.action, step.pointer, step.collect?.logSource, step.collect?.artifact]
    .filter(Boolean)
    .join(" ");
}

// The step's target hosts, canonical: the collect directive's host through the alias index, else
// inventory hosts the step's text names. [] = the step does not say which host (#1605). Identity is
// exact after hostOf — a shared short name is not proof two hosts are one (hostAlias.ts).
function stepTargetHosts(
  step: NextStep,
  inv: CollectionInventory,
  hostOf: (raw: string) => string,
): string[] {
  const raw = (step.collect?.host ?? "").trim();
  if (raw) return [lower(hostOf(raw))];
  const text = stepText(step);
  const label = (h: string): string => lower(h.split(".")[0]);
  // A short name counts only when one inventory host carries it; ws01 alone never picks one of two
  // ws01.* hosts.
  const unique = (h: string): boolean => inv.hosts.filter((o) => label(o) === label(h)).length === 1;
  return inv.hosts
    .filter((h) => namesWord(text, h) || (unique(h) && namesWord(text, h.split(".")[0])))
    .map(lower);
}

// A clear is evidence only for the host it happened on (#1605):
// - named clear, known target → the target is that host;
// - named clear, unknown target → every host the case shows has that log cleared, so the step cannot
//   avoid the gap on any of them;
// - unnamed clear → only a step that names no host either; the case cannot say where it happened.
function clearHitsTarget(c: ClearedLog, targets: readonly string[], inv: CollectionInventory): boolean {
  if (!c.host) return !targets.length;
  if (targets.length) return targets.includes(lower(c.host));
  const clearedHosts = new Set(
    inv.cleared.filter((o) => o.host && lower(o.channel) === lower(c.channel)).map((o) => lower(o.host)),
  );
  return inv.hosts.length > 0 && inv.hosts.every((h) => clearedHosts.has(lower(h)));
}

// Every clear that bears on the step, for the first channel it asks for.
function clearedLogsFor(step: NextStep, inv: CollectionInventory, targets: readonly string[]): ClearedLog[] {
  const text = stepText(step);
  const hits = inv.cleared.filter(
    (c) => !!c.channel && asksForChannel(text, c.channel) && clearHitsTarget(c, targets, inv),
  );
  const channel = lower(hits[0]?.channel);
  return hits.filter((c) => lower(c.channel) === channel);
}

// "Prefer Sysmon, which was not cleared" only when no Sysmon clear COULD cover the step's target: an
// unnamed Sysmon clear, or any Sysmon clear against a step with no known target, rules it out.
function sysmonMayBeCleared(targets: readonly string[], inv: CollectionInventory): boolean {
  return inv.cleared.some(
    (c) =>
      lower(c.channel) === lower(SYSMON_CHANNEL) &&
      (!c.host || !targets.length || targets.includes(lower(c.host))),
  );
}

const clearPlace = (c: ClearedLog): string => (c.host ? c.host : "an unnamed host");

function clearWarning(
  cleared: readonly ClearedLog[],
  targets: readonly string[],
  inv: CollectionInventory,
): string {
  const [first] = cleared;
  const what =
    cleared.length === 1
      ? `${first.channel} log on ${clearPlace(first)} was cleared at ${first.at}`
      : `${first.channel} log was cleared ${cleared.map((c) => `on ${clearPlace(c)} at ${c.at}`).join(" and ")}`;
  const prefer = sysmonMayBeCleared(targets, inv)
    ? ""
    : ` Prefer ${CLASS_COLLECTION.execution.artifact} on ${SYSMON_CHANNEL}, which was not cleared.`;
  return `${CLEAR_WARNING_MARK}${what}; this collection will likely return nothing from before then.${prefer}`;
}

function demoteClearedLogSteps(
  steps: readonly NextStep[],
  inv: CollectionInventory,
  hostOf: (raw: string) => string,
): NextStep[] {
  if (!inv.cleared.length) return [...steps];
  return steps.map((step) => {
    // The backstop's own steps already name the source to collect; a warning there is only noise.
    if (step.id.startsWith(STEP_ID_PREFIX) || step.rationale.startsWith(CLEAR_WARNING_MARK)) return step;
    const targets = stepTargetHosts(step, inv, hostOf);
    const cleared = clearedLogsFor(step, inv, targets);
    if (!cleared.length) return step;
    const rationale = `${clearWarning(cleared, targets, inv)} ${step.rationale}`.trimEnd();
    return { ...step, priority: "low", rationale };
  });
}

// ---- C. steps that collect from the collecting machine (#4007) ------------------------------------

const COLLECT_ASK_RE = /^\s*(?:collect|acquire|pull|gather|retrieve|image|hunt)\b/i;

function isCollectorHost(raw: string, inv: CollectionInventory): boolean {
  return !!inv.collectorHosts?.includes(collectionHostKey(raw));
}

// A step or directive aimed at the investigator's own machine is not a collection to make.
function collectsFromCollector(step: NextStep, inv: CollectionInventory): boolean {
  const host = (step.collect?.host ?? "").trim();
  if (host) return isCollectorHost(host, inv);
  if (!COLLECT_ASK_RE.test(step.action)) return false;
  const text = stepText(step);
  return !!inv.collectorHosts?.some((h) => namesWord(text, h)) && !inv.hosts.some((h) => namesWord(text, h));
}

function withoutCollectorTargets(
  state: Pick<InvestigationState, "keyQuestions" | "nextSteps">,
  inv: CollectionInventory,
): Pick<InvestigationState, "keyQuestions" | "nextSteps"> {
  if (!inv.collectorHosts?.length) return state;
  return {
    keyQuestions: state.keyQuestions.map((q) => {
      if (!q.collect?.host || !isCollectorHost(q.collect.host, inv)) return q;
      const { collect: _dropped, ...rest } = q;
      return rest;
    }),
    // A Watson step is one the analyst approved: it stays.
    nextSteps: state.nextSteps.filter((s) => s.author === "watson" || !collectsFromCollector(s, inv)),
  };
}

// ---- entry point ---------------------------------------------------------------------------------

export function applyNegativeAnswerCoverage(
  state: InvestigationState,
  inv: CollectionInventory,
  opts: NegativeAnswerCoverageOptions = {},
): InvestigationState {
  const hostOf = opts.hostOf ?? ((raw: string) => raw);
  const scoped = opts.scopedEvents ?? state.forensicTimeline;
  const { keyQuestions, nextSteps } = applyUncoveredNegatives(
    { ...state, ...withoutCollectorTargets(state, inv) },
    inv,
    hostOf,
    scoped,
    opts.mainSource,
    opts.windowEnd,
  );
  return { ...state, keyQuestions, nextSteps: demoteClearedLogSteps(nextSteps, inv, hostOf) };
}
