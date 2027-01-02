// Import-satisfaction detection for collection directives (investigation-guidance #8, phase 2). The
// single worst anti-pattern in a guidance surface: the tool keeps rendering "collect Security.evtx on
// DC01" AFTER the analyst already collected and imported it — that stale-recommendation loop is what
// teaches analysts to stop trusting the guidance. This deterministic check closes the loop: an open
// collect target (from the prior run's nextSteps/unknown questions) whose host now HAS matching events
// in the case is SATISFIED — the next synthesis is told to stop re-recommending it and to re-evaluate
// the question it served with the evidence now in hand.
//
// PURE — no I/O. Matching is deliberately conservative (host must match AND a logSource/artifact token
// must appear in the event's source/artifactName/description) so a satisfied mark means "evidence for
// this collection is present", never a coincidental hit.
//
// "Present" means IMPORTED AFTER THE DIRECTIVE WAS ISSUED. The model writes a collect request because
// of the evidence it can already see; handing that same evidence back as the request's result tells
// it the collection happened and invites it to narrate an outcome that was never observed
// (a case on 2026-09-14: the two WMI Sigma hits that prompted a "baseline this consumer" request
// satisfied it on the next run and became a "golden-image comparison confirms benign" finding).
// Every forensic event id is `<import-seq>e<n>`, so ordering needs no clock: a directive is stamped
// with the case's import high-water mark when first issued and only a higher-sequence event counts.

import { promptLine } from "./promptLine.js";
import type { CollectDirective, ForensicEvent, InvestigationState } from "./stateTypes.js";
import { isActionableCollect, collectTargetKey, collectSummary } from "./collectDirective.js";
import {
  carriedWindow,
  formatMissingRange,
  formatUtcRange,
  hasWindow,
  missingWindowRanges,
  type CollectWindow,
  type UtcRange,
} from "./collectWindow.js";
import { hostPart, shortHost } from "./iocAnchors.js";
import { sameMachine } from "./correlateHost.js";

export interface OpenCollectTarget {
  key: string; // collectTargetKey (host|source)
  host: string;
  source: string; // logSource || artifact (what to look for)
  from: "nextStep" | "question";
  refId: string; // the nextStep/question id it came from
  question?: string; // the question text (for the prompt), when from a question
  summary: string; // human one-liner
  issuedAfterImportSeq?: number; // CollectDirective.issuedAfterImportSeq; absent ⇒ never satisfiable
  seqScheme?: "prefixed"; // CollectDirective.seqScheme
  // #3231: the UTC period asked for, and the key that tells two periods of one host|source apart.
  windowStart?: string;
  windowEnd?: string;
  requestKey?: string; // absent ⇒ `key` (a target built by hand)
  expectedOutcome?: string;
  logSource?: string;
  artifact?: string;
  action?: string; // the nextStep's action, when from a nextStep
}

/** host|source plus the window: two questions asking for one mailbox on two days are two requests. */
export function collectRequestKey(c: CollectDirective): string {
  const key = collectTargetKey(c);
  return hasWindow(c) ? `${key}|${c.windowStart}|${c.windowEnd}` : key;
}

function targetOf(
  c: CollectDirective,
  from: OpenCollectTarget["from"],
  refId: string,
  extra: Pick<OpenCollectTarget, "question" | "action">,
): OpenCollectTarget {
  return {
    key: collectTargetKey(c),
    requestKey: collectRequestKey(c),
    host: c.host!,
    source: (c.logSource || c.artifact || "").trim(),
    from,
    refId,
    ...extra,
    summary: collectSummary(c) + (hasWindow(c) ? ` [${formatUtcRange(c.windowStart, c.windowEnd)}]` : ""),
    issuedAfterImportSeq: c.issuedAfterImportSeq,
    ...(c.seqScheme ? { seqScheme: c.seqScheme } : {}),
    ...(hasWindow(c) ? { windowStart: c.windowStart, windowEnd: c.windowEnd } : {}),
    ...(c.expectedOutcome ? { expectedOutcome: c.expectedOutcome } : {}),
    ...(c.logSource ? { logSource: c.logSource } : {}),
    ...(c.artifact ? { artifact: c.artifact } : {}),
  };
}

// The import sequence an event id encodes (`<seq>e<n>`), or undefined for any other id shape (a manual
// entry, a legacy fixture) — such an event cannot be ordered against a directive and never counts.
// A dedicated importer prefixes the same case-wide sequence with its letter (`m12e4` M365/CSV, `v3e1`
// Velociraptor, …, #3231); without that, no dedicated import could ever satisfy a request.
// A directive stamped before that (no `seqScheme`) was measured on digit-only ids, so it keeps reading
// only those: a dedicated import that PREDATES it must not be handed back as its result.
export function eventImportSeq(eventId: string, digitOnly = false): number | undefined {
  const m = (digitOnly ? /^(\d+)e\d+$/ : /^[a-z]{0,3}(\d+)e\d+$/).exec(eventId);
  return m ? Number(m[1]) : undefined;
}

// The case's import high-water mark: the highest import sequence any event carries; 0 when none do.
export function highestImportSeq(events: readonly ForensicEvent[]): number {
  let highest = 0;
  for (const e of events) {
    const seq = eventImportSeq(e.id);
    if (seq !== undefined && seq > highest) highest = seq;
  }
  return highest;
}

// The actionable collect targets currently open in the case: every nextStep with an actionable collect,
// and every unknown/partial keyQuestion with one. De-duped by request key — host|source plus window
// (#3231) — first occurrence wins.
export function openCollectTargets(
  state: Pick<InvestigationState, "nextSteps" | "keyQuestions">,
): OpenCollectTarget[] {
  const out: OpenCollectTarget[] = [];
  const seen = new Set<string>();
  const add = (t: OpenCollectTarget): void => {
    if (!t.key || seen.has(t.requestKey ?? t.key)) return;
    seen.add(t.requestKey ?? t.key);
    out.push(t);
  };
  for (const s of state.nextSteps ?? []) {
    if (!isActionableCollect(s.collect)) continue;
    add(targetOf(s.collect, "nextStep", s.id, { action: s.action }));
  }
  for (const q of state.keyQuestions ?? []) {
    if (q.status === "answered" || q.status === "unanswerable") continue; // nothing left to collect
    if (!isActionableCollect(q.collect)) continue;
    add(targetOf(q.collect, "question", q.id, { question: q.question }));
  }
  return out;
}

// Stamp every actionable directive in `next` (the state a synthesis is about to persist) with the
// import high-water mark of `prev` (the state that synthesis read). A target `prev` already carried,
// by key, keeps its ORIGINAL stamp — the model re-emits open requests every run, and re-stamping would
// push the bar past the very import that fulfilled them. Directives without a host are left untouched
// (nothing can satisfy them anyway). Returns a new state; neither input is mutated.
export function stampCollectDirectives(
  next: InvestigationState,
  prev: InvestigationState,
): InvestigationState {
  const highWater = highestImportSeq(prev.forensicTimeline ?? []);
  const carried = new Map<string, Pick<CollectDirective, "issuedAfterImportSeq" | "seqScheme">>();
  // #3231: the window is carried by OWNER — the question id for a question, host|source for a step —
  // so another question's request for the same source never lends this one its period.
  const windows = new Map<string, CollectWindow>();
  const remember = (c: CollectDirective | undefined, owner: string): void => {
    if (!isActionableCollect(c)) return;
    const key = collectTargetKey(c);
    if (c.issuedAfterImportSeq !== undefined && !carried.has(key))
      carried.set(key, { issuedAfterImportSeq: c.issuedAfterImportSeq, seqScheme: c.seqScheme });
    if (hasWindow(c) && !windows.has(owner))
      windows.set(owner, { windowStart: c.windowStart, windowEnd: c.windowEnd });
  };
  for (const s of prev.nextSteps ?? []) remember(s.collect, `k:${collectTargetKey(s.collect)}`);
  for (const q of prev.keyQuestions ?? []) remember(q.collect, `q:${q.id}|${collectTargetKey(q.collect)}`);

  const stamp = (c: CollectDirective | undefined, owner: string): CollectDirective | undefined => {
    if (!isActionableCollect(c)) return c;
    // A carried stamp keeps the scheme it was measured with; a fresh one counts prefixed ids (#3231).
    const stampOf =
      c.issuedAfterImportSeq !== undefined
        ? { issuedAfterImportSeq: c.issuedAfterImportSeq, seqScheme: c.seqScheme }
        : (carried.get(collectTargetKey(c)) ?? {
            issuedAfterImportSeq: highWater,
            seqScheme: "prefixed" as const,
          });
    const { windowStart: _s, windowEnd: _e, seqScheme: _q, ...rest } = c;
    const out: CollectDirective = {
      ...rest,
      issuedAfterImportSeq: stampOf.issuedAfterImportSeq,
      ...(stampOf.seqScheme ? { seqScheme: stampOf.seqScheme } : {}),
      ...carriedWindow(c, windows.get(owner)),
    };
    return sameDirective(out, c) ? c : out;
  };
  return {
    ...next,
    nextSteps: (next.nextSteps ?? []).map((s) =>
      s.collect ? { ...s, collect: stamp(s.collect, `k:${collectTargetKey(s.collect)}`) } : s,
    ),
    keyQuestions: (next.keyQuestions ?? []).map((q) =>
      q.collect ? { ...q, collect: stamp(q.collect, `q:${q.id}|${collectTargetKey(q.collect)}`) } : q,
    ),
  };
}

function sameDirective(a: CollectDirective, b: CollectDirective): boolean {
  return (
    a.issuedAfterImportSeq === b.issuedAfterImportSeq &&
    a.seqScheme === b.seqScheme &&
    a.windowStart === b.windowStart &&
    a.windowEnd === b.windowEnd
  );
}

const GENERIC = new Set(["log", "logs", "the", "and", "for", "from", "evtx", "event", "events"]);

// Significant lowercase tokens of a log-source string (drop generic words + very short tokens). "evtx"/
// "event" are dropped as too generic on their own — an EVTX artifact tag would match nearly anything.
// A plural token also matches its singular (#3231): "mailbox rules" must find "New-InboxRule".
function sourceTokens(source: string): string[] {
  return source
    .toLowerCase()
    .split(/[^a-z0-9.]+/i)
    .filter((t) => t.length >= 3 && !GENERIC.has(t))
    .map((t) => (t.length >= 5 && t.endsWith("s") && !t.endsWith("ss") ? t.slice(0, -1) : t));
}

const ACCOUNT_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** A mailbox or cloud account target (#3231): cloud imports set no asset, so it is matched in the text. */
function isAccountTarget(host: string): boolean {
  return ACCOUNT_RE.test(host.trim());
}

function eventHay(e: ForensicEvent): string {
  return [e.sources?.join(" ") ?? "", e.artifactName ?? "", e.description ?? "", e.message ?? ""]
    .join(" ")
    .toLowerCase();
}

/** Whether the account appears as a whole address in the text (bob@x never matches jbob@x). */
function namesAccount(hay: string, account: string): boolean {
  let i = hay.indexOf(account);
  while (i >= 0) {
    const before = i === 0 ? "" : hay[i - 1];
    const after = hay[i + account.length] ?? "";
    if (!/[a-z0-9._%+-]/.test(before) && !/[a-z0-9-]/.test(after)) return true;
    i = hay.indexOf(account, i + 1);
  }
  return false;
}

// The event ids in `events` that satisfy `target`: the event was imported AFTER the target was issued,
// is on the target host, AND at least one of the source's significant tokens appears in the event's
// sources / artifactName / description. Empty ⇒ not satisfied. When the source names nothing specific
// (no significant tokens), a host match alone counts — the directive only asked for "something from
// that host". An unstamped target (persisted before stamps existed) is never satisfied: its age is
// unknown, and the safe failure is a re-recommendation, not a fabricated result.
export function collectSatisfiedBy(
  target: OpenCollectTarget,
  events: readonly ForensicEvent[],
  distinctBareHosts?: ReadonlySet<string>, // dismissed as different machines (#3250)
): string[] {
  return collectSatisfyingEvents(target, events, distinctBareHosts).map((e) => e.id);
}

/** collectSatisfiedBy, returning the events themselves (their times drive window coverage, #3231). */
export function collectSatisfyingEvents(
  target: OpenCollectTarget,
  events: readonly ForensicEvent[],
  distinctBareHosts?: ReadonlySet<string>,
): ForensicEvent[] {
  const issuedAfter = target.issuedAfterImportSeq;
  if (issuedAfter === undefined) return [];
  const account = isAccountTarget(target.host) ? target.host.trim().toLowerCase() : "";
  const host = shortHost(target.host);
  const targetHost = hostPart(target.host);
  const tokens = sourceTokens(target.source);
  const hits: ForensicEvent[] = [];
  for (const e of events) {
    const seq = eventImportSeq(e.id, target.seqScheme !== "prefixed");
    if (seq === undefined || seq <= issuedAfter) continue;
    const hay = eventHay(e);
    if (account) {
      if (!namesAccount(hay, account)) continue;
    } else {
      if (!e.asset || shortHost(e.asset) !== host) continue;
      // ...and not the other domain's machine of that name (#3245).
      if (!sameMachine(hostPart(e.asset), targetHost, distinctBareHosts)) continue;
    }
    if (!tokens.length || tokens.some((t) => hay.includes(t))) hits.push(e);
  }
  return hits;
}

export interface SatisfiedCollection {
  target: OpenCollectTarget;
  matchedEventIds: string[];
  // #3231: a windowed request whose evidence covers only part of its period — the UTC ranges still
  // missing. Absent = satisfied in full (or no window was asked for).
  missing?: UtcRange[];
}

/** The match for one target, or undefined when nothing later matched. */
export function satisfactionOf(
  target: OpenCollectTarget,
  events: readonly ForensicEvent[],
  maxEventsPerTarget = 3,
  distinctBareHosts?: ReadonlySet<string>,
): SatisfiedCollection | undefined {
  const matched = collectSatisfyingEvents(target, events, distinctBareHosts);
  if (!matched.length) return undefined;
  const missing = hasWindow(target)
    ? missingWindowRanges(
        target,
        matched.map((e) => ({
          seq: eventImportSeq(e.id, target.seqScheme !== "prefixed") ?? 0,
          timestamp: e.timestamp,
        })),
      )
    : [];
  return {
    target,
    matchedEventIds: matched.slice(0, Math.max(1, maxEventsPerTarget)).map((e) => e.id),
    ...(missing.length ? { missing } : {}),
  };
}

/** "16:00–18:00 UTC still missing" — every missing range of a partly covered request. */
export function missingText(s: SatisfiedCollection): string {
  if (!s.missing?.length || !hasWindow(s.target)) return "";
  return `${s.missing.map((r) => formatMissingRange(r, s.target as Required<CollectWindow>)).join(", ")} still missing`;
}

// All open targets that are now satisfied by the case events (capped event ids per target for display).
export function detectSatisfiedCollections(
  state: Pick<InvestigationState, "nextSteps" | "keyQuestions">,
  events: readonly ForensicEvent[],
  maxEventsPerTarget = 3,
  distinctBareHosts?: ReadonlySet<string>,
): SatisfiedCollection[] {
  const out: SatisfiedCollection[] = [];
  for (const target of openCollectTargets(state)) {
    const got = satisfactionOf(target, events, maxEventsPerTarget, distinctBareHosts);
    if (got) out.push(got);
  }
  return out;
}

/**
 * The collect-window rule (#3231), sent with every synthesis next to the SATISFIED block. It lives
 * here, not in prompts/synthesis.ts, on the #3238 precedent: the eval change gate fingerprints those two
 * files, and this is a field contract the merge validates (stateMerge cleanCollect), not a reasoning
 * change. A request without a window keeps the old rule (any later import satisfies it).
 */
export const COLLECT_WINDOW_RULE =
  "COLLECT WINDOW: on every 'collect' object (key questions and next steps) also give 'windowStart' and " +
  "'windowEnd' — ISO-8601 UTC times bounding the period the question or hypothesis it serves is about " +
  "(e.g. the hour around the event in question, or the incident window). Omit both when no period is " +
  "known. For a mailbox or cloud account rather than an endpoint, put the account address " +
  "(user@domain) in 'host'.\n\n";

// The SATISFIED COLLECTIONS prompt block: tells the model these were already collected — do not
// re-recommend them; re-evaluate the question they served using the evidence now present. "" when none.
export function buildSatisfiedCollectionsBlock(satisfied: readonly SatisfiedCollection[]): string {
  const served = (s: SatisfiedCollection): string =>
    s.target.from === "question" && s.target.question ? ` (served: "${s.target.question}")` : "";
  const full = satisfied.filter((s) => !s.missing?.length);
  const partial = satisfied.filter((s) => s.missing?.length);
  const fullBlock = full.length
    ? "SATISFIED COLLECTIONS (the investigator already collected and imported these — do NOT re-recommend " +
      "them as nextSteps; instead USE the evidence now present and re-evaluate the question each one served):\n" +
      full
        .map((s) =>
          promptLine(
            `- ${s.target.summary}${served(s)} — evidence now present: ${s.matchedEventIds.join(", ")}`,
          ),
        )
        .join("\n") +
      "\n\n"
    : "";
  // #3231: evidence covers only part of the window — the rest of the period was never checked.
  const partialBlock = partial.length
    ? "PARTLY COVERED COLLECTIONS (imported evidence covers only part of the requested UTC window — USE what " +
      "is present, but KEEP the request open with the same window and do NOT treat the missing period as " +
      "checked or empty in any answer):\n" +
      partial
        .map((s) =>
          promptLine(
            `- ${s.target.summary}${served(s)} — evidence present: ${s.matchedEventIds.join(", ")}; ${missingText(s)}`,
          ),
        )
        .join("\n") +
      "\n\n"
    : "";
  return fullBlock + partialBlock;
}
