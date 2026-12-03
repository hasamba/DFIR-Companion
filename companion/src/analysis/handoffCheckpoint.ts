// A published shift handoff (#3239): the brief and the note frozen at one moment, plus a BASELINE —
// the few facts per finding / question / open collection request that a later "since handoff" list
// compares the case against. The brief is what the incoming analyst opens "as it was"; the baseline
// is what lets both analysts see the same list of what changed since.
//
// PURE — no I/O. The route reads the stores; the store (handoffCheckpointStore.ts) writes the record.
//
// Identity across a re-synthesis: the model issues finding and question ids, so the same finding can
// come back under a new id. Pairing therefore runs exact id first, then the finding's semantic key,
// then the normalized title — and each fallback pairs only when the key is UNIQUE on both unpaired
// sides, so two different findings that share a title are never merged into one (findingsDiff.ts
// dedups by title for its run-to-run summary; a handoff list must keep every row).
//
// What counts as "changed" is the content, never `lastUpdated`: a re-synthesis bumps `lastUpdated`
// on every finding it re-emits even when nothing about it moved (stateMerge.ts).

import { createHash } from "node:crypto";
import type { Finding, InvestigationState, Severity } from "./stateTypes.js";

/** Items listed in a "since handoff" answer; the rest are counted. */
export const SINCE_HANDOFF_MAX = 100;

export interface BaselineFinding {
  id: string;
  title: string;
  severity: Severity;
  status: Finding["status"];
  confidence?: number;
  semanticKey?: string;
  contentHash: string; // normalized title + description
  evidenceHash: string; // sorted cited event ids — a reorder is no change
  outcome: string; // execution/control axes, "" when nothing has said
  assignee: string;
  workflowStatus: string | null;
}

export interface BaselineQuestion {
  id: string;
  question: string;
  status: string;
}

/** An open, unsatisfied collection request at publish, kept so its arrival can be judged later. */
export interface BaselineCollection {
  key: string;
  host: string;
  source: string;
  summary: string;
  from: "nextStep" | "question";
  question?: string;
  issuedAfterImportSeq?: number;
  /** Highest import sequence seen on the target host's forensic rows at publish (0: none). */
  seenSeq: number;
}

export interface HandoffBaseline {
  findings: BaselineFinding[];
  questions: BaselineQuestion[];
  collections: BaselineCollection[];
  lastImportedAt: string;
}

export interface WorkflowRow {
  findingId: string;
  assignee: string;
  status: string | null;
}

export type SinceKind =
  | "finding-new"
  | "finding-changed"
  | "finding-gone"
  | "status-change"
  | "owner-change"
  | "question-answered"
  | "question-unanswerable"
  | "question-reopened"
  | "question-new"
  | "collection-arrived"
  | "import";

export interface SinceItem {
  kind: SinceKind;
  title: string;
  detail: string;
  findingId?: string;
  /** A status left a settled state (confirmed / dismissed / resolved). */
  reversal?: true;
}

export interface SinceHandoff {
  items: SinceItem[];
  notShown: number;
  total: number;
}

const norm = (s: string | undefined): string =>
  String(s ?? "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");
const hash = (s: string): string => createHash("sha256").update(s).digest("hex").slice(0, 16);
const TITLE_MAX = 300;
const clip = (s: string): string => {
  const t = String(s ?? "")
    .replace(/\s+/g, " ")
    .trim();
  return t.length > TITLE_MAX ? `${t.slice(0, TITLE_MAX - 1)}…` : t;
};

/** The comparable facts of every finding in `state` (pass the false-positive-applied state). */
export function baselineFindings(
  state: Pick<InvestigationState, "findings">,
  workflow: readonly WorkflowRow[] = [],
): BaselineFinding[] {
  const flow = new Map(workflow.map((w) => [w.findingId, w]));
  return state.findings.map((f) => {
    const w = flow.get(f.id);
    return {
      id: f.id,
      title: clip(f.title),
      severity: f.severity,
      status: f.status,
      ...(typeof f.confidence === "number" ? { confidence: f.confidence } : {}),
      ...(f.semanticKey ? { semanticKey: f.semanticKey } : {}),
      contentHash: hash(`${norm(f.title)}\u0000${norm(f.description)}`),
      evidenceHash: hash([...(f.relatedEventIds ?? [])].sort().join("\u0000")),
      outcome: [f.execution ?? "", f.control ?? ""].join("|").replace(/^\|$/, ""),
      assignee: w?.assignee?.trim() ?? "",
      workflowStatus: w?.status ?? null,
    };
  });
}

export function baselineQuestions(state: Pick<InvestigationState, "keyQuestions">): BaselineQuestion[] {
  return state.keyQuestions.map((q) => ({ id: q.id, question: clip(q.question), status: q.status }));
}

/**
 * Pair `after` rows with `before` rows: exact id, then each fallback key in turn, a fallback pairing
 * only when the key is unique among the still-unpaired rows on BOTH sides. Every row is kept.
 */
export function pairRows<T extends { id: string }>(
  before: readonly T[],
  after: readonly T[],
  fallbacks: readonly ((row: T) => string | undefined)[],
): Map<T, T> {
  const pairs = new Map<T, T>();
  const taken = new Set<T>();
  const byId = new Map<string, T[]>();
  for (const b of before) byId.set(b.id, [...(byId.get(b.id) ?? []), b]);
  for (const a of after) {
    const prev = (byId.get(a.id) ?? []).find((b) => !taken.has(b));
    if (prev) {
      pairs.set(a, prev);
      taken.add(prev);
    }
  }
  for (const keyOf of fallbacks) {
    const index = (rows: readonly T[], skip: (r: T) => boolean): Map<string, T[]> => {
      const out = new Map<string, T[]>();
      for (const r of rows) {
        const k = skip(r) ? undefined : keyOf(r);
        if (k) out.set(k, [...(out.get(k) ?? []), r]);
      }
      return out;
    };
    const left = index(before, (r) => taken.has(r));
    const right = index(after, (r) => pairs.has(r));
    for (const [k, rows] of right) {
      const candidates = left.get(k);
      if (rows.length !== 1 || candidates?.length !== 1) continue;
      pairs.set(rows[0], candidates[0]);
      taken.add(candidates[0]);
    }
  }
  return pairs;
}

const SETTLED = new Set(["confirmed", "dismissed"]);
const OPEN_Q = new Set(["unknown", "partial"]);

function findingChanges(prev: BaselineFinding, cur: BaselineFinding): SinceItem[] {
  const out: SinceItem[] = [];
  const what: string[] = [];
  if (prev.severity !== cur.severity) what.push(`severity ${prev.severity} → ${cur.severity}`);
  if (prev.contentHash !== cur.contentHash)
    what.push(prev.title === cur.title ? "description rewritten" : `retitled from "${prev.title}"`);
  if ((prev.confidence ?? null) !== (cur.confidence ?? null))
    what.push(`confidence ${prev.confidence ?? "—"} → ${cur.confidence ?? "—"}`);
  if (prev.evidenceHash !== cur.evidenceHash) what.push("cited evidence changed");
  if (prev.outcome !== cur.outcome) what.push(`outcome ${prev.outcome || "—"} → ${cur.outcome || "—"}`);
  if (what.length)
    out.push({ kind: "finding-changed", title: cur.title, detail: what.join("; "), findingId: cur.id });
  if (prev.status !== cur.status)
    out.push({
      kind: "status-change",
      title: cur.title,
      detail: `${prev.status} → ${cur.status}`,
      findingId: cur.id,
      ...(SETTLED.has(prev.status) ? { reversal: true as const } : {}),
    });
  if (prev.workflowStatus !== cur.workflowStatus && (prev.workflowStatus || cur.workflowStatus))
    out.push({
      kind: "status-change",
      title: cur.title,
      detail: `workflow ${prev.workflowStatus ?? "none"} → ${cur.workflowStatus ?? "none"}`,
      findingId: cur.id,
      ...(prev.workflowStatus === "resolved" ? { reversal: true as const } : {}),
    });
  if (prev.assignee !== cur.assignee)
    out.push({
      kind: "owner-change",
      title: cur.title,
      detail: `${prev.assignee || "unassigned"} → ${cur.assignee || "unassigned"}`,
      findingId: cur.id,
    });
  return out;
}

function findingItems(before: readonly BaselineFinding[], after: readonly BaselineFinding[]): SinceItem[] {
  const pairs = pairRows(before, after, [(f) => f.semanticKey, (f) => norm(f.title) || undefined]);
  const matched = new Set(pairs.values());
  const out: SinceItem[] = [];
  for (const cur of after) {
    const prev = pairs.get(cur);
    if (!prev)
      out.push({
        kind: "finding-new",
        title: cur.title,
        detail: `${cur.severity}, ${cur.status}`,
        findingId: cur.id,
      });
    else out.push(...findingChanges(prev, cur));
  }
  for (const prev of before)
    if (!matched.has(prev))
      out.push({ kind: "finding-gone", title: prev.title, detail: `was ${prev.severity}, ${prev.status}` });
  return out;
}

function questionItem(prev: BaselineQuestion | undefined, cur: BaselineQuestion): SinceItem | null {
  if (!prev)
    return OPEN_Q.has(cur.status) ? { kind: "question-new", title: cur.question, detail: cur.status } : null;
  if (prev.status === cur.status) return null;
  const detail = `${prev.status} → ${cur.status}`;
  if (cur.status === "answered") return { kind: "question-answered", title: cur.question, detail };
  if (cur.status === "unanswerable" && OPEN_Q.has(prev.status))
    return { kind: "question-unanswerable", title: cur.question, detail };
  if (OPEN_Q.has(cur.status) && !OPEN_Q.has(prev.status))
    return { kind: "question-reopened", title: cur.question, detail };
  return null; // unknown ↔ partial: still open, not a handoff-level change
}

function questionItems(before: readonly BaselineQuestion[], after: readonly BaselineQuestion[]): SinceItem[] {
  const pairs = pairRows(before, after, [(q) => norm(q.question) || undefined]);
  return after.map((q) => questionItem(pairs.get(q), q)).filter((x): x is SinceItem => x !== null);
}

/**
 * What changed between a checkpoint's baseline and the case as it stands. `arrived` are the
 * baseline's collection requests that a row imported AFTER the handoff now satisfies (the route
 * judges that — it needs the forensic rows). Deterministic and investigator-independent: two
 * analysts opening the same checkpoint get the same list.
 */
export function diffSinceHandoff(
  baseline: HandoffBaseline,
  current: Pick<HandoffBaseline, "findings" | "questions" | "lastImportedAt">,
  arrived: readonly BaselineCollection[] = [],
): SinceHandoff {
  const items: SinceItem[] = [
    ...findingItems(baseline.findings, current.findings),
    ...questionItems(baseline.questions, current.questions),
    ...arrived.map((c) => ({
      kind: "collection-arrived" as const,
      title: c.summary,
      detail: c.question ? `served: ${clip(c.question)}` : `${c.host} · ${c.source}`,
    })),
  ];
  if (current.lastImportedAt && current.lastImportedAt !== baseline.lastImportedAt)
    items.push({
      kind: "import",
      title: "Evidence imported since the handoff",
      detail: `last at ${current.lastImportedAt}`,
    });
  return {
    items: items.slice(0, SINCE_HANDOFF_MAX),
    notShown: Math.max(0, items.length - SINCE_HANDOFF_MAX),
    total: items.length,
  };
}
