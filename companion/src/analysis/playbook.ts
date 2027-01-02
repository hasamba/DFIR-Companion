import { z } from "zod";
import { lenientRows } from "../storage/lenientRows.js";
import type {
  CollectDirective,
  Finding,
  ForensicEvent,
  InvestigationState,
  Severity,
  StepPriority,
} from "./stateTypes.js";
import { tacticForTechniques, type IrisTactic } from "./mitreTactics.js";
import { collectSummary, isActionableCollect } from "./collectDirective.js";
import { uncoveredCoreTactics, tacticCollectDirectives, type CollectPrebuilt } from "./knownUnknowns.js";
import { rankHosts } from "./hostRanking.js";
import type { HostAliasIndex } from "./hostAlias.js";
import {
  fallbackFindingTask,
  findingEvidenceHosts,
  renderFindingTaskDescription,
  PHASE_GUIDANCE,
  TACTIC_FOCUS,
  type FindingTask,
  type StoredFindingTask,
} from "./findingTasks.js";
import { containmentAttributionSchema } from "./playbookContainment.js";
import { collectionLeadAttributionSchema } from "./collectionLead.js";

// Playbook tracking (issue #36, Phase 1). Turns the AI's "next steps" and the
// high-severity findings into a trackable checklist of remediation/investigation
// TASKS the analyst can move through (todo → in-progress → done/skipped), annotate
// with an assignee + due date, reorder, and add custom items to. Persisted per case
// in `state/playbook.json` (PlaybookStore) — NOT in InvestigationState, so synthesis
// never wipes analyst progress (like comments/tags/notebook). The derivation here is
// pure and deterministic so it can be re-run on every read/synthesis idempotently:
// an auto-task's id IS its source key, so re-deriving REFRESHES its text but PRESERVES
// the analyst's status/assignee/due-date/notes/order.

export const PLAYBOOK_STATUSES = ["todo", "in_progress", "done", "skipped"] as const;
export type PlaybookStatus = (typeof PLAYBOOK_STATUSES)[number];

export const PLAYBOOK_SOURCES = ["next_step", "finding", "question", "known_unknown", "custom"] as const;
export type PlaybookSource = (typeof PLAYBOOK_SOURCES)[number];

const STEP_PRIORITIES = ["critical", "high", "medium", "low"] as const;

// Joins a folded next step's action / rationale / where-line; findingSeed splits on it again.
const FOLDED_NOTE_SEP = " — ";

export const playbookTaskSchema = z.object({
  id: z.string(),
  shortId: z.string().optional(), // display ID like T001, T002 — assigned once, never changed
  title: z.string(),
  description: z.string().catch(""),
  status: z.enum(PLAYBOOK_STATUSES).catch("todo" as PlaybookStatus),
  priority: z.enum(STEP_PRIORITIES).catch("medium" as StepPriority),
  source: z.enum(PLAYBOOK_SOURCES).catch("custom" as PlaybookSource),
  sourceKey: z.string().optional(), // stable derive key (absent for custom tasks)
  relatedFindingId: z.string().optional(),
  assignee: z.string().optional(),
  dueDate: z.string().optional(), // free-form date, e.g. "2026-06-15"
  notes: z.string().optional(),
  dependsOn: z.array(z.string()).optional(), // ids of tasks that must be "done" first (issue #81)
  // #1925: set on a task added from a Jev containment check. A damaged entry is dropped on load
  // instead of failing the task, so one bad field never drops the whole task.
  containmentCheck: containmentAttributionSchema.optional().catch(undefined),
  // #3212: set on a task tracked from a second-look collection lead. Dropped on load when damaged.
  collectionLead: collectionLeadAttributionSchema.optional().catch(undefined),
  order: z.number().catch(0),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export type PlaybookTask = z.infer<typeof playbookTaskSchema>;
export const playbookSchema = lenientRows(playbookTaskSchema);

// A candidate task derived from case state (before it's merged into the stored list).
export interface DerivedTaskSeed {
  title: string;
  description: string;
  priority: StepPriority;
  source: "next_step" | "finding" | "question" | "known_unknown";
  sourceKey: string;
  relatedFindingId?: string;
}

const PRIORITY_FROM_SEVERITY: Record<Severity, StepPriority> = {
  Critical: "critical",
  High: "high",
  Medium: "medium",
  Low: "low",
  Info: "low",
};

function normalizePriority(p: string): StepPriority {
  const v = String(p).toLowerCase();
  return (STEP_PRIORITIES as readonly string[]).includes(v) ? (v as StepPriority) : "medium";
}

// Drop a priority one notch (rabbit-hole down-weight, #13). "low" is the floor.
function demotePriority(p: StepPriority): StepPriority {
  const i = STEP_PRIORITIES.indexOf(p);
  return STEP_PRIORITIES[Math.min(i + 1, STEP_PRIORITIES.length - 1)];
}

// A next step's `pointer` is free text (e.g. "finding f1; collect from ALClient07") but the LLM
// consistently cites finding ids as bare "f<n>" tokens per the synthesis prompt's shape example.
// Pull out the first token that matches a REAL finding id in this case (case-insensitive) — this
// is what lets a next step be recognized as pointing at the same finding an auto-generated
// "Investigate & remediate" task already covers, instead of only exact-string dedup.
function extractFindingId(pointer: string, findingIds: ReadonlySet<string>): string | undefined {
  const matches = pointer.match(/\bf\d+\b/gi);
  if (!matches) return undefined;
  const byLower = new Map(Array.from(findingIds, (id) => [id.toLowerCase(), id] as const));
  for (const m of matches) {
    const hit = byLower.get(m.toLowerCase());
    if (hit) return hit;
  }
  return undefined;
}

// ── Severity-based response templates (Phase 2, opt-in) ──────────────────────
// A Critical finding expands into the full incident-response cycle; a High finding into the
// investigation-first subset. The guidance is tailored to the finding's dominant ATT&CK tactic
// (the "MITRE remediation advice" — derived from the already-mapped technique→tactic table).

export const IR_PHASES = ["contain", "investigate", "eradicate", "recover"] as const;
export type IrPhase = (typeof IR_PHASES)[number];

const PHASE_LABEL: Record<IrPhase, string> = {
  contain: "Contain",
  investigate: "Investigate",
  eradicate: "Eradicate",
  recover: "Recover",
};

// Which IR phases each severity expands into. Critical → full cycle; High → investigate + contain.
const PHASES_BY_SEVERITY: Partial<Record<Severity, readonly IrPhase[]>> = {
  Critical: IR_PHASES,
  High: ["investigate", "contain"],
};

function mitreSummary(techniques: readonly string[]): string {
  const ids = techniques.filter(Boolean);
  if (!ids.length) return "";
  const tactic = tacticForTechniques(ids);
  return ` ATT&CK: ${ids.join(", ")}${tactic ? ` (${tactic})` : ""}.`;
}

// Expand one Critical/High finding into ordered IR-phase task seeds. Each phase keeps a stable
// sourceKey (`finding:<id>:<phase>`) so re-derivation stays idempotent.
function buildFindingTemplateSeeds(f: Finding, aiTask?: FindingTask): DerivedTaskSeed[] {
  const priority = PRIORITY_FROM_SEVERITY[f.severity] ?? "medium";
  const phases = PHASES_BY_SEVERITY[f.severity];
  if (!phases) return [];
  const tactic = tacticForTechniques(f.mitreTechniques ?? [], f.description ?? "");
  const mitre = mitreSummary(f.mitreTechniques ?? []);
  return phases.map((phase) => {
    let description: string = PHASE_GUIDANCE[phase];
    if (phase === "investigate") {
      if (tactic && TACTIC_FOCUS[tactic]) description += ` Focus: ${TACTIC_FOCUS[tactic]}`;
      description += mitre;
      // #1418: the AI's evidence-named steps lead; the generic phase text follows as context.
      if (aiTask) description = `${renderFindingTaskDescription(aiTask)}\n\n${description}`;
    }
    return {
      title: `${PHASE_LABEL[phase]}: ${f.title}`,
      description,
      priority,
      source: "finding" as const,
      sourceKey: `finding:${f.id}:${phase}`,
      relatedFindingId: f.id,
    };
  });
}

// Sort: by analyst-controlled `order`, then by creation time as a stable tiebreaker.
export function sortPlaybookTasks(tasks: PlaybookTask[]): PlaybookTask[] {
  return [...tasks].sort((a, b) => a.order - b.order || a.createdAt.localeCompare(b.createdAt));
}

export interface DeriveOptions {
  // When true, each Critical/High finding expands into a severity-based IR template
  // (Contain/Investigate/Eradicate/Recover) instead of a single "investigate & remediate" task.
  // Opt-in per case (Phase 2) so the playbook isn't flooded by default.
  useTemplates?: boolean;
  // AI-written per-finding tasks (#1418), keyed by finding id — loaded from FindingTaskStore by the
  // caller. A finding without one gets the deterministic fallback; the card is never the finding
  // description again.
  findingTasks?: Readonly<Record<string, StoredFindingTask>>;
  // Resolves short-name/FQDN host spellings (and explicit analyst asset merges) onto one canonical
  // host, so a duplicate spelling doesn't generate a second "collect evidence" task for a host the
  // analyst already merged in the Asset Graph.
  aliasIndex?: HostAliasIndex;
}

// Fold suppressed next-step notes into the finding-derived seed(s)' description so the concrete
// "what to collect" detail isn't lost — targeting the "investigate" phase in template mode (since
// that's what the note is about), or the single finding seed otherwise.
function appendFoldedNotes(seeds: DerivedTaskSeed[], notes: readonly string[]): void {
  if (!notes.length || !seeds.length) return;
  const idx = Math.max(
    0,
    seeds.findIndex((s) => s.sourceKey.endsWith(":investigate")),
  );
  seeds[idx] = {
    ...seeds[idx],
    description: [seeds[idx].description, `Next step: ${notes.join("; ")}`].filter(Boolean).join("\n\n"),
  };
}

// One Critical/High finding → one playbook card that is a TASK (#1418). The AI-written task wins;
// otherwise a deterministic one is built from the finding's own evidence (its cited hosts, the
// tactic's collect directives, the tactic focus). Folded next steps become numbered "Also:" steps —
// or, when there is no AI task, the first one's action becomes the title, since the model's own
// next step is the better order than a templated one.
interface FindingSeedInput {
  state: InvestigationState;
  aiTask: StoredFindingTask | undefined;
  foldedNotes: readonly string[];
  rabbitHole: boolean;
  // Built once per derive (#2058): the directives depend on the tactic and the case, never on the
  // finding, and rebuilding them (evidence graph, connective IOCs, a sorted timeline copy) for every
  // finding made a hayabusa-sized case lock the server for minutes.
  directivesFor: (tactic: IrisTactic) => readonly CollectDirective[];
  eventsById: ReadonlyMap<string, ForensicEvent>;
}

function findingSeed(f: Finding, input: FindingSeedInput, priority: StepPriority): DerivedTaskSeed {
  const { state, aiTask, foldedNotes, rabbitHole } = input;
  let task: FindingTask;
  let extraSteps = foldedNotes;
  if (aiTask) {
    task = aiTask;
  } else {
    const tactic = tacticForTechniques(f.mitreTechniques ?? [], f.description ?? "");
    const directives = tactic ? input.directivesFor(tactic) : [];
    task = fallbackFindingTask(f, {
      hosts: findingEvidenceHosts(f, state.forensicTimeline, input.eventsById),
      // The directive's expectedOutcome reads "unexplained by any finding" — true for the
      // known-unknown tasks it was written for, wrong under a finding that explains it.
      collectLines: directives
        .map((d) => collectSummary({ ...d, expectedOutcome: undefined }))
        .filter(Boolean),
    });
    const [lead, ...rest] = foldedNotes;
    if (lead) {
      const [action, ...detail] = lead.split(FOLDED_NOTE_SEP);
      task = {
        ...task,
        title: action,
        steps: [...(detail.length ? [detail.join(FOLDED_NOTE_SEP)] : []), ...task.steps],
      };
      extraSteps = rest;
    }
  }
  const rabbitNote = rabbitHole
    ? `Possible rabbit hole — no causal link to the main attack path; verify before chasing.${f.relevanceDiscriminator ? ` (${f.relevanceDiscriminator})` : ""}`
    : "";
  return {
    title: `${rabbitHole ? "Verify (possible rabbit hole): " : ""}${task.title}`,
    description: renderFindingTaskDescription(task, { extraSteps, rabbitNote, why: f.description }),
    priority,
    source: "finding",
    sourceKey: `finding:${f.id}`,
    relatedFindingId: f.id,
  };
}

// One tacticCollectDirectives call per tactic per derive, shared by every finding card and the
// known-unknown tasks (same arguments, so the same output as calling it each time). `prebuilt` holds
// the raw graph and corroboration maps (#3664) and the evidence graph (#3667); absent, they are built
// here.
export function memoDirectives(
  state: InvestigationState,
  topHosts: readonly string[],
  aliasIndex?: HostAliasIndex,
  prebuilt?: CollectPrebuilt,
): (tactic: IrisTactic) => readonly CollectDirective[] {
  const cache = new Map<IrisTactic, readonly CollectDirective[]>();
  return (tactic) => {
    const hit = cache.get(tactic);
    if (hit) return hit;
    const dirs = tacticCollectDirectives(
      tactic,
      state,
      state.forensicTimeline,
      topHosts,
      aliasIndex,
      prebuilt,
    );
    cache.set(tactic, dirs);
    return dirs;
  };
}

// What derivePlaybookTasks computes from the case before it builds seeds (#3664), when the caller
// already computed it over this state and these options: derivePlaybookTasksYielding does, in slices.
export interface PlaybookDerivePrebuilt {
  topHosts: readonly string[];
  directivesFor: (tactic: IrisTactic) => readonly CollectDirective[];
}

// Derive the candidate task list from the synthesized case state:
//  - every AI next step → one task (priority carried through), and
//  - every NON-dismissed Critical/High finding → either a single "investigate & remediate" task
//    (default) or, when `useTemplates` is on, the severity-based IR template phases.
// Lower-severity findings stay out to avoid flooding. Each seed has a STABLE sourceKey so
// re-derivation is idempotent.
//
// Dedup (issue: playbook items looked duplicated): a next step's `pointer` often cites the exact
// finding that ALSO auto-expands into its own "Investigate & remediate" task below — e.g. next
// step "Analyze the PUA binary… pointer: finding f10" alongside finding f10's own auto-task. Both
// describe the same underlying finding. Rather than exact-match sourceKey dedup (which can't see
// this — the two seeds have unrelated keys), resolve the next step's pointer to a real finding id
// and, when that finding is itself covered by an auto-task, fold the next step's actionable detail
// into that finding's task instead of emitting a second, overlapping playbook entry.
//
// `prebuilt` (#3664): the top hosts and directive memo, when the caller already computed them.
export function derivePlaybookTasks(
  state: InvestigationState,
  opts: DeriveOptions = {},
  prebuilt?: PlaybookDerivePrebuilt,
): DerivedTaskSeed[] {
  const findingIds = new Set((state.findings ?? []).map((f) => f.id));
  const coveredFindingIds = new Set<string>();
  for (const f of state.findings ?? []) {
    if (f.status === "dismissed") continue;
    const priority = PRIORITY_FROM_SEVERITY[f.severity] ?? "medium";
    if (priority === "critical" || priority === "high") coveredFindingIds.add(f.id);
  }

  const foldedNotesByFindingId = new Map<string, string[]>();
  const seeds: DerivedTaskSeed[] = [];
  for (const s of state.nextSteps ?? []) {
    // Prefer the STRUCTURED links/target (investigation-guidance #8) over prose-scraping the pointer:
    // a real relatedFindingIds entry, and the structured collect directive as the "where to collect" line.
    const structuredFindingId = (s.relatedFindingIds ?? []).find((id) => findingIds.has(id));
    const relatedFindingId = structuredFindingId ?? extractFindingId(s.pointer, findingIds);
    const collectLine = collectSummary(s.collect);
    const whereLine = collectLine || (s.pointer ? `Where / what to collect: ${s.pointer}` : "");
    if (relatedFindingId && coveredFindingIds.has(relatedFindingId)) {
      // The action leads (#1418): findingSeed lifts it to the card title / an "Also:" step.
      const note = [s.action, s.rationale, whereLine].filter(Boolean).join(FOLDED_NOTE_SEP);
      const notes = foldedNotesByFindingId.get(relatedFindingId) ?? [];
      notes.push(note);
      foldedNotesByFindingId.set(relatedFindingId, notes);
      continue;
    }
    const desc = [s.rationale, whereLine].filter(Boolean).join("\n\n");
    seeds.push({
      title: s.action,
      description: desc,
      priority: normalizePriority(s.priority),
      source: "next_step",
      sourceKey: `next_step:${s.id}`,
      ...(relatedFindingId ? { relatedFindingId } : {}),
    });
  }
  // Top hosts feed both the fallback task's collect directives and the known-unknown tasks below.
  const topHosts = prebuilt?.topHosts ?? rankHosts(state, { aliasIndex: opts.aliasIndex }).topHosts;
  const directivesFor = prebuilt?.directivesFor ?? memoDirectives(state, topHosts, opts.aliasIndex);
  const eventsById = new Map(state.forensicTimeline.map((e) => [e.id, e] as const));
  for (const f of state.findings ?? []) {
    if (f.status === "dismissed") continue;
    const priority = PRIORITY_FROM_SEVERITY[f.severity] ?? "medium";
    if (priority !== "critical" && priority !== "high") continue;
    // Rabbit-hole down-weight (investigation-guidance #13): a finding with no causal link to the main
    // attack path ('disconnected') is a possible rabbit hole — DEMOTE its playbook priority one notch and
    // reframe it as "verify before chasing" so guidance stops spending top-of-list budget on it, without
    // hiding it. The deterministic relevance pass already decided this; here we only re-seat it.
    const rabbitHole = f.relevance === "disconnected";
    const seedPriority = rabbitHole ? demotePriority(priority) : priority;
    const foldedNotes = foldedNotesByFindingId.get(f.id) ?? [];
    const aiTask = opts.findingTasks?.[f.id];
    if (opts.useTemplates) {
      const templateSeeds = buildFindingTemplateSeeds(f, aiTask).map((t) =>
        rabbitHole ? { ...t, priority: demotePriority(t.priority) } : t,
      );
      appendFoldedNotes(templateSeeds, foldedNotes);
      seeds.push(...templateSeeds);
      continue;
    }
    seeds.push(
      findingSeed(f, { state, aiTask, foldedNotes, rabbitHole, directivesFor, eventsById }, seedPriority),
    );
  }
  // Collection tasks from OPEN questions (investigation-guidance #8): an unknown/partial key question
  // that carries an actionable structured collect target becomes a trackable "collect X from host Y"
  // task, so the gap the model identified is status-tracked instead of just displayed. Stable
  // sourceKey `question:<id>` keeps re-derivation idempotent (refreshes text, preserves analyst status).
  for (const q of state.keyQuestions ?? []) {
    if (q.status === "answered" || q.status === "unanswerable") continue;
    if (!isActionableCollect(q.collect)) continue;
    const summary = collectSummary(q.collect);
    seeds.push({
      title: `Collect to answer: ${q.question}`,
      description: [summary, q.collect.expectedOutcome ? `Expected: ${q.collect.expectedOutcome}` : ""]
        .filter(Boolean)
        .join("\n\n"),
      priority: "high",
      source: "question",
      sourceKey: `question:${q.id}`,
    });
  }
  // Collection tasks from uncovered kill-chain phases (investigation-guidance #9): a core ATT&CK phase
  // with no covering finding becomes a status-tracked "collect the evidence that would explain it"
  // task, pointed at the right host + artifact (tacticCollectDirectives). Only fires once the case has
  // a real (Critical/High) finding — uncoveredCoreTactics gates on that. Stable sourceKey `ku:<tactic>`.
  for (const tactic of uncoveredCoreTactics(state)) {
    const dirs = directivesFor(tactic);
    if (!dirs.length) continue;
    seeds.push({
      title: `Collect evidence for the unexplained phase: ${tactic}`,
      description: dirs
        .map((d) => collectSummary(d))
        .filter(Boolean)
        .join("\n"),
      priority: "high",
      source: "known_unknown",
      sourceKey: `ku:${tactic.toLowerCase().replace(/\s+/g, "-")}`,
    });
  }
  return seeds;
}

export interface MergeResult {
  tasks: PlaybookTask[];
  changed: boolean;
}

// A pristine auto-task is one the analyst hasn't engaged with — still `todo`, no assignee,
// due date, notes, or dependency edges. Such a task may be safely pruned when its seed
// disappears; anything the analyst touched is kept.
function isPristineAuto(t: PlaybookTask): boolean {
  return (
    t.source !== "custom" &&
    !!t.sourceKey &&
    t.status === "todo" &&
    !t.assignee &&
    !t.dueDate &&
    !t.notes &&
    !t.dependsOn?.length
  );
}

// Return the next sequential display ID (T001, T002, …) from the current task list.
export function nextShortId(tasks: readonly { shortId?: string }[]): string {
  let max = 0;
  for (const t of tasks) {
    if (t.shortId?.startsWith("T")) {
      const n = parseInt(t.shortId.slice(1), 10);
      if (!isNaN(n) && n > max) max = n;
    }
  }
  return `T${String(max + 1).padStart(3, "0")}`;
}

// Merge freshly-derived seeds into the existing stored tasks. An auto-task is keyed by
// its sourceKey (which is also its id). For a seed that already exists we REFRESH the
// title/description/priority/finding-link (synthesis may have reworded it) but PRESERVE
// the analyst's status/assignee/dueDate/notes/order. A seed with no existing task is
// appended as a fresh `todo`. An existing auto-task whose seed disappeared (finding
// dismissed, next step gone, or a template-mode switch changed the keys) is DROPPED only if
// it's pristine; a touched auto-task and every custom task are always kept. Pure +
// deterministic: pass `now` in so there's no clock dependency.
export function mergePlaybook(existing: PlaybookTask[], seeds: DerivedTaskSeed[], now: string): MergeResult {
  const result = existing.map((t) => ({ ...t }));
  const byId = new Map(result.map((t) => [t.id, t] as const));
  let changed = false;
  let maxOrder = result.reduce((m, t) => Math.max(m, t.order), -1);

  // Migration: assign shortId to any existing tasks that pre-date this field.
  for (const t of result) {
    if (!t.shortId) {
      t.shortId = nextShortId(result.filter((r) => r !== t));
      changed = true;
    }
  }

  for (const seed of seeds) {
    const id = seed.sourceKey;
    const cur = byId.get(id);
    if (cur) {
      const findingChanged = (cur.relatedFindingId ?? "") !== (seed.relatedFindingId ?? "");
      if (
        cur.title !== seed.title ||
        cur.description !== seed.description ||
        cur.priority !== seed.priority ||
        findingChanged
      ) {
        const idx = result.findIndex((t) => t.id === id);
        result[idx] = {
          ...result[idx],
          title: seed.title,
          description: seed.description,
          priority: seed.priority,
          ...(seed.relatedFindingId ? { relatedFindingId: seed.relatedFindingId } : {}),
          updatedAt: now,
        };
        changed = true;
      }
    } else {
      maxOrder += 1;
      const task: PlaybookTask = {
        id,
        shortId: nextShortId(result),
        title: seed.title,
        description: seed.description,
        status: "todo",
        priority: seed.priority,
        source: seed.source,
        sourceKey: seed.sourceKey,
        ...(seed.relatedFindingId ? { relatedFindingId: seed.relatedFindingId } : {}),
        order: maxOrder,
        createdAt: now,
        updatedAt: now,
      };
      result.push(task);
      byId.set(id, task);
      changed = true;
    }
  }

  // Prune pristine auto-tasks whose seed is no longer derived. A pruned task's id may still be
  // referenced by another task's dependsOn — left as-is (not stripped): since an auto-task's id
  // IS its stable sourceKey, if the same finding/next-step re-derives later the id reappears and
  // the edge reconnects on its own. withBlockedState treats a currently-dangling reference as
  // non-blocking in the meantime (see below).
  const seedKeys = new Set(seeds.map((s) => s.sourceKey));
  const pruned = result.filter((t) => {
    if (t.sourceKey && !seedKeys.has(t.sourceKey) && isPristineAuto(t)) {
      changed = true;
      return false;
    }
    return true;
  });
  return { tasks: pruned, changed };
}

/** Without the untouched auto-tasks of a finding the reader does not see (cleared, or out of scope). */
export function tasksOfShownFindings(
  tasks: PlaybookTask[] | undefined,
  findings: readonly { id: string }[],
): PlaybookTask[] | undefined {
  const shown = new Set(findings.map((f) => f.id));
  return tasks?.filter((t) => !(t.relatedFindingId && !shown.has(t.relatedFindingId) && isPristineAuto(t)));
}

// ── Dependency graph (issue #81) ──────────────────────────────────────────────────────────
// Tasks can declare `dependsOn: string[]` (other task ids) to express "blocked until". The
// edges live on the depending task itself (not a separate store), so they ride along with
// mergePlaybook's normal preserve-analyst-edits path automatically.

export class PlaybookValidationError extends Error {}

// DFS cycle check over the CURRENT edges, with `taskId`'s edges hypothetically replaced by
// `newDependsOn` — used to reject an edit that would introduce a cycle (including a direct
// self-dependency) BEFORE it's persisted.
function wouldCreateCycle(
  tasks: readonly PlaybookTask[],
  taskId: string,
  newDependsOn: readonly string[],
): boolean {
  const byId = new Map(tasks.map((t) => [t.id, t] as const));
  const edgesOf = (id: string): readonly string[] =>
    id === taskId ? newDependsOn : (byId.get(id)?.dependsOn ?? []);
  const visiting = new Set<string>();
  const done = new Set<string>();
  const dfs = (id: string): boolean => {
    if (visiting.has(id)) return true;
    if (done.has(id)) return false;
    visiting.add(id);
    for (const dep of edgesOf(id)) {
      if (dfs(dep)) return true;
    }
    visiting.delete(id);
    done.add(id);
    return false;
  };
  return dfs(taskId);
}

export interface DependsOnValidation {
  ok: boolean;
  error?: string;
  dependsOn?: string[];
}

// Validate a proposed dependsOn edit for `taskId`: every id must name a task that exists in
// this playbook (self-references are dropped rather than rejected — harmless no-op), and the
// resulting graph must stay acyclic. Returns the normalized (deduped) edge list on success.
export function validateDependsOn(
  tasks: readonly PlaybookTask[],
  taskId: string,
  dependsOn: readonly string[],
): DependsOnValidation {
  const ids = Array.from(new Set(dependsOn.filter((id) => id !== taskId)));
  const known = new Set(tasks.map((t) => t.id));
  const unknown = ids.filter((id) => !known.has(id));
  if (unknown.length) return { ok: false, error: `unknown task id(s): ${unknown.join(", ")}` };
  if (wouldCreateCycle(tasks, taskId, ids))
    return { ok: false, error: "that dependency would create a cycle" };
  return { ok: true, dependsOn: ids };
}

export interface PlaybookTaskWithGraph extends PlaybookTask {
  blocked: boolean;
  blockedBy: string[]; // ids of unmet dependencies that still exist in this playbook
}

// Attach derived blocked/ready state from each task's dependsOn edges — computed on read, never
// persisted. A task is blocked while at least one dependency EXISTS and is not yet "done";
// skipped dependencies still block (the analyst explicitly chose not to do them, so anything
// gated on them stays blocked until they revisit that). A dependency id with no matching task
// (pruned auto-task pending re-derive, or a deleted custom task) is treated as satisfied so a
// stale reference can never block forever.
// A task that is itself already resolved (done or skipped) is never reported as blocked: "blocked"
// means "you cannot start this yet", which is meaningless once the work is finished or waived, and a
// finished task still flying a red `blocked` badge makes the badge harder to trust at a glance.
// blockedBy is still populated so the unmet dependencies remain inspectable.
const RESOLVED_STATUSES = new Set<PlaybookStatus>(["done", "skipped"]);

export function withBlockedState(tasks: readonly PlaybookTask[]): PlaybookTaskWithGraph[] {
  const byId = new Map(tasks.map((t) => [t.id, t] as const));
  return tasks.map((t) => {
    const blockedBy = (t.dependsOn ?? []).filter(
      (depId) => byId.get(depId)?.status !== "done" && byId.has(depId),
    );
    return { ...t, blocked: blockedBy.length > 0 && !RESOLVED_STATUSES.has(t.status), blockedBy };
  });
}

export interface PlaybookStats {
  total: number;
  done: number;
  skipped: number;
  open: number; // todo + in_progress (still needs action)
  inProgress: number;
  completionPct: number; // done / total, rounded
}

export function playbookStats(tasks: PlaybookTask[]): PlaybookStats {
  const total = tasks.length;
  const done = tasks.filter((t) => t.status === "done").length;
  const skipped = tasks.filter((t) => t.status === "skipped").length;
  const inProgress = tasks.filter((t) => t.status === "in_progress").length;
  const open = total - done - skipped;
  const completionPct = total ? Math.round((done / total) * 100) : 0;
  return { total, done, skipped, open, inProgress, completionPct };
}
