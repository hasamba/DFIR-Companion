import { randomUUID } from "node:crypto";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { readStateJson } from "../storage/stateFileCorrupt.js";
import { preserveIfDamaged } from "../storage/lenientRows.js";
import { StateLock } from "./stateLock.js";
import type { InvestigationState, StepPriority } from "./stateTypes.js";
import {
  PLAYBOOK_STATUSES,
  type DeriveOptions,
  type DerivedTaskSeed,
  type PlaybookStatus,
  type PlaybookTask,
  playbookSchema,
  playbookTaskSchema,
  derivePlaybookTasks,
  mergePlaybook,
  nextShortId,
  sortPlaybookTasks,
  validateDependsOn,
  PlaybookValidationError,
} from "./playbook.js";
import type { ContainmentAttribution } from "./playbookContainment.js";
import type { CollectionLeadAttribution } from "./collectionLead.js";

/**
 * How sync/previewSync turn the case into task seeds: derivePlaybookTasks, or a sibling that gives the
 * same seeds (#3664: the composition root passes derivePlaybookTasksYielding, which slices the work).
 */
export type DeriveTasks = (
  state: InvestigationState,
  opts: DeriveOptions,
) => DerivedTaskSeed[] | Promise<DerivedTaskSeed[]>;

// Per-case playbook store: a trackable checklist auto-derived from the case's next
// steps + high-severity findings, plus analyst-added custom tasks. Kept in
// `state/playbook.json` (NOT in InvestigationState) so synthesis never wipes analyst
// progress — same side-file pattern as comments/tags/notebook. Writes go through
// atomicWrite (Dropbox-safe temp-rename). `sync` re-derives idempotently and only
// writes when something actually changed (no churn on a no-op read).

const STEP_PRIORITIES: readonly StepPriority[] = ["critical", "high", "medium", "low"];

// Serializes a case's load->modify->save section (#682). atomicWrite stops a TORN file, not a LOST
// one: two analysts ticking two tasks at the same moment both read the same snapshot and the second
// save discarded the first. MODULE-level, not per instance, because the app builds two
// PlaybookStores over the same case directory (composition/runtimeStores.ts for the routes and
// composition/aiProviders.ts for synthesis). A per-instance lock would leave those two free to
// clobber each other the moment the synthesis-side store starts writing. Keyed by case id, so a
// busy case never blocks another one, and private to playbook.json, so it can never deadlock
// against the pipeline's investigation-state lock.
const playbookLock = new StateLock();

export interface NewPlaybookTask {
  title: string;
  description?: string;
  status?: PlaybookStatus;
  priority?: StepPriority;
  assignee?: string;
  dueDate?: string;
  notes?: string;
  relatedFindingId?: string;
  // #1925: attribution for a task added from a Jev containment check. Set by the server from its
  // own check record; the generic POST /cases/:id/playbook route never reads it from a body.
  containmentCheck?: ContainmentAttribution;
  // #3212: the second-look collection lead this task tracks. Server-set from synth-meta, never read
  // from a request body.
  collectionLead?: CollectionLeadAttribution;
}

export interface PlaybookTaskPatch {
  title?: string;
  description?: string;
  status?: PlaybookStatus;
  priority?: StepPriority;
  assignee?: string;
  dueDate?: string;
  notes?: string;
  dependsOn?: string[]; // task ids that must be "done" first (issue #81); [] clears all edges
}

function normalizeStatus(s: unknown): PlaybookStatus | undefined {
  return PLAYBOOK_STATUSES.includes(s as PlaybookStatus) ? (s as PlaybookStatus) : undefined;
}
function normalizePriority(p: unknown): StepPriority | undefined {
  return STEP_PRIORITIES.includes(p as StepPriority) ? (p as StepPriority) : undefined;
}

// Build one custom task from an analyst/server input: fresh id, the next shortId and order after
// `tasks`, trimmed text, empty optional fields omitted.
function buildCustomTask(tasks: readonly PlaybookTask[], input: NewPlaybookTask, now: string): PlaybookTask {
  const maxOrder = tasks.reduce((m, t) => Math.max(m, t.order), -1);
  return {
    id: `custom:${randomUUID()}`,
    shortId: nextShortId(tasks),
    title: String(input.title).trim(),
    description: String(input.description ?? "").trim(),
    status: normalizeStatus(input.status) ?? "todo",
    priority: normalizePriority(input.priority) ?? "medium",
    source: "custom",
    ...(input.relatedFindingId ? { relatedFindingId: input.relatedFindingId } : {}),
    ...(input.assignee?.trim() ? { assignee: input.assignee.trim() } : {}),
    ...(input.dueDate?.trim() ? { dueDate: input.dueDate.trim() } : {}),
    ...(input.notes?.trim() ? { notes: input.notes.trim() } : {}),
    ...(input.containmentCheck ? { containmentCheck: input.containmentCheck } : {}),
    ...(input.collectionLead ? { collectionLead: input.collectionLead } : {}),
    order: maxOrder + 1,
    createdAt: now,
    updatedAt: now,
  };
}

/** Does the case hold anything a playbook could be derived from (#3494)? */
function hasPlaybookInputs(state: InvestigationState): boolean {
  return state.forensicTimeline.length > 0 || state.findings.length > 0 || state.nextSteps.length > 0;
}

export class PlaybookStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "playbook.json");
  }

  async load(caseId: string): Promise<PlaybookTask[]> {
    return (await this.loadStored(caseId)) ?? [];
  }

  /**
   * The saved playbook, or null when the case has never had one saved (#3494). An empty saved
   * playbook is `[]`, not null, so a read can tell "never derived" from "derived, nothing to do".
   * A damaged file still throws.
   */
  async loadStored(caseId: string): Promise<PlaybookTask[] | null> {
    const raw = await readStateJson(this.path(caseId), {
      caseId,
      file: "playbook.json",
      consequence: "Restore it from a backup; until then this case's playbook cannot be read.",
    });
    return raw === undefined ? null : sortPlaybookTasks(playbookSchema.parse(raw));
  }

  private async save(caseId: string, tasks: PlaybookTask[]): Promise<void> {
    await preserveIfDamaged(this.path(caseId), playbookTaskSchema);
    await atomicWrite(this.path(caseId), JSON.stringify(tasks, null, 2));
  }

  // Add a custom (analyst-authored) task. Server assigns id/order/timestamps.
  add(caseId: string, input: NewPlaybookTask): Promise<PlaybookTask> {
    return playbookLock.runExclusive(caseId, async () => {
      const tasks = await this.load(caseId);
      const task = buildCustomTask(tasks, input, new Date().toISOString());
      await this.save(caseId, [...tasks, task]);
      return task;
    });
  }

  // Add several custom tasks in one locked load->save (#1925). An input that `isDuplicate`
  // matches against any stored task (any status) or against one added earlier in this batch is
  // skipped. Under the same lock as add(), so two concurrent calls cannot both add one step.
  addMany(
    caseId: string,
    inputs: NewPlaybookTask[],
    isDuplicate: (existing: PlaybookTask, input: NewPlaybookTask) => boolean,
  ): Promise<{ added: PlaybookTask[]; skipped: NewPlaybookTask[] }> {
    return playbookLock.runExclusive(caseId, async () => {
      const tasks = await this.load(caseId);
      const now = new Date().toISOString();
      const added: PlaybookTask[] = [];
      const skipped: NewPlaybookTask[] = [];
      for (const input of inputs) {
        const all = [...tasks, ...added];
        if (all.some((t) => isDuplicate(t, input))) {
          skipped.push(input);
          continue;
        }
        added.push(buildCustomTask(all, input, now));
      }
      if (added.length) await this.save(caseId, [...tasks, ...added]);
      return { added, skipped };
    });
  }

  // Add one custom task unless `isDuplicate` matches a stored task (any status) — #3212's idempotent
  // "Track as collection task". Returns the STORED task either way, read under the lock, so two
  // concurrent presses get one created task and the same id.
  addUnlessPresent(
    caseId: string,
    input: NewPlaybookTask,
    isDuplicate: (existing: PlaybookTask, input: NewPlaybookTask) => boolean,
    precheck?: () => Promise<void>, // runs inside the lock; throw to refuse (a request that queued on it)
  ): Promise<{ task: PlaybookTask; created: boolean }> {
    return playbookLock.runExclusive(caseId, async () => {
      if (precheck) await precheck();
      const tasks = await this.load(caseId);
      const existing = tasks.find((t) => isDuplicate(t, input));
      if (existing) return { task: existing, created: false };
      const task = buildCustomTask(tasks, input, new Date().toISOString());
      await this.save(caseId, [...tasks, task]);
      return { task, created: true };
    });
  }

  // Patch a task's editable fields. Optional string fields (assignee/dueDate/notes) are
  // SET when a non-empty value is given and CLEARED when an explicit empty string is sent.
  // A `dependsOn` edit is validated (unknown ids / cycles) BEFORE anything is persisted —
  // throws PlaybookValidationError on a bad edge so the route can surface a 400.
  // Returns the updated task, or null if not found.
  update(caseId: string, taskId: string, patch: PlaybookTaskPatch): Promise<PlaybookTask | null> {
    return playbookLock.runExclusive(caseId, async () => {
      const tasks = await this.load(caseId);
      if (!tasks.some((t) => t.id === taskId)) return null;
      let dependsOn: string[] | undefined;
      if (patch.dependsOn !== undefined) {
        const validation = validateDependsOn(tasks, taskId, patch.dependsOn);
        if (!validation.ok) throw new PlaybookValidationError(validation.error);
        dependsOn = validation.dependsOn;
      }
      let updated: PlaybookTask | null = null;
      const next = tasks.map((t) => {
        if (t.id !== taskId) return t;
        const merged: PlaybookTask = {
          ...t,
          ...(patch.title !== undefined ? { title: String(patch.title).trim() } : {}),
          ...(patch.description !== undefined ? { description: String(patch.description).trim() } : {}),
          ...(normalizeStatus(patch.status) ? { status: normalizeStatus(patch.status)! } : {}),
          ...(normalizePriority(patch.priority) ? { priority: normalizePriority(patch.priority)! } : {}),
          updatedAt: new Date().toISOString(),
        };
        for (const field of ["assignee", "dueDate", "notes"] as const) {
          if (patch[field] === undefined) continue;
          const v = String(patch[field]).trim();
          if (v) merged[field] = v;
          else delete merged[field];
        }
        if (dependsOn !== undefined) {
          if (dependsOn.length) merged.dependsOn = dependsOn;
          else delete merged.dependsOn;
        }
        updated = merged;
        return merged;
      });
      if (!updated) return null;
      await this.save(caseId, next);
      return updated;
    });
  }

  remove(caseId: string, taskId: string): Promise<boolean> {
    return playbookLock.runExclusive(caseId, async () => {
      const tasks = await this.load(caseId);
      const task = tasks.find((t) => t.id === taskId);
      if (!task) return false;
      // Auto-derived tasks (next_step/finding) are re-added by syncPlaybook as long as their
      // source still exists. Mark them skipped instead so the analyst's intent persists across
      // re-syncs; the "Open only" filter hides them. Custom tasks are removed outright.
      if (task.source !== "custom") {
        const next: PlaybookTask[] = tasks.map((t) =>
          t.id === taskId ? { ...t, status: "skipped", updatedAt: new Date().toISOString() } : t,
        );
        await this.save(caseId, next);
      } else {
        await this.save(
          caseId,
          tasks.filter((t) => t.id !== taskId),
        );
      }
      return true;
    });
  }

  // Reassign `order` from a caller-supplied id sequence. Ids not in the list keep their
  // relative order and follow the listed ones. Returns the reordered list.
  reorder(caseId: string, orderedIds: string[]): Promise<PlaybookTask[]> {
    return playbookLock.runExclusive(caseId, async () => {
      const tasks = await this.load(caseId);
      const pos = new Map(orderedIds.map((id, i) => [id, i] as const));
      const next = [...tasks]
        .sort((a, b) => {
          const ai = pos.has(a.id) ? pos.get(a.id)! : Number.POSITIVE_INFINITY;
          const bi = pos.has(b.id) ? pos.get(b.id)! : Number.POSITIVE_INFINITY;
          return ai - bi || a.order - b.order;
        })
        .map((t, i) => ({ ...t, order: i }));
      await this.save(caseId, next);
      return next;
    });
  }

  // Re-derive auto-tasks from the current case state and merge them into the stored list
  // (idempotent — preserves analyst status/edits). `opts.useTemplates` expands Critical/High
  // findings into IR-phase templates. Writes only when something changed.
  /**
   * What `sync` would return, with nothing saved — "Preview what the AI will see" (#2515) builds the
   * playbook-hunt prompt from these tasks without changing the case.
   */
  async previewSync(
    caseId: string,
    state: InvestigationState,
    opts: DeriveOptions = {},
    derive: DeriveTasks = derivePlaybookTasks,
  ): Promise<PlaybookTask[]> {
    const { tasks } = mergePlaybook(
      await this.load(caseId),
      await derive(state, opts),
      new Date().toISOString(),
    );
    return sortPlaybookTasks(tasks);
  }

  sync(
    caseId: string,
    state: InvestigationState,
    opts: DeriveOptions = {},
    derive: DeriveTasks = derivePlaybookTasks,
  ): Promise<PlaybookTask[]> {
    return playbookLock.runExclusive(caseId, async () => {
      const stored = await this.loadStored(caseId);
      const { tasks, changed } = mergePlaybook(
        stored ?? [],
        await derive(state, opts),
        new Date().toISOString(),
      );
      // #3494: the first sync of a case with evidence saves even an empty result, so the read
      // paths know it has been derived and do not derive it again on every open.
      if (changed || (stored === null && hasPlaybookInputs(state))) await this.save(caseId, tasks);
      return sortPlaybookTasks(tasks);
    });
  }
}
