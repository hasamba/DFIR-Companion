import { readFile } from "node:fs/promises";
import { join, sep } from "node:path";
import { z } from "zod";
import { atomicWrite } from "../storage/atomicWrite.js";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";
import { adviceFor, DROP_REVIEW_TYPES, dropReviewType, type DropAdvice } from "./dropReviewTypes.js";

/**
 * The review of a large drop (#4334): `state/drop-review.json`.
 *
 * NO FILE IS MOVED. A file set to Later stays where it was dropped; this record is what keeps it out of the
 * import. So a crash can never leave a file moved but not recorded, and its path (which can name its host)
 * stays the same. Start, and Import from the waiting list, are one write each.
 *
 * - `review`: the closed list that waits for the analyst, with the choices made so far.
 * - `decisions`: import or later, for ONE VERSION of a file (path, size and modification time). A file that
 *   changed no longer matches, so it goes back to the review. An entry goes when its file is gone.
 */

export const DROP_REVIEW_FILE = "drop-review.json";
export const DEFAULT_DROP_REVIEW_MB = 2048;

/** DFIR_DROP_REVIEW_MB in bytes; 0 turns the review off. */
export function dropReviewLimitBytes(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.DFIR_DROP_REVIEW_MB ?? "").trim();
  const mb = raw === "" ? DEFAULT_DROP_REVIEW_MB : Number(raw);
  return (Number.isFinite(mb) && mb >= 0 ? mb : DEFAULT_DROP_REVIEW_MB) * 1024 * 1024;
}

const version = { size: z.number(), mtimeMs: z.number() };
const relpath = z.string();
const sampled = {
  type: z.string().catch("mixed"),
  from: z.string().catch(""),
  to: z.string().catch(""),
};
const fileSchema = z.object({ relpath, ...version, ...sampled });
const choiceSchema = z.object({
  choice: z.enum(["import", "choose", "later"]),
  picked: z.array(z.string()).catch([]),
});
const reviewSchema = z.object({
  id: z.string(),
  createdAt: z.string(),
  files: z.array(fileSchema),
  choices: z.record(z.string(), choiceSchema).catch({}),
});
const decisionSchema = z.object({
  relpath,
  ...version,
  ...sampled,
  state: z.enum(["import", "later"]),
  at: z.string().catch(""),
  /** Let in without a review: when it changes it is a new file, not a reviewed one that changed. */
  auto: z.boolean().optional().catch(undefined),
});
const stateSchema = z.object({
  review: reviewSchema.nullable(),
  decisions: z.array(decisionSchema),
});

export type ReviewFile = z.infer<typeof fileSchema>;
export type TypeChoice = z.infer<typeof choiceSchema>;
export type Choices = Record<string, TypeChoice>;
export type DropReview = z.infer<typeof reviewSchema>;
export type DropDecision = z.infer<typeof decisionSchema>;
export type DropReviewState = z.infer<typeof stateSchema>;
export type FileVersion = Pick<ReviewFile, "relpath" | "size" | "mtimeMs">;

/** The path as the record keeps it. On Linux a backslash is part of a file's own name and stays. */
export const posixRel = (p: string): string => (sep === "\\" ? p.replace(/\\/g, "/") : p);
export const sameVersion = (a: Omit<FileVersion, "relpath">, b: Omit<FileVersion, "relpath">): boolean =>
  a.size === b.size && Math.abs(a.mtimeMs - b.mtimeMs) < 1;

/** The files by type, in the order of the type table: what to look at first comes first. */
export function filesByType<T extends { type: string }>(files: readonly T[]): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const f of files) {
    const id = dropReviewType(f.type).id;
    const list = out.get(id);
    if (list) list.push(f);
    else out.set(id, [f]);
  }
  return new Map(DROP_REVIEW_TYPES.flatMap(({ id }) => (out.has(id) ? [[id, out.get(id)!]] : [])));
}

export const totalBytes = (files: readonly { size: number }[]): number =>
  files.reduce((n, f) => n + f.size, 0);

const CHOICE_OF: Record<DropAdvice, TypeChoice["choice"]> = {
  import: "import",
  part: "choose",
  later: "later",
};

/** What happens to a type with no choice made: the advice. "Choose" with nothing picked leaves it in Later. */
export const choiceFor = (choices: Choices, type: string, bytes: number): TypeChoice =>
  choices[type] ?? { choice: CHOICE_OF[adviceFor(type, bytes)], picked: [] };

/** Each file's decision under the choices. */
function decide(review: DropReview, choices: Choices, at: string): DropDecision[] {
  return [...filesByType(review.files)].flatMap(([type, files]) => {
    const { choice, picked } = choiceFor(choices, type, totalBytes(files));
    const chosen = new Set(picked);
    return files.map((f) => ({
      ...f,
      state: choice === "import" || (choice === "choose" && chosen.has(f.relpath)) ? "import" : "later",
      at,
    })) satisfies DropDecision[];
  });
}

const EMPTY: DropReviewState = { review: null, decisions: [] };

/** Every caller gets the same parsed record, so none may change it in place. */
function deepFreeze<T>(value: T): T {
  if (typeof value !== "object" || value === null) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value) as T;
}

const withDecisions = (s: DropReviewState, add: readonly DropDecision[]): DropDecision[] => {
  const paths = new Set(add.map((d) => d.relpath));
  return [...s.decisions.filter((d) => !paths.has(d.relpath)), ...add];
};

/** What the last sweep saw, in memory: a large copy still running, and files that came after the list. */
export interface DropReviewProgress {
  copying?: { files: number; bytes: number };
  late: number;
}

export class DropReviewStore {
  private readonly progresses = new Map<string, DropReviewProgress>();
  private readonly queues = new Map<string, Promise<unknown>>();
  /**
   * The last record parsed, with the bytes it came from. Compared by bytes, not modification time: an
   * analyst, a case import or another process can replace the file and keep its size and time.
   */
  private readonly parsed = new Map<string, { bytes: Buffer; state: DropReviewState }>();

  constructor(private readonly stateDir: (caseId: string) => string) {}

  private path(caseId: string): string {
    return join(this.stateDir(caseId), DROP_REVIEW_FILE);
  }

  /** A record that cannot be read throws: the caller must not import files whose decision is unknown. */
  private async read(caseId: string): Promise<DropReviewState> {
    const key = this.stateDir(caseId);
    let bytes: Buffer;
    try {
      bytes = await readFile(this.path(caseId));
    } catch (err) {
      this.parsed.delete(key);
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return EMPTY;
      throw err;
    }
    const last = this.parsed.get(key);
    if (last?.bytes.equals(bytes)) return last.state;
    this.parsed.delete(key); // a record that does not parse leaves nothing behind
    const { review, decisions } = stateSchema.parse(JSON.parse(bytes.toString("utf8")));
    // The record travels in a case archive: a path that could leave drop/ is never looked up.
    const safe = (f: { relpath: string }): boolean => isSafeDropRelpath(f.relpath);
    const state = deepFreeze({
      review: review && { ...review, files: review.files.filter(safe) },
      decisions: decisions.filter(safe),
    });
    this.parsed.set(key, { bytes, state });
    return state;
  }

  /** One read-modify-write for a case after every earlier one; no `next`, no write. */
  private serial<T>(
    caseId: string,
    fn: (s: DropReviewState) => { next?: DropReviewState; result: T },
  ): Promise<T> {
    const run = (this.queues.get(caseId) ?? Promise.resolve()).then(async () => {
      const { next, result } = fn(await this.read(caseId));
      if (next) await atomicWrite(this.path(caseId), JSON.stringify(next));
      return result;
    });
    this.queues.set(
      caseId,
      run.catch(() => undefined),
    );
    return run;
  }

  progress(caseId: string): DropReviewProgress {
    return this.progresses.get(this.stateDir(caseId)) ?? { late: 0 };
  }

  setProgress(caseId: string, p: DropReviewProgress): void {
    this.progresses.set(this.stateDir(caseId), p);
  }

  load(caseId: string): Promise<DropReviewState> {
    return this.serial(caseId, (s) => ({ result: s }));
  }

  /** Close the list and wait for the analyst. The earlier decisions on these files no longer hold. */
  open(caseId: string, review: Pick<DropReview, "id" | "createdAt" | "files">): Promise<void> {
    const paths = new Set(review.files.map((f) => f.relpath));
    return this.serial(caseId, (s) => ({
      next: {
        review: { ...review, choices: {} },
        decisions: s.decisions.filter((d) => !paths.has(d.relpath)),
      },
      result: undefined,
    }));
  }

  /** Keep the choices made so far. False when that review is no longer open. */
  setChoices(caseId: string, id: string, choices: Choices): Promise<boolean> {
    return this.serial(caseId, (s) =>
      s.review?.id === id
        ? { next: { ...s, review: { ...s.review, choices } }, result: true }
        : { result: false },
    );
  }

  /** Decide every file of the review and end it, in one write. null when that review is no longer open. */
  start(caseId: string, id: string, choices: Choices): Promise<DropDecision[] | null> {
    return this.serial(caseId, (s): { next?: DropReviewState; result: DropDecision[] | null } => {
      if (s.review?.id !== id) return { result: null };
      const made = decide(s.review, choices, new Date().toISOString());
      return { next: { review: null, decisions: withDecisions(s, made) }, result: made };
    });
  }

  /** Import waiting files; `wanted` picks among the ones set to Later. Returns those released. */
  importLater(caseId: string, wanted: (d: DropDecision) => boolean): Promise<DropDecision[]> {
    return this.serial(caseId, (s) => {
      const at = new Date().toISOString();
      const released = s.decisions
        .filter((d) => d.state === "later" && wanted(d))
        .map((d): DropDecision => ({ ...d, state: "import", at }));
      return released.length
        ? { next: { ...s, decisions: withDecisions(s, released) }, result: released }
        : { result: [] };
    });
  }

  /** These versions import without a review: the analyst or an earlier sweep already let them in. */
  admit(caseId: string, files: readonly FileVersion[]): Promise<void> {
    const at = new Date().toISOString();
    return this.serial(caseId, (s) => {
      const known = new Map(s.decisions.filter((d) => d.state === "import").map((d) => [d.relpath, d]));
      const news = files.filter((f) => {
        const d = known.get(posixRel(f.relpath));
        return !d || !sameVersion(d, f);
      });
      const add = news.map((f): DropDecision => ({
        ...{ relpath: posixRel(f.relpath), size: f.size, mtimeMs: f.mtimeMs },
        ...{ type: "mixed", from: "", to: "", state: "import", at, auto: true },
      }));
      return add.length
        ? { next: { ...s, decisions: withDecisions(s, add) }, result: undefined }
        : { result: undefined };
    });
  }

  /** Forget files that are gone from the drop folder. A review with no file left ends. */
  forget(caseId: string, gone: ReadonlySet<string>): Promise<void> {
    return this.serial(caseId, (s) => {
      const files = s.review?.files.filter((f) => !gone.has(f.relpath)) ?? [];
      const choices = Object.fromEntries(
        Object.entries(s.review?.choices ?? {}).map(([type, c]) => [
          type,
          { ...c, picked: c.picked.filter((p) => !gone.has(p)) },
        ]),
      );
      const review = s.review && files.length ? { ...s.review, files, choices } : null;
      return {
        next: { review, decisions: s.decisions.filter((d) => !gone.has(d.relpath)) },
        result: undefined,
      };
    });
  }
}

const stores = new WeakMap<object, DropReviewStore>();

/** One store per case store, shared by the drop sweep, the routes and the report. */
export function dropReviewStoreFor(cases: { stateDir: (caseId: string) => string }): DropReviewStore {
  let s = stores.get(cases);
  if (!s) {
    s = new DropReviewStore((caseId) => cases.stateDir(caseId));
    stores.set(cases, s);
  }
  return s;
}

/**
 * What the record holds against one path: "held" whatever is on disk (in the open review, or Later), or
 * the decision a file on disk must still match. A changed version counts only while the review is on:
 * with it off no sweep takes the new one, so the file would be held for good (#4361).
 */
export function holdRule(s: DropReviewState): (relpath: string) => "held" | DropDecision | undefined {
  const open = new Set(s.review?.files.map((f) => f.relpath));
  const decided = new Map(s.decisions.map((d) => [d.relpath, d]));
  const reviewOn = dropReviewLimitBytes() > 0;
  return (relpath) => {
    const d = decided.get(posixRel(relpath));
    if (open.has(posixRel(relpath)) || d?.state === "later") return "held";
    return reviewOn ? d : undefined;
  };
}

/**
 * Which files no other action may import: under review, set to Later, or no longer the version that was let
 * in. `onDisk` null: the file is not there. Throws when the record is unreadable.
 */
export async function reviewWithholds(
  cases: { stateDir: (caseId: string) => string },
  caseId: string,
): Promise<(relpath: string, onDisk: Omit<FileVersion, "relpath"> | null) => boolean> {
  const rule = holdRule(await dropReviewStoreFor(cases).load(caseId));
  return (relpath, onDisk) => {
    const held = rule(relpath);
    if (held === "held") return true;
    return !!held && !!onDisk && !sameVersion(held, onDisk);
  };
}

/** The files of a case that are in the drop folder and were not examined: in Later, or under review. */
export const unexaminedFiles = (s: DropReviewState): { type: string; size: number }[] => [
  ...s.decisions.filter((d) => d.state === "later"),
  ...(s.review?.files ?? []),
];

/** The sentence a report states them in. Types and counts only: a file name can name a client. "" for none. */
export function unexaminedNote(s: DropReviewState): string {
  const files = unexaminedFiles(s);
  if (!files.length) return "";
  const types = [...filesByType(files)]
    .map(([id, f]) => `${dropReviewType(id).label} (${f.length})`)
    .join(", ");
  const one = files.length === 1;
  return (
    `${files.length} collected ${one ? "file was" : "files were"} not examined when this report was made. ` +
    `${one ? "It waits" : "They wait"} in the drop folder, sampled as: ${types}. ` +
    `That nothing was found in ${one ? "it" : "them"} is not evidence that nothing is there.`
  );
}

/** Report text with that sentence added to its limitations. */
export const withUnexaminedNote = <T extends { investigationLimitations: string }>(
  meta: T,
  note: string,
): T =>
  note
    ? {
        ...meta,
        investigationLimitations: [meta.investigationLimitations.trim(), note].filter(Boolean).join("\n\n"),
      }
    : meta;

/** The same for a case, where an unreadable record is itself a limitation. */
export const loadUnexaminedNote = (
  cases: { stateDir: (caseId: string) => string },
  caseId: string,
): Promise<string> =>
  dropReviewStoreFor(cases)
    .load(caseId)
    .then(
      unexaminedNote,
      () =>
        "The record of dropped files that wait for an import could not be read, so some may not be examined.",
    );
