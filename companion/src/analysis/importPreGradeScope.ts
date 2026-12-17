import { AsyncLocalStorage } from "node:async_hooks";
import type { MappedEvent } from "./siemImport.js";

/**
 * The import-scoped pre-grader (#3727): the content tagger's severity rules, carried through one
 * whole-file import so the shared aggregator can grade each row BEFORE its severity floor and its
 * DFIR_MAX_EVENTS cut. Without it the tagger only ever saw the rows that survived both, so a row a
 * rule grades High could be cut as Low (CLAUDE.md §7: never gate Info, or anything, before the tagger).
 *
 * AsyncLocalStorage, not a parameter: every importer ends in createEventAggregator, and threading an
 * option through ~80 importers would miss the next one. The entry points that hold an import
 * section open the scope (importPreGrade.ts); an aggregator created outside one grades nothing.
 *
 * Types only from the tagger side: the grader itself is built in importPreGrade.ts, so the aggregator
 * gains no runtime edge into the tagger.
 */
export interface RowPreGrader {
  /** The row, raised by the rules that outrank it — a new object when raised, else the same one. */
  gradeOne(m: MappedEvent): MappedEvent;
  /** Everything gradeOne reads of the row: equal keys, equal grades (a memo for repeated rows, #3765). */
  gradeKey?(m: MappedEvent): string;
}

// null: an import that must NOT pre-grade (a Watson paste, whose raises are held as proposals, #2918).
const scope = new AsyncLocalStorage<RowPreGrader | null>();

/** Run `fn` with `grader` as the import's pre-grader. */
export function runInImportPreGrade<T>(grader: RowPreGrader, fn: () => Promise<T>): Promise<T> {
  return scope.run(grader, fn);
}

/**
 * Run `fn` with no pre-grade, and none any nested entry point can open: an import whose tagger raises
 * are held for the analyst (a Watson paste, #2918) must not have them applied before its settle.
 */
export function runWithoutImportPreGrade<T>(fn: () => Promise<T>): Promise<T> {
  return scope.run(null, fn);
}

/** True inside any import scope, including one that turned the pre-grade off. */
export function inImportPreGradeScope(): boolean {
  return scope.getStore() !== undefined;
}

/** The pre-grader of the import this code runs in, or undefined outside one (or in a held one). */
export function currentImportPreGrader(): RowPreGrader | undefined {
  return scope.getStore() ?? undefined;
}
