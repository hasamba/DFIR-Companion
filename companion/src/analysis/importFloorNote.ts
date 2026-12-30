import { AsyncLocalStorage } from "node:async_hooks";
import type { Severity } from "./stateTypes.js";

/**
 * The minimum severity an import applied to the rows it kept, noted for the rows its row limit cut
 * (#4384): the save writes those to the super-timeline and must hold them to the same floor. Its own
 * module, so the severity floor gains no edge into the import side (importOverCapScope.ts opens it).
 */
export interface ImportFloorNote {
  floor?: { min: Severity; keptGraded: boolean };
}

const scope = new AsyncLocalStorage<ImportFloorNote>();

export const runWithFloorNote = <T>(note: ImportFloorNote, fn: () => Promise<T>): Promise<T> =>
  scope.run(note, fn);

/** Called where the floor is applied; outside an import that collects its cut rows it does nothing. */
export function noteImportFloor(min: Severity, keptGraded: boolean): void {
  const note = scope.getStore();
  if (note) note.floor = { min, keptGraded };
}
