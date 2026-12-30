// The import note's two sentences about the row limit, written and read in one place (#4385): the
// indicator check reads them back to say which rows were never searched. CLAUDE.md §7's text
// re-parse trap — change a sentence here and its reader changes with it.

/** Groups the DFIR_MAX_EVENTS cap cut; `where` says where to look for them. */
export function overCapClause(groups: number, where: string): string {
  return `, ${groups} group(s) over the cap (${where})`;
}

/** Rows of those groups that were written to the super-timeline (overCapWrite.ts). */
export function overCapKeptClause(rows: number): string {
  return `${rows} row(s) over the import row limit are in the super-timeline only`;
}

function sum(text: string, pattern: RegExp): number {
  let total = 0;
  for (const match of text.matchAll(pattern)) total += Number(match[1]);
  return total;
}

export interface OverCapCounts {
  groups: number;
  keptRows: number;
}

/** The counts one import note states. Zero and zero for a note with no row-limit cut. */
export function readOverCapCounts(note: string): OverCapCounts {
  return {
    groups: sum(note, /\b(\d{1,12}) group\(s\) over the cap\b/g),
    keptRows: sum(note, /\b(\d{1,12}) row\(s\) over the import row limit are in the super-timeline only\b/g),
  };
}
