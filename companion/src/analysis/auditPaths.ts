// The PATH records of one audit event. Which one names the event's file does not follow from their
// order in the file: `ausearch -i` prints the records of an event last to first, so a program start
// showed its loader library, and for a watched file the first record is the folder it is in (#4255).

/** One PATH record. */
export interface AuditPath {
  name: string;
  item?: string;
  nametype?: string; // `objtype` in older logs
}

const isParent = (path: AuditPath): number => (path.nametype === "PARENT" ? 1 : 0);
const itemNumber = (path: AuditPath): number => Number(path.item) || 0;

/** The names of an event, its own file first: parent folders last, else by the kernel's item number. */
export function orderedPathNames(paths: readonly AuditPath[]): string[] {
  return [...paths]
    .sort((a, b) => isParent(a) - isParent(b) || itemNumber(a) - itemNumber(b))
    .map((path) => path.name);
}
