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

const inOrder = (paths: readonly AuditPath[]): AuditPath[] =>
  [...paths].sort((a, b) => isParent(a) - isParent(b) || itemNumber(a) - itemNumber(b));

// A record can hold a file name without its folder (#4281). The CWD record is the folder of the process,
// which is the folder of the file only for a call that reads the name against it: `unlinkat` in an open
// folder does not. A wrong folder is worse than none, so a name is joined only where the call proves it.

/** The values of one SYSCALL record that say which folder its names are read against. */
export interface AuditCall {
  arch?: string;
  syscall?: string;
  a0?: string;
  a1?: string;
  a2?: string;
}

/** Those values of a SYSCALL record. Only that record's: an EXECVE record has `a0` too. */
export function auditCall({ arch, syscall, a0, a1, a2 }: Readonly<Record<string, string>>): AuditCall {
  return { arch, syscall, a0, a1, a2 };
}

const AT_FDCWD_RE = /^(?:(?:0x)?(?:ffffffff)?ffffff9c|AT_FDCWD|-100)$/i;

/** Which arguments of a call name a folder: none, or those that all must be the working folder. */
type FolderArgs = readonly ("a0" | "a1" | "a2")[];

const NONE: FolderArgs = [];
const FIRST: FolderArgs = ["a0"];
const SECOND: FolderArgs = ["a1"]; // symlinkat: `a0` is the text of the link
const BOTH: FolderArgs = ["a0", "a2"];

const NO_FOLDER_NAMES =
  "execve open creat stat lstat access readlink truncate chmod chown lchown utime utimes mknod mkdir " +
  "rmdir rename link unlink symlink setxattr lsetxattr getxattr lgetxattr listxattr llistxattr " +
  "removexattr lremovexattr";
const BY_NAME: ReadonlyMap<string, FolderArgs> = new Map([
  ...NO_FOLDER_NAMES.split(" ").map((name): [string, FolderArgs] => [name, NONE]),
  ["symlinkat", SECOND],
  ["renameat", BOTH],
  ["renameat2", BOTH],
  ["linkat", BOTH],
  ["move_mount", BOTH],
]);

const numbered = (numbers: string, args: FolderArgs): [string, FolderArgs][] =>
  numbers.split(" ").map((n) => [n, args]);

// A number means a different call on each machine type. aarch64 has no other call without a folder.
const BY_NUMBER: Readonly<Record<"x86_64" | "aarch64", ReadonlyMap<string, FolderArgs>>> = {
  x86_64: new Map([
    ...numbered("2 4 6 21 59 76 82 83 84 85 86 87 88 89 90 92 94 132 133 235", NONE),
    ...numbered("188 189 191 192 194 195 197 198", NONE), // the extended attributes
    ...numbered("266", SECOND),
    ...numbered("264 265 316 429", BOTH),
  ]),
  aarch64: new Map([...numbered("221", NONE), ...numbered("36", SECOND), ...numbered("37 38 276 429", BOTH)]),
};

const ARCHES: ReadonlyMap<string, keyof typeof BY_NUMBER> = new Map([
  ["c000003e", "x86_64"],
  ["x86_64", "x86_64"],
  ["c00000b7", "aarch64"],
  ["aarch64", "aarch64"],
]);

/** True when the call read each name of the event against the working folder. */
function readsWorkingFolder(call: AuditCall, names: number): boolean {
  const syscall = call.syscall ?? "";
  if (!syscall) return false;
  const isNumber = /^\d+$/.test(syscall);
  const arch = ARCHES.get((call.arch ?? "").toLowerCase());
  const atWorkingFolder = (arg: "a0" | "a1" | "a2"): boolean => AT_FDCWD_RE.test(call[arg] ?? "");
  // A number of an unknown machine type can be a call with two folders: join only a lone name.
  if (isNumber && !arch) return names === 1 && atWorkingFolder("a0");
  const args = (isNumber && arch ? BY_NUMBER[arch] : BY_NAME).get(syscall) ?? FIRST;
  return args.every(atWorkingFolder);
}

/** The name against the folder. The kernel writes the folder with no links, so leading `..` can be read. */
function joinFolder(folder: string, name: string): string {
  const parts = name.split("/");
  let base = folder.replace(/\/+$/, "");
  let from = 0;
  for (; parts[from] === "." || parts[from] === ".."; from += 1)
    if (parts[from] === "..") base = base.slice(0, base.lastIndexOf("/"));
  const rest = parts.slice(from).join("/"); // a `..` after a named folder stays: that folder can be a link
  return rest ? `${base}/${rest}` : base || "/";
}

const isRelative = (name: string): boolean => name !== "" && name !== "(null)" && !name.startsWith("/");

/** The names of an event, and the folder of its first one when that name was joined to a folder. */
export interface EventPaths {
  pathNames: string[];
  folder?: string;
}

/**
 * The names of an event, its own file first: parent folders last, else by the kernel's item number.
 * `cwd` is the folder of the CWD record, decoded.
 */
export function eventPaths(paths: readonly AuditPath[], cwd = "", call: AuditCall = {}): EventPaths {
  const ordered = inOrder(paths);
  const names = ordered.filter((p) => !isParent(p)).length; // two records can hold one name
  // The kernel marks a folder that was removed; the mark is no part of its path.
  const isFolder = cwd.startsWith("/") && !cwd.endsWith(" (deleted)");
  const canJoin = isFolder && readsWorkingFolder(call, names);
  const isJoined = (path: AuditPath): boolean => canJoin && !isParent(path) && isRelative(path.name);
  const pathNames = ordered.map((p) => (isJoined(p) ? joinFolder(cwd, p.name) : p.name));
  const [first] = ordered;
  if (!first || !isJoined(first)) return { pathNames };
  // `.` and `..` name a folder: it is shown itself, not the one that holds it.
  const isFolderName = /(?:^|\/)\.\.?$/.test(first.name);
  const folder = isFolderName ? pathNames[0] : pathNames[0].slice(0, pathNames[0].lastIndexOf("/")) || "/";
  return { pathNames, folder };
}
