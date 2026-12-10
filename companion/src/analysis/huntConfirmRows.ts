import type { ConfirmCandidate } from "./huntConfirmList.js";

/**
 * The client's confirm list as the analyst and the client see it (#3427). PURE, display only.
 *
 * confirmCandidates (huntConfirmList.ts) stays one entry per hunt item; report history still reads it.
 * This projection folds every entry with the same program name (case ignored) into one row (#3435,
 * the analyst's decision): every folder it was seen in, every evidence family, with or without a path.
 * One answer from the client covers them all. Shortcuts (.lnk) are left off: approval matches the
 * file that runs, never the shortcut to it. Names are read without NUL characters (UTF-16 text read
 * as bytes stores one after every letter), for the shortcut check, the grouping and the display only.
 *
 * Every row keeps each underlying item's EXACT identity as a part (family, program, path pattern,
 * hashes, verified signer). A mark is saved per part, so what a verdict covers, how it matches, and
 * how a later mark replaces or resets it are unchanged.
 */
export interface ConfirmPart {
  family: ConfirmCandidate["family"];
  program: string;
  pathPattern: string;
  sha256: string[];
  sha1: string[];
  approvableSigner?: string;
}

export interface ConfirmRow {
  /** Stable: the sorted part keys, so it does not depend on which family came first. */
  key: string;
  program: string;
  /** The first of `paths`, or "" when no part has a path. Never used for matching. */
  pathPattern: string;
  /** Every folder the program was seen in: distinct, session temp folders collapsed, sorted. Display only. */
  paths: string[];
  extension: string;
  /** Program-family name (versions and copy markers stripped), for "Group by program". */
  group: string;
  families: ConfirmCandidate["family"][];
  hostCount: number;
  hosts: string[];
  evidence: string[];
  publishers: string[];
  reasons: string[];
  firstSeen: string;
  /** At least one part has a path, so an approval could match it. */
  approvable: boolean;
  parts: ConfirmPart[];
}

const HOSTS_LISTED = 20;

/** A pure-digit folder right under a user's or Windows' temp folder: a per-session temp folder. */
const SESSION_TEMP = /(\\(?:users\\[^\\]+\\appdata\\local|windows)\\temp)\\\d+(?=\\|$)/i;

/** A GUID folder (braced or bare) right under a user's or Windows' temp folder: an installer's scratch folder. */
const GUID_TEMP =
  /(\\(?:users\\[^\\]+\\appdata\\local|windows)\\temp)\\\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?(?=\\|$)/i;

/**
 * The folder as shown: a numbered session folder under temp is dropped and a GUID folder under temp
 * reads "{GUID}", so copies in per-run folders show as one folder. Display only: each part keeps its
 * exact path for the mark.
 */
export function collapseSessionTemp(path: string): string {
  return path.replace(SESSION_TEMP, "$1").replace(GUID_TEMP, "$1\\{GUID}");
}

/**
 * The extension, lower-case, or "". It must hold a letter, so a version tail such as
 * "runtime - 14.52.30100" is not read as the extension ".30100".
 */
export function extensionOf(program: string): string {
  const m = /\.([a-z0-9]{1,8})$/i.exec(program);
  return m && /[a-z]/i.test(m[1]) ? `.${m[1].toLowerCase()}` : "";
}

const TEMP_GROUP_SUFFIX = "*.tmp (temp-named files)";
/** A temp-file name, with or without an extension after ".tmp": "abc1f2e.tmp.exe", "is-k2m8p.tmp". */
const TEMP_NAME = /^(.+?)\.tmp(?:\.[a-z0-9]{1,8})?$/;
/** Windows GetTempFileName: up to three prefix characters, then one to four hex digits. */
const GET_TEMP_FILE_NAME = /^(.{0,3}?)[0-9a-f]{1,4}$/;

/**
 * The group of a randomly named temp file, or "" when the name is not one. Windows temp names keep
 * their prefix ("abc*.tmp …"); any other "….tmp" name shares one temp group. Display grouping only:
 * each file keeps its own mark.
 */
function tempNameGroup(name: string): string {
  const m = TEMP_NAME.exec(name);
  if (!m) return "";
  const gen = GET_TEMP_FILE_NAME.exec(m[1]);
  return `${gen ? gen[1] : ""}${TEMP_GROUP_SUFFIX}`;
}

/** "advanced_ip_scanner_2.5.4594.1 (2).exe" → "advanced ip scanner"; "abc1f2e.tmp.exe" → "abc*.tmp (temp-named files)". */
export function programGroup(program: string): string {
  const temp = tempNameGroup(program.trim().toLowerCase());
  if (temp) return temp;
  const ext = extensionOf(program);
  const stem = (ext ? program.slice(0, -ext.length) : program).toLowerCase();
  return stem
    .replace(/\s*\(\d+\)\s*$/, "")
    .replace(/[_-]+/g, " ")
    .replace(/\s+v?\d+(?:\.\d+)+\s*$/, "")
    .replace(/\s+/g, " ")
    .trim();
}

/** The name as shown and grouped: NUL characters dropped, trimmed. The stored identity keeps the exact name. */
export function cleanProgramName(program: string): string {
  return program.replace(/\u0000/g, "").trim();
}

const isShortcut = (c: ConfirmCandidate): boolean => /\.lnk$/i.test(cleanProgramName(c.program));

/** One group per program name; an item whose name is empty once cleaned stays on its own. */
const groupKey = (c: ConfirmCandidate): string => {
  const name = cleanProgramName(c.program).toLowerCase();
  return name ? `name|${name}` : `item|${c.key}`;
};

const unique = <T>(lists: readonly (readonly T[])[]): T[] => [...new Set(lists.flat())];

function partOf(c: ConfirmCandidate): ConfirmPart {
  return {
    family: c.family,
    program: c.program,
    pathPattern: c.pathPattern,
    sha256: [...c.sha256],
    sha1: [...c.sha1],
    ...(c.approvableSigner ? { approvableSigner: c.approvableSigner } : {}),
  };
}

function rowOf(members: readonly ConfirmCandidate[]): ConfirmRow {
  const first = members[0];
  const program = cleanProgramName(first.program) || first.program;
  const paths = unique(
    members.map((m) => (m.pathPattern ? [collapseSessionTemp(m.pathPattern)] : [])),
  ).sort();
  const hostNames = unique(members.map((m) => m.hosts));
  // The union of the host keys each part counted; a part listed only up to 20 names, so never the names.
  const counted = unique(members.map((m) => m.countedHostKeys ?? []));
  const hostCount = Math.max(counted.length, ...members.map((m) => m.hostCount));
  return {
    key: members
      .map((m) => m.key)
      .sort()
      .join("\n"),
    program,
    pathPattern: paths[0] ?? "",
    paths,
    extension: extensionOf(program),
    group: programGroup(program) || program.toLowerCase(),
    families: unique(members.map((m) => [m.family])).sort(),
    hostCount,
    hosts: [...hostNames].sort().slice(0, HOSTS_LISTED),
    evidence: unique(members.map((m) => m.evidence)),
    publishers: unique(members.map((m) => m.publishers)),
    reasons: unique(members.map((m) => [m.reason])),
    firstSeen: members.map((m) => m.firstSeen).reduce((a, b) => (!a || (b && b < a) ? b : a), ""),
    approvable: members.some((m) => !!m.pathPattern),
    parts: members.map(partOf),
  };
}

export function confirmRows(candidates: readonly ConfirmCandidate[]): ConfirmRow[] {
  const groups = new Map<string, ConfirmCandidate[]>();
  for (const c of candidates) {
    if (isShortcut(c)) continue;
    const k = groupKey(c);
    const bucket = groups.get(k);
    if (bucket) bucket.push(c);
    else groups.set(k, [c]);
  }
  const rows = [...groups.values()].map(rowOf);
  const label = (r: ConfirmRow) => `${r.program} ${r.pathPattern}`;
  return rows.sort((a, b) => a.hostCount - b.hostCount || label(a).localeCompare(label(b)));
}

/**
 * A row's parts as one CSV cell (`item_identity`), so the client's filled file saves the same per-item
 * marks the panel does. Per part: family|program|path|sha256+…|sha1+…|signer, each field URI-encoded;
 * parts joined by " ; ", after a leading `parts=N` count (#3435) so a cell cut short after a whole part
 * is refused instead of answering for only some of the items. The client may ignore it; a file
 * without it imports the old way.
 */
export function encodeIdentity(parts: readonly ConfirmPart[]): string {
  return [`parts=${parts.length}`, ...parts.map(encodePart)].join(" ; ");
}

function encodePart(p: ConfirmPart): string {
  return [p.family, p.program, p.pathPattern, p.sha256.join("+"), p.sha1.join("+"), p.approvableSigner ?? ""]
    .map((v) => encodeURIComponent(v))
    .join("|");
}

/** A spreadsheet cell holds 32 767 characters; an identity cell stays well under it. */
export const IDENTITY_CELL_MAX = 30_000;

/**
 * A row's parts in runs whose identity cell fits IDENTITY_CELL_MAX (#3435): a program seen in hundreds
 * of folders is exported as several CSV rows, so no spreadsheet can cut its identity short.
 */
export function identityChunks(parts: readonly ConfirmPart[]): ConfirmPart[][] {
  const chunks: ConfirmPart[][] = [];
  let run: ConfirmPart[] = [];
  let size = 0;
  for (const p of parts) {
    const len = encodePart(p).length + 3; // " ; "
    if (run.length && size + len > IDENTITY_CELL_MAX - 20) {
      chunks.push(run);
      run = [];
      size = 0;
    }
    run.push(p);
    size += len;
  }
  if (run.length) chunks.push(run);
  return chunks;
}

/** The parts from an `item_identity` cell; null when the cell is not one this function wrote. */
export function decodeIdentity(cell: string): ConfirmPart[] | null {
  const list = (v: string) => v.split("+").filter(Boolean);
  try {
    const segments = cell
      .split(" ; ")
      .map((s) => s.trim())
      .filter(Boolean);
    const count = /^parts=(\d+)$/.exec(segments[0] ?? "");
    if (count) segments.shift();
    if (count && Number(count[1]) !== segments.length) return null;
    const parts = segments.map((s) => {
      const raw = s.split("|");
      if (raw.length !== 6) throw new Error("bad part");
      const [family, program, pathPattern, sha256, sha1, signer] = raw.map(decodeURIComponent);
      return {
        family: family as ConfirmPart["family"],
        program,
        pathPattern,
        sha256: list(sha256),
        sha1: list(sha1),
        ...(signer ? { approvableSigner: signer } : {}),
      };
    });
    return parts.length ? parts : null;
  } catch {
    return null;
  }
}
