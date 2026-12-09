import type { ConfirmCandidate } from "./huntConfirmList.js";

/**
 * The client's confirm list as the analyst and the client see it (#3427). PURE, display only.
 *
 * confirmCandidates (huntConfirmList.ts) stays one entry per hunt item; report history still reads it.
 * This projection folds the entries that are the same file to the person answering:
 *   - one file seen under several evidence families (ran / autorun / download …);
 *   - one file in numbered Remote Desktop session temp folders (`…\temp\1\x`, `…\temp\24\x`) and in the
 *     plain temp folder (`…\temp\x`).
 * Shortcuts (.lnk) are left off: approval matches the file that runs, never the shortcut to it.
 *
 * Every row keeps each underlying item's EXACT identity as a part (family, program, path pattern,
 * hashes, verified signer). A mark is saved per part, so what a verdict covers, how it matches, and
 * how a later mark replaces or resets it are unchanged. Items with no path are never folded.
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
  /** The path shown: session temp folders collapsed. Never used for matching. */
  pathPattern: string;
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

export function collapseSessionTemp(path: string): string {
  return path.replace(SESSION_TEMP, "$1");
}

export function extensionOf(program: string): string {
  const m = /\.([a-z0-9]{1,8})$/i.exec(program);
  return m ? `.${m[1].toLowerCase()}` : "";
}

/** "advanced_ip_scanner_2.5.4594.1 (2).exe" → "advanced ip scanner". */
export function programGroup(program: string): string {
  const ext = extensionOf(program);
  const stem = (ext ? program.slice(0, -ext.length) : program).toLowerCase();
  return stem
    .replace(/\s*\(\d+\)\s*$/, "")
    .replace(/[_-]+/g, " ")
    .replace(/\s+v?\d+(?:\.\d+)+\s*$/, "")
    .replace(/\s+/g, " ")
    .trim();
}

const isShortcut = (c: ConfirmCandidate): boolean => /\.lnk$/i.test(c.program.trim());

const groupKey = (c: ConfirmCandidate): string =>
  c.pathPattern
    ? `${c.program.toLowerCase()}|${collapseSessionTemp(c.pathPattern).toLowerCase()}`
    : `nopath|${c.key}`;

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
  const hostNames = unique(members.map((m) => m.hosts));
  // The union of the host keys each part counted; a part listed only up to 20 names, so never the names.
  const counted = unique(members.map((m) => m.countedHostKeys ?? []));
  const hostCount = Math.max(counted.length, ...members.map((m) => m.hostCount));
  return {
    key: members
      .map((m) => m.key)
      .sort()
      .join("\n"),
    program: first.program,
    pathPattern: collapseSessionTemp(first.pathPattern),
    extension: extensionOf(first.program),
    group: programGroup(first.program) || first.program.toLowerCase(),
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
    groups.set(k, [...(groups.get(k) ?? []), c]);
  }
  const rows = [...groups.values()].map(rowOf);
  const label = (r: ConfirmRow) => `${r.program} ${r.pathPattern}`;
  return rows.sort((a, b) => a.hostCount - b.hostCount || label(a).localeCompare(label(b)));
}

/**
 * A row's parts as one CSV cell (`item_identity`), so the client's filled file saves the same per-item
 * marks the panel does. Per part: family|program|path|sha256+…|sha1+…|signer, each field URI-encoded;
 * parts joined by " ; ". The client may ignore it; a file without it imports the old way.
 */
export function encodeIdentity(parts: readonly ConfirmPart[]): string {
  const f = (v: string) => encodeURIComponent(v);
  return parts
    .map((p) =>
      [p.family, p.program, p.pathPattern, p.sha256.join("+"), p.sha1.join("+"), p.approvableSigner ?? ""]
        .map(f)
        .join("|"),
    )
    .join(" ; ");
}

/** The parts from an `item_identity` cell; null when the cell is not one this function wrote. */
export function decodeIdentity(cell: string): ConfirmPart[] | null {
  const list = (v: string) => v.split("+").filter(Boolean);
  try {
    const parts = cell
      .split(" ; ")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => {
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
