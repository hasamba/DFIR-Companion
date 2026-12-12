// Which machine a KAPE / EZ Tools CSV came from (#3610). Pure.
//
// Most EZ Tools CSVs name no host: only PECmd's Prefetch rows carry a ComputerName. A ToolShell write
// seen only in the USN journal is graded High but lands hostless, so nothing that works per host
// (the Possible Entry Points (KEV) panel, the Hosts list, the host graph) can show it. The import
// can give it one of two hosts, and the row says which:
//   - the analyst's declared host for the import (#1496), when there is one;
//   - otherwise the KAPE output folder's machine name, ONLY when it matches a host the case already
//     knows from other evidence. KAPE writes `<dest>\%m\<Category>\…` and `<dest>\%m\C\…`, but the
//     same slot can hold a case name, a literal `tdest_%m`, or the KAPE workstation's own name. A
//     name the case has never seen is not used: a wrong host would put a webshell under the wrong
//     machine (decision on #3610, 2026-12-12).
// A file whose own rows name a host is left exactly as it is.

import { parseAssetHost } from "./assetHost.js";
import { appendDerivedNote } from "./derivedNote.js";
import { canonicalHostName, resolveHost, type HostAliasIndex } from "./hostAlias.js";
import { shortHostName } from "./hostIdentity.js";

const SEPARATOR = /[\\/]/;
const DRIVE = /^[a-z]$/i;

// KAPE module categories (the `Category:` of the shipped .mkape modules): a module writes its CSV
// into `<mdest>\<Category>\`, so the folder above the category is the module destination's last
// segment — `%m` when the analyst used it.
const MODULE_CATEGORIES = new Set(
  [
    "antivirus",
    "apps",
    "browserhistory",
    "cloudstorage",
    "communications",
    "eventlogs",
    "executedcommands",
    "fileknowledge",
    "filedeletion",
    "filefolderaccess",
    "filesystem",
    "liveresponse",
    "lnkfilesandjumplists",
    "memory",
    "networkactivity",
    "persistence",
    "programexecution",
    "registry",
    "remoteadmin",
    "srumdatabase",
    "sqldatabases",
    "systemactivity",
    "timelines",
    "usbdevicesusage",
    "webservers",
  ].map((c) => c.toLowerCase()),
);

/** How an event got its host: the import's declared host, or the KAPE folder matched to a case host. */
export type KapeHostBasis = "declared" | "folder";

export interface KapeHost {
  host: string;
  basis: KapeHostBasis;
}

/**
 * The machine-name slot of a KAPE output path, or "" when the path is not in a KAPE layout. Two
 * layouts, nothing else (no search up the ancestors for something host-shaped):
 *  - module output, `…\<HOST>\<Category>\<file>.csv`: the CSV's folder is a module category;
 *  - target collection, `…\<HOST>\<drive letter>\…` (a raw $J or $MFT an external tool parses).
 * The slot must still be a valid host name; whether it is a REAL host is matchKnownHost's question.
 */
export function kapeFolderHostCandidate(path: string): string {
  const segs = path.split(SEPARATOR).filter(Boolean);
  if (segs.length < 3) return "";
  const parent = segs[segs.length - 2].toLowerCase();
  const slot = MODULE_CATEGORIES.has(parent) ? segs[segs.length - 3] : driveSlot(segs);
  const parsed = parseAssetHost(slot);
  return parsed.ok && /[a-z]/i.test(parsed.host) ? parsed.host : "";
}

/** The KAPE folder candidate of a server-side path (`/import-file`), for a KAPE import's base. */
export function kapeFolderFields(kind: string, path: unknown): { kapeFolderHost?: string } {
  if (kind !== "kape" || typeof path !== "string") return {};
  const kapeFolderHost = kapeFolderHostCandidate(path);
  return kapeFolderHost ? { kapeFolderHost } : {};
}

// The segment above the first drive-letter folder (`HOST01\C\$Extend\$J`), never the file itself.
function driveSlot(segs: readonly string[]): string {
  for (let i = 1; i < segs.length - 1; i++) if (DRIVE.test(segs[i])) return segs[i - 1];
  return "";
}

/**
 * The case host a folder candidate names, spelled as the case has it, or "" when it names none or
 * more than one machine. A full-name match wins; otherwise a short-name match, but only when every
 * known name sharing that short name is the same machine through the alias index.
 */
export function matchKnownHost(candidate: string, known: readonly string[], index?: HostAliasIndex): string {
  if (!candidate) return "";
  const want = canonicalHostName(candidate);
  const exact = known.find((k) => canonicalHostName(k) === want);
  if (exact) return exact;
  const short = shortHostName(candidate);
  const same = known.filter((k) => shortHostName(k) === short);
  if (!same.length) return "";
  const machines = new Set(same.map((k) => (index ? resolveHost(index, k) : canonicalHostName(k))));
  return machines.size === 1 ? same[0] : "";
}

/** A registered derived note (derivedNote.ts): stripped from the dedup key, so the same row imported
 * once from a matched folder and once with the host declared stays one row, not two. */
export const KAPE_HOST_NOTE_MARKER = "[host source:";

const NOTE: Record<KapeHostBasis, (host: string) => string> = {
  declared: (host) => `${host} declared for this import`,
  folder: (host) => `${host} from the KAPE output folder name, a host in the case`,
};

/**
 * The events with the import's host on every row that names none, and a note on the description
 * saying where it came from. A file in which any row names its own host is returned unchanged: its
 * own names stand, and a derived event drawing on several hosts must not be pinned to one.
 */
export function stampKapeHost<T extends { asset?: string; description: string }>(
  events: readonly T[],
  host: KapeHost | undefined,
): T[] {
  if (!host?.host || events.some((e) => e.asset)) return [...events];
  const note = NOTE[host.basis](host.host);
  return events.map((e) => ({
    ...e,
    asset: host.host,
    description: appendDerivedNote(e.description, KAPE_HOST_NOTE_MARKER, note),
  }));
}
