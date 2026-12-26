// How the merge reads the two Windows spellings of one file path (#4248).
//
// CrowdStrike Falcon writes the program of a process on its disk volume
// (`\Device\HarddiskVolume3\Windows\x.exe`); Sysmon, Security 4688 and Chainsaw write a drive letter
// (`C:\Windows\x.exe`). Compared as plain text they were two files, so the union guard refused to join
// two tools' rows about one process start.
//
// No record says which letter a volume number has, so neither spelling is rewritten to the other. The
// path below the volume and the volume itself are separate facts instead, as a connection's address and
// port are (#1922): `C:` agrees with volume 3, while `C:` against `D:` and volume 3 against volume 5
// still refuse, also through a third row.

/** The union facts a structured path gives (see UnionFacts in correlateUnion.ts). */
export interface PathFacts {
  path?: string;
  drive?: string;
  ntVolume?: string;
}

const DRIVE_PATH = /^([a-z]):(\\.*)$/s;
const NT_VOLUME_PATH = /^\\device\\harddiskvolume(\d+)(\\.*)$/s;
// Marks a path whose volume is known, so a path recorded with NO volume never equals it.
const VOLUME_MARK = "<volume>";

/** The path as facts. One with neither spelling (UNC, shadow copy, Unix, no volume) is returned whole. */
export function pathFacts(path: string | undefined): PathFacts {
  const text = path?.trim().toLowerCase();
  if (!text) return {};
  const drive = DRIVE_PATH.exec(text);
  if (drive) return { path: VOLUME_MARK + drive[2], drive: drive[1] };
  const nt = NT_VOLUME_PATH.exec(text);
  if (nt) return { path: VOLUME_MARK + nt[2], ntVolume: nt[1] };
  return { path: text };
}

/**
 * The path a merged row shows: the primary's, else the first a member has. A device-form path gives way
 * to a member's drive-letter path of the same file, which the other tools' rows can match later.
 */
export function shownPath(
  primary: { path?: string },
  members: readonly { path?: string }[],
): string | undefined {
  const shown = primary.path ?? members.find((m) => m.path)?.path;
  const facts = pathFacts(shown);
  if (facts.ntVolume === undefined) return shown;
  const lettered = members.find((m) => {
    const f = pathFacts(m.path);
    return f.drive !== undefined && f.path === facts.path;
  });
  return lettered?.path ?? shown;
}
