// Security 4657 ("A registry value was modified") names the key in ObjectName and the value in
// ObjectValueName. Neither is in the Windows mapper's rendered-field list, so a 4657 exported with
// no rendered message reached the case with no key anywhere the content tagger reads: `win_run_key`
// could not see a Run-key write and the row stayed Info, out of the forensic timeline (#1670).
//
// Scoped to 4657 on purpose. The rendered-field list is also the aggregation key, and ObjectName is
// carried by 4656 / 4658 / 4660 / 4663 / 5145 and more; adding it to the shared list would change
// the description and the aggregation of every one of them.

import { normaliseId, normalisePid } from "./canonicalObjectAccess.js";

type Row = Record<string, unknown>;

const REGISTRY_VALUE_MODIFIED = 4657;
const SUBJECT_KEYS: readonly string[] = ["ObjectName", "ObjectValueName"];

// Case-insensitive, trimmed read of one event_data field; a "-" placeholder reads as empty.
function field(ed: Row, key: string): string {
  const lower = key.toLowerCase();
  const hit = Object.keys(ed).find((k) => k.toLowerCase() === lower);
  const v = hit === undefined ? undefined : ed[hit];
  const s = typeof v === "string" ? v.trim() : typeof v === "number" ? String(v) : "";
  return s === "-" ? "" : s;
}

// The Security log, by its channel name or (a `source_name`-only export) its provider name. An
// allowlist, not a substring test: Microsoft-Windows-SecurityHealthService and similar providers
// are not Security-Auditing, and their 4657 would otherwise be graded as a Run-key write.
const SECURITY_LOG = /^(?:security|microsoft-windows-security-auditing)$/i;

function isSecurity4657(channel: string, eid: number): boolean {
  return eid === REGISTRY_VALUE_MODIFIED && SECURITY_LOG.test(channel.trim());
}

/** The subject keys the mapper appends for this event: ObjectName + ObjectValueName on a 4657 only. */
export function regWriteKeys(base: readonly string[], channel: string, eid: number): string[] {
  return isSecurity4657(channel, eid) ? [...base, ...SUBJECT_KEYS] : [...base];
}

const FILE_ACCESS = new Set([4656, 4663]);

// The file a 4663 / 4656 is about (#4119). Files only: a registry key shown here would read as a
// written key to the rules that look for one, and these records are mostly reads.
function namesFile(channel: string, eid: number, ed: Row): boolean {
  if (!FILE_ACCESS.has(eid) || !SECURITY_LOG.test(channel.trim())) return false;
  const type = field(ed, "ObjectType").toLowerCase();
  return type === "file" || (!type && !/^\\registry\\/i.test(field(ed, "ObjectName")));
}

/** The subject keys of one record: the shared list, a 4657's key and value, a file access's file. */
export function objectSubjectKeys(base: readonly string[], channel: string, eid: number, ed: Row): string[] {
  const keys = regWriteKeys(base, channel, eid);
  return namesFile(channel, eid, ed) ? ["ObjectName", ...keys] : keys;
}

/** The written key as the row's `path`, where the tagger reads it uncapped; `{}` for any other event. */
export function regWritePath(channel: string, eid: number, ed: Row): { path?: string } {
  const key = isSecurity4657(channel, eid) ? field(ed, "ObjectName") : "";
  return key ? { path: key } : {};
}

/** Uncapped key + value-name identity for the aggregation key; the rendered subject caps each at 140. */
export function regWriteIdentity(channel: string, eid: number, ed: Row): string {
  if (!isSecurity4657(channel, eid)) return "";
  const key = field(ed, "ObjectName");
  const value = field(ed, "ObjectValueName");
  // JSON-encoded so a key or value name holding the delimiter cannot make two writes collide.
  return key || value ? `|reg=${JSON.stringify([key, value])}` : "";
}

// Security object-access records name the object in ObjectName. With no object in the fold key,
// reads of a.docx, b.xlsx and c.pdf by one process folded into one counted row that kept only a.docx,
// and the Sensitive Access panel showed one access (#3919). The handle-request (4656), handle-closed
// (4658) and object-deleted (4660) records folded the same way, so a real import kept one handle and
// one delete per account and the panel almost never showed a deletion candidate (#3920). The key now
// carries what one access is: the object, the process (pid + image), the logon session, the handle
// and the requested rights — a read and a delete of one object stay apart, and an identical repeat
// on the same object, handle and process still folds. A 4660 names no object, and one process that
// deletes several files in a row usually gets the same handle value back each time, so a 4660 also
// carries its time: separate deletes stay apart, a duplicate of one record still folds.
// A 5145 share check has no process or handle; it carries the uncapped share path and its rights.
const OBJECT_ACCESS = new Set([4656, 4658, 4660, 4663]);
const OBJECT_DELETED = 4660;
const OBJECT_READ = 4663;
const DELETE_ACCESS = 0x10000;
function isDeleteMask(mask: string): boolean {
  const n = Number.parseInt(mask, mask.trim().toLowerCase().startsWith("0x") ? 16 : 10);
  return Number.isFinite(n) && (n & DELETE_ACCESS) !== 0;
}
const SHARE_OBJECT_CHECK = 5145;

/** Uncapped identity of one object access for the aggregation key; "" for any other event. */
export function objectAccessIdentity(channel: string, eid: number, ed: Row, at = ""): string {
  if (!SECURITY_LOG.test(channel.trim())) return "";
  const mask = normaliseId(field(ed, "AccessMask")) ?? field(ed, "AccessMask");
  const logon = normaliseId(field(ed, "SubjectLogonId")) ?? "";
  if (eid === SHARE_OBJECT_CHECK) {
    const share = [field(ed, "ShareName"), field(ed, "ShareLocalPath"), field(ed, "RelativeTargetName")];
    return `|share=${JSON.stringify([...share, mask, logon])}`;
  }
  if (!OBJECT_ACCESS.has(eid)) return "";
  const pid = normalisePid(field(ed, "ProcessId"));
  // A non-delete 4663 leaves the handle out: every open of a file gets a new handle, and keying on it
  // would give one forensic row per open. A DELETE access keeps it, so the deletion pairing can join
  // its 4656 / 4660 (#3920).
  const handle =
    eid === OBJECT_READ && !isDeleteMask(mask)
      ? ""
      : (normaliseId(field(ed, "HandleId")) ?? field(ed, "HandleId"));
  const parts = [field(ed, "ObjectName"), pid ?? "", field(ed, "ProcessName"), logon, handle, mask];
  // JSON-encoded so an object name holding the delimiter cannot make two accesses collide.
  return `|obj=${JSON.stringify(eid === OBJECT_DELETED ? [...parts, at] : parts)}`;
}
