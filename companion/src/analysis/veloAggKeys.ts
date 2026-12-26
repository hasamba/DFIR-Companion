// Aggregation keys for the Velociraptor mappers, in one place so the rule they all follow is
// visible at once: the HOST LEADS, the unbounded field TRAILS, and boundedAggKey closes the key.
//
// Every key here used to put an unbounded field (a Sigma rule title, a scanned path, a download
// URL, a scheduled-task name, a persistence command line) BEFORE the host and then truncate the
// whole key at 400 characters. The host was therefore the first field truncation threw away, and
// the same detection on two machines came back as one finding on one machine — the cross-host
// merge #659 fixed for Windows events, arriving again through five more mappers.
//
// That is not a miscount. applyEventIdentity overwrites the survivor's path, hash and description
// with whichever row landed last, so a collision DELETES one host's evidence.
//
// Kept out of velociraptorImport.ts, which is frozen at its current size by the file-size ledger
// (#384) — see check-file-size.mjs.
import { boundedAggKey, boundedTextTo, foldVolatileIds } from "./aggKey.js";

// Volatile identifiers fold (foldVolatileIds), but never the HOST: digit-stripping WS01 and WS02
// recreates the exact merge the host-first ordering exists to prevent. Every key below therefore
// normalises its DISCRIMINATOR fields only, with the host held literal.

// Sigma with no parsed event underneath. The rule title is the only discriminator besides the host,
// and a verbose Sigma title reaches the bound on its own.
export function sigmaAggKey(host: string, title: string): string {
  return boundedAggKey(`vr-sigma|${host.toLowerCase()}|${title.toLowerCase()}`);
}

// A DetectRaptor verdict on a file / registry key / named pipe. `subject` is the matched path,
// process, pipe or evidence line — the field that can exhaust the bound by itself.
export function detectionAggKey(host: string, title: string, subject: string): string {
  return boundedAggKey(
    `vr-det|${host.toLowerCase()}|${foldVolatileIds(`${title}|${subject}`.toLowerCase())}`,
  );
}

// A DetectRaptor verdict overlaid on a parsed Windows event. The Windows key already leads with its
// own host, so it goes first and the verdict title — the unbounded half — trails it.
export function detectionOverlayAggKey(windowsAggKey: string, title: string): string {
  return boundedAggKey(`vr-det|${windowsAggKey}|${title.toLowerCase()}`);
}

// A Zone.Identifier download. The source URL trails: a real download URL carries query strings and
// tracking parameters that pass 400 characters routinely.
export function downloadAggKey(host: string, name: string, urlDisplay: string): string {
  return boundedAggKey(
    `vr-download|${host.toLowerCase()}|${foldVolatileIds(`${name}|${urlDisplay}`.toLowerCase())}`,
  );
}

// An $MFT entry. The path's digits fold to `#` so a sweep over numbered files collapses; the HOST
// never folds (WS-01 and WS-02 are two hosts — the key used to fold them into one). A row that IS
// an alternate data stream (#932 item 3) keeps its host path AND its stream name EXACT and closes
// with a digest: `note1.txt:payload.dll` and `note2.txt:payload.dll` are two rows, `payload1.dll`
// and `payload2.dll` are two rows, and a stream past character 400 is its own row.
export function mftAggKey(
  host: string,
  macb: string,
  path: string,
  stream?: { hostPath: string; stream: string } | null,
): string {
  const folded = (s: string): string => s.toLowerCase().replace(/\d+/g, "#");
  const lead = `vr|mft|${host.toLowerCase()}|${macb.toLowerCase()}`;
  if (stream)
    return boundedAggKey(`${lead}|${stream.hostPath.toLowerCase()}|ads:${stream.stream.toLowerCase()}`);
  return `${lead}|${folded(path)}`.slice(0, 400);
}

// A scheduled task. The task name is a nested path and is the unbounded field.
export function taskAggKey(host: string, taskName: string): string {
  return boundedAggKey(`vr-task|${host.toLowerCase()}|${foldVolatileIds(taskName.toLowerCase())}`);
}

// A PersistenceSniper autostart. `subject` is the entry's Value (a command line) or its Path — what
// actually distinguishes one autostart from another, and the field with no length ceiling.
export function persistenceAggKey(host: string, technique: string, subject: string): string {
  return boundedAggKey(
    `vr-persist|${host.toLowerCase()}|${foldVolatileIds(`${technique}|${subject}`.toLowerCase())}`,
  );
}

// The generic row (any artifact without a dedicated mapper). `base` is the row's lead text.
export function genericVrAggKey(host: string, artifact: string, base: string): string {
  return boundedAggKey(`vr|${host.toLowerCase()}|${foldVolatileIds(`${artifact}|${base}`.toLowerCase())}`);
}

// A graded line of a shell history file. Nothing folds: two commands that differ in an address or a port
// are two events (#4229). `lead` is the text the row shows before the command (artifact, account).
export function typedHistoryAggKey(host: string, lead: string, line: string): string {
  return boundedAggKey(`vr-typed|${host.toLowerCase()}|${lead}|${line}`);
}

// A USN change-journal row: the operation (Reason) and the path it touched.
export function usnAggKey(host: string, reason: string, path: string): string {
  return boundedAggKey(`vr|usn|${host.toLowerCase()}|${foldVolatileIds(`${reason}|${path}`.toLowerCase())}`);
}

// A forensic-artifact action row (Prefetch, Shellbags, UserAssist, Amcache, LNK, browser history …).
export function actionAggKey(host: string, artifact: string, action: string, subject: string): string {
  return boundedAggKey(
    `vr|${host.toLowerCase()}|${foldVolatileIds(`${artifact}|${action}|${subject}`.toLowerCase())}`,
  );
}

// A pslist/pstree row. The pid is not in the key; the parent pid folds with the other ids.
export function pslistAggKey(host: string, name: string, ppid: string, subject: string): string {
  return boundedAggKey(
    `vr-pslist|${host.toLowerCase()}|${foldVolatileIds(`${name}|${ppid}|${subject}`.toLowerCase())}`,
  );
}

// A netstat row. Ports fold as they always have; the host and the remote address stay exact, so two
// peers are two events and each keeps its own destination (#4079).
export function netstatAggKey(
  host: string,
  name: string,
  status: string,
  lport: string,
  raddr: string,
  rport: string,
): string {
  const lead = foldVolatileIds(`${name}|${status}|${lport}`.toLowerCase());
  return boundedAggKey(
    `vr-netstat|${host.toLowerCase()}|${lead}|${raddr.toLowerCase()}|${foldVolatileIds(rport)}`,
  );
}

// A startup item. The key used to hold no host at all, so one Run key on many machines was one event.
export function startupAggKey(host: string, name: string, ospath: string): string {
  return boundedAggKey(
    `vr-startup|${host.toLowerCase()}|${foldVolatileIds(`${name}|${ospath}`.toLowerCase())}`,
  );
}

// A Sigma verdict overlaid on a parsed Windows event. The Windows key leads with its host; the rule
// title is unbounded and trails. It used to LEAD, so a long title pushed the host out (#1917 review).
export function sigmaOverlayAggKey(windowsAggKey: string, title: string): string {
  return boundedAggKey(`vr-sigma|${windowsAggKey}|${title.toLowerCase()}`);
}

// The message fingerprint that splits detections sharing a title. Bounded with a digest of the whole
// key rather than cut, so a long key cannot lose its host or its fingerprint to the cut.
export function withMessageFingerprint(aggKey: string, fp: string): string {
  return boundedTextTo(`${aggKey}|m:${fp}`, 440);
}
