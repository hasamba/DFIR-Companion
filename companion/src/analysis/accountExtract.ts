// Account extraction from event text (DOMAIN\user and user@domain), moved out of assetGraph.ts
// (#3664) so the per-event memo (eventAccounts.ts) can sit between it and the asset graph without an
// import cycle. assetGraph.ts re-exports every name here, so existing imports keep working.

import { isAccountNoise } from "./accountNoise.js";
import { wordRunBefore } from "./wordRunBefore.js";

// DOMAIN\user — guarded so it does not match file-path segments (a profile folder under C:\Users).
// UPN/email accounts.
// Read the #3049 way (anonUsernames.ts NETBIOS_ACCT): Unicode letters, no cap on the user half, and a
// qualifier that starts right after a non-ASCII letter is read back to the start of its word (#3058).
const NETBIOS_ACCT =
  /(?<![\\/:.\w])(\p{L}[\p{L}\p{N}.-]{1,14})\\([\p{L}\p{N}._$-]{2,})(?![\\/\p{L}\p{N}_])/gu;
// The reading before #3058: ASCII only, the user half capped at 20 characters.
const LEGACY_NETBIOS_ACCT =
  /(?<![\\/:.\w])([A-Za-z][A-Za-z0-9.-]{1,14})\\([A-Za-z0-9._$-]{2,20})(?![\\/\w])/g;
// Tried where the last account ended, and from there on only at the start of a run of name characters:
// a later start in one run finds nothing its first does not, and trying each reads the run again.
const UPN_HERE = /([A-Za-z0-9._-]{2,}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/y;
const UPN_LATER = /(?<![A-Za-z0-9._-])([A-Za-z0-9._-]{2,}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g;

function upnAccounts(text: string, out: Set<string>): void {
  let from = 0;
  for (;;) {
    UPN_HERE.lastIndex = UPN_LATER.lastIndex = from;
    const m = UPN_HERE.exec(text) ?? UPN_LATER.exec(text);
    if (!m) return;
    out.add(m[1]);
    from = m.index + m[0].length;
  }
}
// Registry hive roots are included for the same reason as filesystem roots: "HKU\S-1-5-21-…" is a
// path, not a logon — and because the user half is length-capped, the SID's RID gets truncated, so
// distinct users on distinct hosts would otherwise collapse into one identical bogus "account".
const PATH_DOMAINS =
  /^(Users|Windows|Program|ProgramData|ProgramFiles|System|System32|AppData|Device|Temp|Documents|Desktop|Downloads|HKU|HKLM|HKCU|HKCR|HKCC|Registry)$/i;
// The right-hand side ends in a file extension → it's a path segment (e.g. Zip\7z.exe), not a
// DOMAIN\user. Real Windows usernames don't end in .exe/.dll/etc. Curated (not "any dotted suffix")
// so legitimate dotted accounts like CORP\first.last are NOT rejected.
export const FILE_EXT_USER =
  /\.(exe|dll|sys|drv|scr|com|cpl|ocx|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|lnk|url|reg|inf|zip|rar|7z|gz|tgz|tar|cab|iso|img|txt|log|csv|tsv|json|xml|yaml|yml|ini|cfg|conf|dat|bin|db|sqlite|tmp|temp|dmp|mem|evtx|pcap|doc|docx|xls|xlsx|ppt|pptx|pdf|rtf|png|jpe?g|gif|bmp|svg|ico|md|sh|py|pl|rb|php|jar|so|dylib|key|pem|crt|cer|pfx)$/i;

// NETBIOS_ACCT's lookbehind only rejects a separator ADJACENT to the domain, so it misses every
// path segment containing a space: in "…\Explorer\Shell Folders\Common Startup" the match begins
// after the space and yields "Folders\Common". Same for "C:\Program Files\Windows Defender\…"
// ("Files\Windows") and "…\Google\Drive File Stream\<version>\…" ("Stream\<version>"). These fake
// accounts then look "shared" across every host that ran the same software.
//
// A match is inside a path when the nearest preceding separator is joined to it by nothing but
// path-segment text (words, spaces, dots, hyphens). Three things end a path, so anything after
// them is a real account reference: prose punctuation (", " / "=" / parens — "(EID 4624) -
// FAIRHAVEN\jdoe"), a spaced dash ("…\Zip\7z.exe - by CORP\jdoe"), and a filename extension,
// which terminates the path at a leaf. The gap is also capped — a long clean run is prose.
const PATH_GAP_MAX = 40;
const PATH_GAP = /^[A-Za-z0-9 ._$-]*$/;
const PATH_ENDED = /\s-\s|\.[A-Za-z0-9]{1,4}\b/; // spaced dash, or a filename extension
function insidePathSegment(text: string, at: number): boolean {
  if (at === 0) return false;
  // Search the ORIGINAL string with a fromIndex rather than slicing off a prefix per match —
  // descriptions are long and this runs for every DOMAIN\user hit, so the prefix copies alone
  // cost ~270ms on a 10k-event report.
  const sep = Math.max(text.lastIndexOf("\\", at - 1), text.lastIndexOf("/", at - 1));
  if (sep < 0) return false; // no path anywhere before this match
  if (at - sep - 1 > PATH_GAP_MAX) return false; // too far from the path to be part of it
  const gap = text.slice(sep + 1, at);
  return PATH_GAP.test(gap) && !PATH_ENDED.test(gap);
}

export function extractAccounts(text: string): string[] {
  const out = new Set<string>();
  netbiosAccounts(text, NETBIOS_ACCT, true, out, isAccountNoise);
  upnAccounts(text, out);
  return [...out];
}

/**
 * The accounts the anonymizer learns from: extractAccounts plus the DOMAIN\user readings of the
 * pattern before #3058, so a name or internal domain learned before is still learned (an `é` in a
 * profile path read a different qualifier, and a user half over 20 characters a shorter one).
 */
export function learnableAccounts(text: string): string[] {
  const out = new Set<string>();
  netbiosAccounts(text, NETBIOS_ACCT, true, out);
  upnAccounts(text, out);
  netbiosAccounts(text, LEGACY_NETBIOS_ACCT, false, out);
  return [...out];
}

// `isNoise` (extractAccounts only, #3459) drops device IDs and script variables; learnableAccounts
// passes none, so the anonymizer keeps learning from every reading it learned from before.
type NoiseCheck = (text: string, at: number, end: number, qualifier: string, user: string) => boolean;

function netbiosAccounts(
  text: string,
  re: RegExp,
  readBack: boolean,
  out: Set<string>,
  isNoise?: NoiseCheck,
): void {
  re.lastIndex = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const back = readBack ? wordRunBefore(text, m.index) : "";
    const at = m.index - back.length;
    const qualifier = back + m[1];
    if (PATH_DOMAINS.test(qualifier)) continue; // skip path segments masquerading as DOMAIN\user
    if (FILE_EXT_USER.test(m[2])) continue; // skip Folder\file.ext (e.g. Zip\7z.exe) — a file, not a user
    if (insidePathSegment(text, at)) continue; // skip "Shell Folders\Common" — a spaced path segment, not a user
    if (isNoise?.(text, at, m.index + m[0].length, qualifier, m[2])) continue; // USBSTOR\Disk…, "Domain\$_"
    out.add(`${qualifier}\\${m[2]}`);
  }
}
