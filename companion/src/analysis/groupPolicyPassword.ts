// Which Group Policy password files and values a PowerShell transcript's OUTPUT shows (#4187). A policy file
// on the domain share can hold a password in `cpassword`, encrypted with a key that Microsoft published, so
// the value is as good as the password. The lines are read one at a time, before any limit on what is kept:
// a search of the whole share prints thousands of them.
//
// A file is one of the six names the tag rule gpp_sysvol_password_file knows, in a policy on SYSVOL. A value
// is `cpassword` with at least 22 base64 characters, the shortest encrypted block, in the forms PowerShell
// prints it: XML, a property list, JSON, JSON inside a string. A cleaned file keeps cpassword="", no value.
//
// The values are only counted, never returned, and get no id: with a public key an id could be guessed back.
// Pure, no AI.

import { folderPath } from "./savedPasswordListing.js";

const FILE_NAME = String.raw`\\(?:groups|services|scheduledtasks|datasources|drives|printers)\.xml\b`;
/** Where a list on one line goes on to the next share. */
const NEXT_SHARE = String.raw`[\s,;]\\\\`;
/** One bounded repeat only: a second one makes a hostile line slow. The policy folder is checked after. */
const FILE = String.raw`\\sysvol\\(?:(?!${NEXT_SHARE})[^"<>|*?:\r\n]){0,600}?${FILE_NAME}`;
const VALUE = String.raw`\bcpassword(?:\\{0,4}["'])?[ \t]{0,32}[:=][ \t]{0,32}(?:\\{0,4}["'])?([A-Za-z0-9+/]{22,})`;

const NAMES_FILE = new RegExp(FILE_NAME, "i");
const IN_POLICY = /\\policies\\/i;
const SHOWS_VALUE = new RegExp(VALUE, "i");
const FILES = new RegExp(FILE, "gi");
const VALUES = new RegExp(VALUE, "gi");
const SHARES = new RegExp(NEXT_SHARE, "g");

export interface GroupPolicyPasswords {
  /** Different files, first-seen order, each from its server or drive. */
  files: string[];
  /** How many different encrypted values. */
  values: number;
}

/** The policy files a text names, by where each stands in it. */
function policyFiles(text: string): { start: number; end: number }[] {
  if (!NAMES_FILE.test(text)) return [];
  return [...text.matchAll(FILES)]
    .filter((m) => IN_POLICY.test(m[0]))
    .map((m) => ({ start: m.index, end: m.index + m[0].length }));
}

/** Whether the text shows such a file or value. */
export function showsGroupPolicyPassword(text: string): boolean {
  return SHOWS_VALUE.test(text) || policyFiles(text).length > 0;
}

/** Reads output lines and keeps which files and how many values they show. */
export class GroupPolicyPasswordScan {
  private readonly files = new Map<string, string>();
  private readonly values = new Set<string>();

  /** Reads one line; true when it shows a file or a value. */
  read(line: string): boolean {
    const values = [...line.matchAll(VALUES)];
    for (const m of values) this.values.add(m[1]);
    const files = policyFiles(line);
    const shares = files.length ? [...line.matchAll(SHARES)].map((m) => m.index + 1) : [];
    let next = 0;
    let from = 0; // where the path can begin: after the file, or the share, before it on the line
    for (const { start, end } of files) {
      while (next < shares.length && shares[next] <= start) from = Math.max(from, shares[next++]);
      const path = folderPath(line, end, from);
      const key = path.toLowerCase();
      if (!this.files.has(key)) this.files.set(key, path);
      from = end;
    }
    return values.length + files.length > 0;
  }

  result(): GroupPolicyPasswords {
    return { files: [...this.files.values()], values: this.values.size };
  }
}
