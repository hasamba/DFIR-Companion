// Does a logged PowerShell script hold a write that can change a security setting (#4163)?
//
// The setting rules of tradecraftRules.ts match the NAME of a setting. In a command line that is
// enough. A script also names a setting to read it: a baseline scanner, an installer and Windows' own
// generated Defender module do. So for a logged script those rules count only when this finds a write
// anywhere in the script. A tighter distance would lose a loop over a list of names and a splatted table.
//
// A wrong "yes" keeps today's High; a wrong "no" takes an attack out of the AI's view. So every doubt is
// a "yes": a comment that names Set-ItemProperty counts, and the text is also read with its backticks and
// string joins removed, at any length (commandNormalize.ts stops at 8,192 characters). Pure.

const DEFENDER_NAMES = "disableantispyware|disableantivirus|disablerealtimemonitoring";
// The value that weakens the machine: 1 for these, 0 for the others.
const WEAK_WHEN_ON = `(?:${DEFENDER_NAMES}|uselogoncredential)`;
const WEAK_WHEN_OFF =
  "(?:enablelua|consentpromptbehavioradmin|runasppl|disablerestrictedadmin|tamperprotection)";
const ON = "(?:\\$?true|(?:dword:)?(?:0x)?0*1)(?![\\w.])";
const OFF = "(?:\\$?false|(?:dword:)?(?:0x)?0+)(?![\\w.])";

/** `name = value`, `'name', value`, `-Name name -Value value`, `/v name /d value`. Not `name -eq value`. */
function given(name: string, value: string): string {
  const assigned = `["']?\\]?\\s*[=:,]\\s*(?:\\[\\w+\\]\\s*)?["']?`;
  const argument = `["']?\\s+(?:[-/]\\w+\\s+["']?\\w+["']?\\s+)?(?:-value|/d)\\s+["']?`;
  return `\\b${name}(?:${assigned}|${argument})${value}|-${name}\\s+${value}`;
}

const WRITES: readonly RegExp[] = [
  /\b(?:set|new)-item(?:property)?\b/i,
  // Its aliases, where a command can stand. PowerShell event 4103 writes `CommandInvocation(sp)`.
  /(?:^|[\n;|{(=&])[^\S\n]*(?:sp|si|ni)(?=[\s)])/i,
  // With an option or a splat, or as event 4103 writes it. The bare name is in every module listing.
  /\bset-mppreference(?:\s+[-@]|\):)/i,
  /\breg(?:\.exe)?\b[\s\S]{0,40}?\b(?:add|import)\b(?!-)|\bregedit\b/i,
  // A registry key object, the .NET class, and the Windows API (RegSetValueEx).
  /setvalue(?:ex[aw]?)?["']?\s*\(/i,
  /\bset(?:dword|qword|string|expandedstring|multistring|binary)value\b/i, // WMI StdRegProv
  /\b(?:invoke-(?:cim|wmi)method|set-(?:ciminstance|wmiinstance)|icim|iwmi|scim|swmi|wmic)\b|\[wmiclass\]/i,
  // The group policy cmdlets, and a script's own helper such as Set-RegValue.
  /\b(?:set|new|add|write)-\w*reg\w*/i,
  new RegExp(given(WEAK_WHEN_ON, ON), "i"),
  new RegExp(given(WEAK_WHEN_OFF, OFF), "i"),
];

const STRING_JOIN = /["']\s*\+\s*["']/g;

/** True when the script holds a write that can change a security setting, or may hold one. */
export function writesSetting(script: string): boolean {
  const joined = script.replaceAll("`", "").replace(STRING_JOIN, "");
  const readings = joined === script ? [script] : [script, joined];
  return readings.some((text) => WRITES.some((re) => re.test(text)));
}
