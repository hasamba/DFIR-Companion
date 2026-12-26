// A security-product registry setting that a PowerShell pipeline only READ (event 4103,
// and event 800 of the older log).
//
// 4103 logs every command of a pipeline with its arguments. The Defender registry rule in tags.yaml
// matches the setting's path in that text, so an agent or a baseline script that looked at the setting
// graded High as tampering. This marks such a row, the row says so in a note, and the rule skips it.
//
// The note stops a raise, so the pipeline must be PROVEN read-only, on the whole payload (the
// description is clipped, and a write may follow the clip):
//   - every command it ran is one that reads or prints. A script's own function, an alias, a
//     module-qualified name or a script block in the pipeline is not known to, so the row is left alone;
//   - Get-Item, Get-ChildItem, Get-Acl and New-Object are left out on purpose: they return objects a
//     script can write through, and 4103 does not log a .NET call;
//   - Select-Object, Sort-Object, Measure-Object, Format-* and ConvertTo-Html are left out too: a
//     computed column is a script block. Out-File stays, it writes files and never a registry value;
//   - the payload is short enough to be whole. Windows cuts one event at about 32,000 characters.
// An 800 also holds the whole source line, which can name the setting, or change it with a program or a
// later command that its details do not list. So the line must hold no change either, and the record
// must hold all of the details.
// Reading the EXCLUSION list keeps its grade: it shows an intruder where Defender does not look. Pure.

import type { MappedEvent } from "./siemImport.js";
import { appendRowNote, SETTING_READ_MARKER } from "./derivedNote.js";
import { PIPELINE_EID } from "./psAccount.js";
import { writesSetting } from "./scriptSettingWrite.js";

export const SETTING_READ_NOTE = "PowerShell read or printed it, no command in this record changes it";
const SETTING_READ_ACTION = "security-setting-read";
const SETTING_READ_AGG_SUFFIX = "|setting-read";

const PIPELINE_LOGGED = 4103;
const WHOLE_PAYLOAD_MAX = 30_000;
const SECURITY_SETTING =
  /\\windows defender\b|\\windows advanced threat protection\b|\\services\\(?:windefend|wdnissvc|wdfilter|wdboot|sense|securityhealthservice|wscsvc|mpssvc)\b/i;
const EXCLUSIONS = /exclusion/i;

const INVOCATION = "CommandInvocation(";
// As PowerShell writes it: the name twice. A function named to break the brackets does not fit.
const INVOKED = /CommandInvocation\(([A-Za-z]+-[A-Za-z]+)\): "\1"/g;
const READS_OR_PRINTS: ReadonlySet<string> = new Set([
  "get-itemproperty",
  "get-itempropertyvalue",
  "get-service",
  "get-content",
  "get-date",
  "get-location",
  "get-member",
  "test-path",
  "write-verbose",
  "write-host",
  "write-output",
  "write-debug",
  "write-warning",
  "write-information",
  "out-null",
  "out-string",
  "out-default",
  "out-host",
  "out-file",
  "select-string",
  "convertto-json",
  "convertto-csv",
  "convertto-xml",
  "join-path",
  "split-path",
]);

// Changes that take a setting away or stop the service. writesSetting() looks for a new value only.
const REMOVES_OR_STOPS =
  /\b(?:remove|clear|rename|move|copy|stop|set)-(?:item|itemproperty|service)\b|\b(?:reg|sc|net1?)(?:\.exe)?["']?\s+(?:delete|restore|config|stop)\b/i;

const changesSetting = (sourceLine: string): boolean =>
  writesSetting(sourceLine) || REMOVES_OR_STOPS.test(sourceLine);

/**
 * Did this pipeline name a security product's setting and run only commands that read or print?
 * `sourceLine` is the command line an 800 record holds beside the payload.
 */
export function onlyReadsSecuritySetting(payload: string, sourceLine = ""): boolean {
  const texts = [payload, sourceLine];
  if (texts.some((t) => t.length > WHOLE_PAYLOAD_MAX || EXCLUSIONS.test(t))) return false;
  if (!texts.some((t) => SECURITY_SETTING.test(t))) return false;
  if (sourceLine && changesSetting(sourceLine)) return false;
  const commands = [...payload.matchAll(INVOKED)].map((m) => m[1].toLowerCase());
  if (!commands.length || commands.length !== payload.split(INVOCATION).length - 1) return false;
  return commands.every((c) => READS_OR_PRINTS.has(c));
}

/** The structured mark annotateSettingRead reads; undefined for every other record. */
export function settingReadEvent(
  eid: number,
  isPowerShell: boolean,
  field: (key: string) => string,
): { action: string } | undefined {
  if (!isPowerShell) return undefined;
  const read =
    eid === PIPELINE_LOGGED
      ? onlyReadsSecuritySetting(field("Payload"))
      : eid === PIPELINE_EID &&
        field("MessageTotal") === "1" && // psPipelineRecord.ts: the engine says these are all the details
        onlyReadsSecuritySetting(field("Payload"), field("CommandLine"));
  return read ? { action: SETTING_READ_ACTION } : undefined;
}

/** Says so on the row, and keeps it apart from a row with the same clipped text that did more. */
export function annotateSettingRead(m: MappedEvent): void {
  if (m.canonical?.event.action !== SETTING_READ_ACTION) return;
  if (m.aggKey.endsWith(SETTING_READ_AGG_SUFFIX)) return;
  m.description = appendRowNote(m, SETTING_READ_MARKER, SETTING_READ_NOTE);
  m.aggKey = `${m.aggKey}${SETTING_READ_AGG_SUFFIX}`;
}
