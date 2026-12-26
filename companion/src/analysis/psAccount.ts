import { firstKeyed, getCI, isObject, str } from "./siemFieldPick.js";
import { accountEntity, type RoleBlocks } from "./winAccountRoles.js";

// The account a PowerShell record ran under (#4212). A 4104 or 4103 record has no account in its event
// data. Windows writes the SID in the System block, and a shipper can add the name it resolved. Without
// them one script run by two accounts folded into one counted row that named nobody.
//
// Read on PowerShell channels only, where the System block's user is who ran the script. On other
// channels it can be the service that wrote the log. Pure. A SID is never written as a name, and no name
// is looked up for a SID.

type Row = Record<string, unknown>;

/** Every spelling of the System block's `Security UserID`, relative to the record or to its Event wrapper. */
export const SYSTEM_SID_PATHS = [
  "SystemData.Security_attributes.UserID", // Chainsaw's flat hunt row
  "System.Security.UserID",
  "System.Security_attributes.UserID",
  "System.Security.#attributes.UserID", // the evtx crate's spelling in a nested Chainsaw document
] as const;

const SID_KEYS = [
  "SecurityUserID", // the key the EVTX-XML / Chainsaw / Velociraptor flatteners write
  "winlog.user.identifier",
  "user.identifier", // Winlogbeat 6
  "user.id", // ECS
  "UserSID", // DetectRaptor's flat row
  ...["", "Event.", "_Event."].flatMap((wrapper) => SYSTEM_SID_PATHS.map((path) => wrapper + path)),
  "UserID", // NXLog
];
const NAME_KEYS = [
  { domain: "winlog.user.domain", name: "winlog.user.name" },
  { domain: "user.domain", name: "user.name" },
  { domain: "Domain", name: "AccountName" }, // NXLog
];
const CONTEXT_USER = "User";
const MAX_NAME = 256;
const SID = /^S-1-\d{1,14}(?:-\d{1,10}){1,15}$/i;
const NOBODY_SID = "S-1-0-0";

/**
 * One `Key = value` line of a 4103 / 4100 ContextInfo, only when exactly one line carries that key.
 * Host Application sits ABOVE Script Name, User and Runspace ID in the block, and it is the invoker's
 * command line: a newline in it forges a second line that a first-match read finds first (#1555). Two
 * lines for one key are ambiguous, so neither is read.
 */
export function contextInfoLine(contextInfo: string, key: string): string {
  const hits: string[] = [];
  // Line by line, not one expression over the block: an attacker's long command line stands in it.
  for (const line of contextInfo.split(/[\r\n\u2028\u2029]+/)) {
    const at = line.indexOf("=");
    if (at >= 0 && line.slice(0, at).trim().toLowerCase() === key.toLowerCase())
      hits.push(line.slice(at + 1).trim());
  }
  return hits.length === 1 ? hits[0] : "";
}

/** Pipeline execution details, in the older "Windows PowerShell" log. */
export const PIPELINE_EID = 800;
const CONTEXT_LINE = /^\t?[A-Za-z]+=.*$/;

/**
 * The block of `\t<Key>=<value>` lines the engine writes as one element of an 800 or a 400 record, when
 * every line has that shape and each key in `unique` appears exactly once; else "". The elements beside it
 * are the script's own text, and a value in the block can hold a newline: both can forge a line.
 */
export function engineContextBlock(block: string, unique: readonly string[]): string {
  const lines = block.split(/\r?\n/).filter((l) => l.trim() !== "");
  if (lines.length === 0 || !lines.every((l) => CONTEXT_LINE.test(l))) return "";
  const count = (key: string) => lines.filter((l) => new RegExp(`^\\t?${key}=`).test(l)).length;
  return unique.every((key) => count(key) === 1) ? block : "";
}

/** One unnamed element of a record (from 1), in each spelling the readers and the shippers give it. */
export function unnamedElement(data: Row, position: number): { key: string; value: string } | undefined {
  const list = getCI(data, "Data");
  const elements = isObject(list) ? list["#text"] : list; // the evtx crate's spelling (Chainsaw)
  if (Array.isArray(elements)) return { key: "Data", value: str(elements[position - 1]) };
  return firstKeyed(data, [`Data${position}`, `param${position}`]); // the EVTX-XML reader's, Winlogbeat's
}

/** Who ran the pipeline of an 800 record, whose log has no SID (#4234). Never read from its message. */
function pipelineUser(data: Row): Named | undefined {
  const second = unnamedElement(data, 2);
  const block = second ? engineContextBlock(second.value, ["UserId"]) : "";
  const user = /^\t?UserId=(.*)$/m.exec(block)?.[1] ?? "";
  return second && named("", user.trim(), [`EventData.${second.key}`]);
}

function recordedSid(rec: Row): { key: string; value: string } | undefined {
  for (const key of SID_KEYS) {
    const hit = firstKeyed(rec, [key]);
    if (hit && SID.test(hit.value) && hit.value !== NOBODY_SID)
      return { key, value: hit.value.toUpperCase() };
  }
  return undefined;
}

/** Whether a record is on a PowerShell channel, the only ones whose user is read here. */
export const isPowerShellChannel = (channel: string): boolean => /powershell/i.test(channel);

/** The SID of a PowerShell row, for the importers that build their own flat record; "" when none. */
export function powerShellUserSid(channel: string, row: Row): string {
  return isPowerShellChannel(channel) ? (recordedSid(row)?.value ?? "") : "";
}

type Named = Pick<RoleBlocks, "actor" | "actorFields">;

function named(domain: string, name: string, fields: string[]): Named | undefined {
  if (!name || name.length > MAX_NAME || SID.test(name)) return undefined;
  const actor = accountEntity(name, domain, "");
  return actor ? { actor, actorFields: fields } : undefined;
}

function recordedName(rec: Row): Named | undefined {
  for (const keys of NAME_KEYS) {
    const read = (key: string): string => firstKeyed(rec, [key])?.value ?? "";
    const who = named(read(keys.domain), read(keys.name), [keys.domain, keys.name]);
    if (who) return who;
  }
  return undefined;
}

/** Who ran the script of a PowerShell-channel record, in the form winRoleBlocks uses; empty when not recorded. */
export function powerShellAccount(rec: Row, data: Row, eid?: number): RoleBlocks {
  const sid = recordedSid(rec);
  const who =
    recordedName(rec) ??
    (sid
      ? undefined
      : eid === PIPELINE_EID
        ? pipelineUser(data)
        : named("", contextInfoLine(str(getCI(data, "ContextInfo")), CONTEXT_USER), [
            "EventData.ContextInfo",
          ]));
  if (!sid && !who) return {};
  return {
    ...who,
    account: {
      ...(sid ? { id: sid.value } : {}),
      ...(who?.actor ? { name: who.actor.name } : {}),
      ...(who?.actor?.domain ? { domain: who.actor.domain } : {}),
    },
    ...(sid ? { accountIdField: sid.key } : {}),
  };
}
