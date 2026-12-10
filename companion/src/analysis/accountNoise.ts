// DOMAIN\user look-alikes that are not accounts (#3459). Used only by extractAccounts, the reading
// that the Story-so-far line, the asset graph, the swimlane and host ranking show. The anonymizer's
// learnableAccounts deliberately keeps the wider reading so redaction never loses evidence.

// Plug-and-Play enumerators that never name a NetBIOS domain: anything under them is a device
// instance ID (USB drive history, disks, portable devices).
const DEVICE_ENUMERATORS = new Set([
  "USBSTOR",
  "SCSI",
  "IDE",
  "WPDBUSENUM",
  "SWD",
  "BTHENUM",
  "HDAUDIO",
  "USBPRINT",
]);
// Enumerators whose name a real domain could also carry (ROOT\alice, STORAGE\svc_backup): only a
// hardware ID (VID_1234, ROOT_HUB, case-sensitive) or a device-ID separator (&, #) right after the
// user half marks a device, so STORAGE\DiskAdmin and ROOT\dev_ops stay accounts.
const AMBIGUOUS_ENUMERATORS = new Set(["USB", "HID", "PCI", "ACPI", "ROOT", "STORAGE", "DISPLAY", "UMB"]);
const DEVICE_USER = /^(?:(?:VID|PID|VEN|DEV)_[0-9A-F]{4}|ROOT_HUB)/;
const DEVICE_ID_SEPARATOR = /^[&#]/;
const HAS_WORD_CHAR = /[\p{L}\p{N}]/u;

function isDeviceId(qualifier: string, user: string, after: string): boolean {
  const root = qualifier.toUpperCase();
  if (DEVICE_ENUMERATORS.has(root)) return true;
  if (!AMBIGUOUS_ENUMERATORS.has(root)) return false;
  return DEVICE_USER.test(user) || DEVICE_ID_SEPARATOR.test(after);
}

// PowerShell interpolation: "$Domain\$User" (the qualifier is itself a variable), a user half that
// is a variable ("CORP\$User", "Domain\$_"), or one with no letter or digit at all. Windows accounts
// do not start with "$"; a machine account ends with one, so CORP\WS01$ stays an account.
function isScriptVariable(before: string, user: string): boolean {
  return before === "$" || user.startsWith("$") || !HAS_WORD_CHAR.test(user);
}

// Two GUID-style IDs joined by a backslash ("…-BD52E6F0A9C7\8E2B4D6F-1A3C-…"): the "domain" is a
// long all-hex group (the tail of one ID) and the "user" is the start of the next ID. Both halves
// must look like that, so DC01\admin, CORP\ADDED01 and a GUID-named virtual account under a word
// domain all stay accounts.
const HEX_ID_QUALIFIER = /^[0-9A-F]{8,}$/i;
const HEX_ID_USER = /^[0-9A-F]{8}(?:-[0-9A-F]{0,12}){1,4}$/i;

function isJoinedHexId(qualifier: string, user: string): boolean {
  return HEX_ID_QUALIFIER.test(qualifier) && HEX_ID_USER.test(user);
}

// A module-qualified PowerShell cmdlet ("PowerShellGet\Find-Module", "Microsoft.PowerShell.Core\
// Where-Object"): the user half is an approved verb, a hyphen and a capitalised noun. Judged on the
// user half alone because the module half is often a fragment — a long module name broken mid-word in
// the event text reads as "rShell.Core" or "nagement". Case-sensitive, so CORP\get-admin and
// CORP\Set-up stay accounts; the one cost is an account named exactly like a cmdlet.
const CMDLET_VERBS = [
  // Common, communications, data, lifecycle, diagnostic, security, other (Get-Verb)
  "Add|Clear|Close|Copy|Enter|Exit|Find|Format|Get|Hide|Join|Lock|Move|New|Open|Optimize|Pop|Push",
  "Redo|Remove|Rename|Reset|Resize|Search|Select|Set|Show|Skip|Split|Step|Switch|Undo|Unlock|Watch",
  "Connect|Disconnect|Read|Receive|Send|Write",
  "Backup|Checkpoint|Compare|Compress|Convert|ConvertFrom|ConvertTo|Dismount|Edit|Expand|Export",
  "Group|Import|Initialize|Limit|Merge|Mount|Out|Publish|Restore|Save|Sync|Unpublish|Update",
  "Approve|Assert|Build|Complete|Confirm|Deny|Deploy|Disable|Enable|Install|Invoke|Register",
  "Request|Restart|Resume|Start|Stop|Submit|Suspend|Uninstall|Unregister|Wait",
  "Debug|Measure|Ping|Repair|Resolve|Test|Trace",
  "Block|Grant|Protect|Revoke|Unblock|Unprotect|Use",
  // Core cmdlets whose verb is not on the approved list
  "Where|ForEach|Sort|Tee",
].join("|");
const CMDLET_USER = new RegExp(`^(?:${CMDLET_VERBS})-[A-Z][A-Za-z0-9]{2,}$`);

// A WMI namespace ("root\cimv2", "ROOT\SecurityCenter2"): the qualifier is "root" and the user half
// a well-known leaf namespace. Anything else under ROOT (ROOT\alice) stays an account.
const WMI_NAMESPACES = new Set(
  [
    "cimv2",
    "wmi",
    "default",
    "subscription",
    "securitycenter",
    "securitycenter2",
    "standardcimv2",
    "microsoft",
    "directory",
    "rsop",
    "policy",
    "interop",
    "hardware",
    "cli",
    "ccm",
    "ccmvdi",
    "sms",
    "nap",
    "msapps12",
    "aspnet",
    "webadministration",
    "microsoftiisv2",
    "microsoftdfs",
    "mscluster",
    "virtualization",
    "microsoftsqlserver",
    "intelme",
    "hp",
    "dell",
    "lenovo",
    "serviceModel",
  ].map((n) => n.toLowerCase()),
);

function isWmiNamespace(qualifier: string, user: string): boolean {
  return qualifier.toLowerCase() === "root" && WMI_NAMESPACES.has(user.toLowerCase());
}

// A folder pair inside a path whose text is not plain ASCII ("D:\שיתוף\מחלקת כספים\דוחות"): the
// shared path check reads only ASCII between the last separator and the match, so a folder name in
// Hebrew, or with an accent, that holds a space passed as prose. Same rule, Unicode letters. Kept
// here, not in that shared check, so the anonymizer's reading is unchanged.
const UNICODE_PATH_GAP_MAX = 40;
const UNICODE_PATH_GAP = /^[\p{L}\p{M}\p{N} ._$-]*$/u;
const PATH_ENDED = /\s-\s|\.[\p{L}\p{N}]{1,4}(?![\p{L}\p{N}])/u;

function isInsideUnicodePath(text: string, at: number): boolean {
  const sep = Math.max(text.lastIndexOf("\\", at - 1), text.lastIndexOf("/", at - 1));
  if (sep < 0 || at - sep - 1 > UNICODE_PATH_GAP_MAX) return false;
  const gap = text.slice(sep + 1, at);
  return UNICODE_PATH_GAP.test(gap) && !PATH_ENDED.test(gap);
}

/**
 * True when a DOMAIN\user match is a device ID, a script variable, a piece of joined hex IDs, a
 * module-qualified cmdlet, a WMI namespace or a folder pair in a non-ASCII path,
 * not an account.
 * `at` is where the qualifier starts in `text`, `end` is where the user half ends.
 */
export function isAccountNoise(
  text: string,
  at: number,
  end: number,
  qualifier: string,
  user: string,
): boolean {
  return (
    isDeviceId(qualifier, user, text.slice(end, end + 1)) ||
    isScriptVariable(text.charAt(at - 1), user) ||
    isJoinedHexId(qualifier, user) ||
    CMDLET_USER.test(user) ||
    isWmiNamespace(qualifier, user) ||
    isInsideUnicodePath(text, at)
  );
}
