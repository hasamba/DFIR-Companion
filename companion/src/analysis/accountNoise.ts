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

/**
 * True when a DOMAIN\user match is a device ID, a script variable or a piece of joined hex IDs,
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
    isJoinedHexId(qualifier, user)
  );
}
