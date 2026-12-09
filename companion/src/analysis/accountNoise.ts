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
// device-shaped user half or a device-ID separator right after it marks a device.
const AMBIGUOUS_ENUMERATORS = new Set(["USB", "HID", "PCI", "ACPI", "ROOT", "STORAGE", "DISPLAY", "UMB"]);
const DEVICE_USER = /^(VID_|PID_|VEN_|DEV_|ROOT_HUB|Volume|Disk|CdRom)/i;
const DEVICE_ID_SEPARATOR = /^[&#]/;
const HAS_WORD_CHAR = /[\p{L}\p{N}]/u;

function isDeviceId(qualifier: string, user: string, after: string): boolean {
  const root = qualifier.toUpperCase();
  if (DEVICE_ENUMERATORS.has(root)) return true;
  if (!AMBIGUOUS_ENUMERATORS.has(root)) return false;
  return DEVICE_USER.test(user) || DEVICE_ID_SEPARATOR.test(after);
}

// PowerShell interpolation: "$Domain\$User" (the qualifier is itself a variable), or a user half
// with no letter or digit at all, such as "$_". A literal CORP\$build and CORP\WS01$ stay accounts.
function isScriptVariable(before: string, user: string): boolean {
  return before === "$" || !HAS_WORD_CHAR.test(user);
}

/**
 * True when a DOMAIN\user match is a device ID or a script variable, not an account.
 * `at` is where the qualifier starts in `text`, `end` is where the user half ends.
 */
export function isAccountNoise(
  text: string,
  at: number,
  end: number,
  qualifier: string,
  user: string,
): boolean {
  return isDeviceId(qualifier, user, text.slice(end, end + 1)) || isScriptVariable(text.charAt(at - 1), user);
}
