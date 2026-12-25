// Windows' own logons for its display accounts: one harmless shape of "explicit credentials" (#4141).
//
// At each start and desktop sign-in Windows signs in two accounts of its own, UMFD-n (fonts) and DWM-n
// (the desktop window manager), and logs each as Security 4648. This LOWERS a grade, so every fact
// must hold and a missing one keeps the grade:
//   - the account is UMFD-n in "Font Driver Host", or DWM-n in "Window Manager";
//   - SYSTEM asked for it, in SYSTEM's own logon session (0x3e7);
//   - the program is System32's winlogon.exe or wininit.exe;
//   - the target server, and the target info where the record has it, is localhost;
//   - no address is recorded.
//
// Read from the record's own fields, never from the rendered text (see perUserServiceInstall.ts). The
// mapper lowers only its own Medium, so a higher grade stays. benignOsActivity.ts adds the note. Pure.

export const SESSION_LOGON_NOTE = "Windows signing in its own display account at a start or a sign-in";
export const SESSION_LOGON_ACTION = "windows-session-logon";

const EXPLICIT_CREDENTIAL_LOGON = 4648;
const SYSTEM_SID = "S-1-5-18";
const SYSTEM_LOGON_ID = /^0x0*3e7$/i;
const SESSION_PROGRAM = /^[a-z]:\\windows\\system32\\(?:winlogon|wininit)\.exe$/i;
const DISPLAY_ACCOUNT = /^(?:font driver host\\umfd|window manager\\dwm)-\d{1,6}$/i;
const LOCAL = /^localhost$/i;
const NO_VALUE = /^-?$/;

type Field = (key: string) => string;

/** Is this record Windows signing in one of its own display accounts? */
export function isWindowsSessionLogon(eid: number, field: Field): boolean {
  if (eid !== EXPLICIT_CREDENTIAL_LOGON) return false;
  const value = (key: string): string => field(key).trim();
  const info = value("TargetInfo");
  return (
    value("SubjectUserSid") === SYSTEM_SID &&
    SYSTEM_LOGON_ID.test(value("SubjectLogonId")) &&
    DISPLAY_ACCOUNT.test(`${value("TargetDomainName")}\\${value("TargetUserName")}`) &&
    SESSION_PROGRAM.test(value("ProcessName")) &&
    LOCAL.test(value("TargetServerName")) &&
    (NO_VALUE.test(info) || LOCAL.test(info)) &&
    NO_VALUE.test(value("IpAddress"))
  );
}

/** The structured mark benignOsActivity.ts reads; null for every other record. */
export function windowsSessionLogonEvent(eid: number, field: Field): { action: string } | null {
  return isWindowsSessionLogon(eid, field) ? { action: SESSION_LOGON_ACTION } : null;
}
