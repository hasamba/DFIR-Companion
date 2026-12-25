// What the Windows mapper asks about the shape of one record: a grade the shape lowers, and the mark a
// later pass reads. One import for siemImport.ts, which is at its size limit (check-file-size.mjs). Pure.

import { perUserServiceEvent, systemChangeOverlay } from "./perUserServiceInstall.js";
import { settingReadEvent } from "./powershellSettingRead.js";
import type { Severity } from "./stateTypes.js";
import { isWindowsSessionLogon, windowsSessionLogonEvent } from "./windowsSessionLogon.js";

export { windowsEventDef } from "./windowsShareAccess.js";

/**
 * What a record that changes accounts or services, or uses explicit credentials, is worth. Null: as
 * graded. `mitre` only when it changes: Windows signing in its own account is no use of an account.
 */
export function windowsShapeOverlay(
  eid: number,
  field: (key: string) => string,
  description: string,
  severity: Severity,
): { description: string; severity: Severity; mitre?: string[] } | null {
  if (severity === "Medium" && isWindowsSessionLogon(eid, field))
    return { description, severity: "Info", mitre: [] };
  return systemChangeOverlay(eid, field, description, severity);
}

/**
 * The structured mark of a setting PowerShell only read, of Windows signing in its own display
 * account, or of a per-user service copy.
 */
export function windowsShapeEvent(
  eid: number,
  isPowerShell: boolean,
  field: (key: string) => string,
): { action?: string } {
  return (
    settingReadEvent(eid, isPowerShell, field) ??
    windowsSessionLogonEvent(eid, field) ??
    perUserServiceEvent(eid, field)
  );
}
