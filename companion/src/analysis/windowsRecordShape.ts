// What the Windows mapper asks about the shape of one record: a grade the shape lowers, and the mark a
// later pass reads. One import for siemImport.ts, which is at its size limit (check-file-size.mjs). Pure.

import { perUserServiceEvent } from "./perUserServiceInstall.js";
import { settingReadEvent } from "./powershellSettingRead.js";

export { systemChangeOverlay } from "./perUserServiceInstall.js";

/** The structured mark of a setting PowerShell only read, or of a per-user service copy. */
export function windowsShapeEvent(
  eid: number,
  isPowerShell: boolean,
  field: (key: string) => string,
): { action?: string } {
  return settingReadEvent(eid, isPowerShell, field) ?? perUserServiceEvent(eid, field);
}
