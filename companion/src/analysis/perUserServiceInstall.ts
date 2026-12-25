// Windows' own per-user services: one harmless shape of "a service was installed".
//
// At a logon Windows copies about twenty service templates (clipboard, Bluetooth, notifications, …)
// for the user and logs each copy as an install (Security 4697), so a handful of logons filled the
// timeline with hundreds of Medium persistence rows. This LOWERS a grade, so all four facts must hold
// and a missing one keeps the grade:
//   - the name is a template Windows ships, plus the logon's hexadecimal ending;
//   - the program is System32's svchost.exe with a service group and nothing after it, or the
//     credential enrollment program for its own service;
//   - the type carries the per-user INSTANCE bit (0xe0 shared, 0xd0 own process). Windows sets it when
//     it makes the copy; a service somebody installs is 0x10 / 0x20, a template 0x50 / 0x60;
//   - SYSTEM made it.
//
// Not covered, and not visible in this record before either: a DLL swapped behind an existing service.
// System 7045 has no such type, so its rows keep their grade.
//
// Read from the record's own fields while the Windows mapper has them apart, never from the rendered
// text: a service name may hold " - ServiceType=0xe0" and would there read as the type. The mapper
// lowers only its own Medium, so a payload graded High, or a Sigma verdict laid over the row later
// (chainsawImport.ts), stays. benignOsActivity.ts adds the note to a row that is still Info. Pure.

import { accountChangeOverlay } from "./lookalikeAccount.js";
import type { Severity } from "./stateTypes.js";

export const PER_USER_SERVICE_NOTE = "a per-user copy of a Windows service, made at a logon";
export const PER_USER_SERVICE_ACTION = "per-user-service-copy";

const CREDENTIAL_TEMPLATE = "credentialenrollmentmanagerusersvc";
const TEMPLATES: ReadonlySet<string> = new Set([
  "aarsvc",
  "bcastdvruserservice",
  "bluetoothuserservice",
  "captureservice",
  "cbdhsvc",
  "cdpusersvc",
  "cloudbackuprestoresvc",
  "consentuxusersvc",
  CREDENTIAL_TEMPLATE,
  "deviceassociationbrokersvc",
  "devicepickerusersvc",
  "devicesflowusersvc",
  "messagingservice",
  "npsmsvc",
  "onesyncsvc",
  "p9rdrservice",
  "penservice",
  "pimindexmaintenancesvc",
  "printworkflowusersvc",
  "udkusersvc",
  "unistoresvc",
  "userdatasvc",
  "webthreatdefusersvc",
  "wpnuserservice",
]);

const SERVICE_INSTALLED = 4697;
const COPY_NAME = /^([a-z0-9]+)_[0-9a-f]{3,16}$/i;
const COPY_TYPE = /^0x[de]0$/i;
const SVCHOST_GROUP = /^[a-z]:\\windows\\system32\\svchost\.exe -k \w+(?: -p)?$/i;
const CREDENTIAL_PROGRAM = /^[a-z]:\\windows\\system32\\credentialenrollmentmanager\.exe$/i;
const SYSTEM_SID = "S-1-5-18";

type Field = (key: string) => string;

/** Is this record Windows copying one of its own per-user services at a logon? */
function isPerUserServiceCopy(eid: number, field: Field): boolean {
  if (eid !== SERVICE_INSTALLED || field("SubjectUserSid").trim() !== SYSTEM_SID) return false;
  const template = COPY_NAME.exec(field("ServiceName").trim())?.[1].toLowerCase();
  if (!template || !TEMPLATES.has(template) || !COPY_TYPE.test(field("ServiceType").trim())) return false;
  const program = template === CREDENTIAL_TEMPLATE ? CREDENTIAL_PROGRAM : SVCHOST_GROUP;
  return program.test(field("ServiceFileName").trim());
}

/** The structured mark benignOsActivity.ts reads; empty for every other record. */
export function perUserServiceEvent(eid: number, field: Field): { action?: string } {
  return isPerUserServiceCopy(eid, field) ? { action: PER_USER_SERVICE_ACTION } : {};
}

/** What a change to accounts or services is worth: accountChangeOverlay, else a per-user copy's Info. */
export function systemChangeOverlay(
  eid: number,
  field: Field,
  description: string,
  severity: Severity,
): { description: string; severity: Severity } | null {
  const account = accountChangeOverlay(eid, field, description, severity);
  if (account) return account;
  return severity === "Medium" && isPerUserServiceCopy(eid, field) ? { description, severity: "Info" } : null;
}
