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
// System 7045 has no such type, so its rows keep their grade. Pure.

import { descriptionField } from "./collectorDeployment.js";
import type { MappedEvent } from "./siemImport.js";

export const PER_USER_SERVICE_NOTE = "a per-user copy of a Windows service, made at a logon";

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

const INSTALLED = /\(EID 4697\)/;
const COPY_NAME = /^([a-z0-9]+)_[0-9a-f]{3,16}$/i;
const COPY_TYPE = /^0x[de]0$/i;
const SVCHOST_GROUP = /^[a-z]:\\windows\\system32\\svchost\.exe -k \w+(?: -p)?$/i;
const CREDENTIAL_PROGRAM = /^[a-z]:\\windows\\system32\\credentialenrollmentmanager\.exe$/i;
const SYSTEM_SID = "S-1-5-18";

/** Is this row Windows copying one of its own per-user services at a logon? */
export function isPerUserServiceInstall(m: MappedEvent): boolean {
  if (!INSTALLED.test(m.description) || m.canonical?.account?.id !== SYSTEM_SID) return false;
  const template = COPY_NAME.exec(descriptionField(m.description, "ServiceName"))?.[1].toLowerCase();
  if (!template || !TEMPLATES.has(template)) return false;
  if (!COPY_TYPE.test(descriptionField(m.description, "ServiceType"))) return false;
  const program = template === CREDENTIAL_TEMPLATE ? CREDENTIAL_PROGRAM : SVCHOST_GROUP;
  return program.test(descriptionField(m.description, "ServiceFileName"));
}
