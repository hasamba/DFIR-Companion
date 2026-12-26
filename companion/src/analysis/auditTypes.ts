// The auditd record types the importers grade, with their grade and technique. Read by the record
// mapper and by the `aureport` table reader.

import type { AuditTypeDef } from "./auditCommandRules.js";

// auditd record types worth surfacing. Anything else falls back to a generic Info event.
export const AUDIT_TYPES: Record<string, AuditTypeDef> = {
  // Execution
  EXECVE: { label: "Command executed", severity: "Low" },
  // AUOMS (Azure Monitor auditd, #2098) folds SYSCALL+EXECVE+PATH into one record per process.
  AUOMS_EXECVE: { label: "Command executed", severity: "Low" },
  AUOMS_SYSCALL: { label: "System call", severity: "Info" },
  ANOM_EXEC: { label: "Anomalous program execution", severity: "High" },
  // Authentication / sessions
  USER_LOGIN: { label: "User login", severity: "Low", mitre: ["T1078"] },
  USER_AUTH: { label: "User authentication", severity: "Low" },
  USER_ACCT: { label: "User account validation", severity: "Info" },
  USER_ERR: { label: "User account error", severity: "Medium", mitre: ["T1110"] },
  CRED_ACQ: { label: "Credential acquired", severity: "Info" },
  CRED_REFR: { label: "Credential refreshed", severity: "Info" },
  CRED_DISP: { label: "Credential disposed", severity: "Info" },
  USER_START: { label: "Session started", severity: "Info" },
  USER_END: { label: "Session ended", severity: "Info" },
  LOGIN: { label: "Login UID assigned", severity: "Info" },
  ANOM_LOGIN_FAILURES: { label: "Excessive login failures", severity: "High", mitre: ["T1110"] },
  ANOM_LOGIN_LOCATION: { label: "Login from forbidden location", severity: "High", mitre: ["T1078"] },
  ANOM_LOGIN_TIME: { label: "Login at forbidden time", severity: "Medium", mitre: ["T1078"] },
  // Account / group management → persistence
  ADD_USER: { label: "User account created", severity: "High", mitre: ["T1136.001"] },
  DEL_USER: { label: "User account deleted", severity: "Medium" },
  ADD_GROUP: { label: "Group account created", severity: "Medium", mitre: ["T1136.002"] },
  DEL_GROUP: { label: "Group account deleted", severity: "Medium" },
  GRP_MGMT: { label: "Group management", severity: "Medium", mitre: ["T1098"] },
  USER_MGMT: { label: "User management", severity: "Medium", mitre: ["T1098"] },
  ACCT_LOCK: { label: "Account locked", severity: "Medium" },
  ACCT_UNLOCK: { label: "Account unlocked", severity: "Medium" },
  USER_CHAUTHTOK: { label: "Password / auth token changed", severity: "Medium", mitre: ["T1098"] },
  // Privilege escalation
  USER_CMD: { label: "User-run command (sudo)", severity: "Low", mitre: ["T1548.003"] },
  USER_ROLE_CHANGE: { label: "User role changed", severity: "Medium", mitre: ["T1548"] },
  ROLE_ASSIGN: { label: "SELinux role assigned to user", severity: "Medium", mitre: ["T1098"] },
  ROLE_REMOVE: { label: "SELinux role removed from user", severity: "Low" },
  // Defense evasion / policy
  CONFIG_CHANGE: { label: "Audit configuration changed", severity: "High", mitre: ["T1562.006"] },
  MAC_CONFIG_CHANGE: { label: "MAC policy configuration changed", severity: "Medium", mitre: ["T1562.001"] },
  MAC_STATUS: { label: "SELinux enforcing status changed", severity: "Medium", mitre: ["T1562.001"] },
  MAC_POLICY_LOAD: { label: "SELinux policy loaded", severity: "Low" },
  AVC: { label: "SELinux/AppArmor access denial", severity: "Medium", mitre: ["T1562.001"] },
  SECCOMP: { label: "Seccomp filter violation", severity: "Medium" },
  ANOM_ABEND: { label: "Process ended abnormally (crash)", severity: "Medium", mitre: ["T1499"] },
  ANOM_PROMISCUOUS: {
    label: "Network interface entered promiscuous mode",
    severity: "High",
    mitre: ["T1040"],
  },
  // Network / firewall
  NETFILTER_CFG: { label: "Netfilter (firewall) configuration", severity: "Low", mitre: ["T1562.004"] },
  // System lifecycle
  SERVICE_START: { label: "Service started", severity: "Info" },
  SERVICE_STOP: { label: "Service stopped", severity: "Info" },
  SYSTEM_BOOT: { label: "System boot", severity: "Info" },
  SYSTEM_SHUTDOWN: { label: "System shutdown", severity: "Info" },
  SYSTEM_RUNLEVEL: { label: "Runlevel changed", severity: "Info" },
  DAEMON_START: { label: "Audit daemon started", severity: "Info" },
  DAEMON_END: { label: "Audit daemon stopped", severity: "Low", mitre: ["T1562.001"] },
  DAEMON_ABORT: { label: "Audit daemon aborted", severity: "Medium", mitre: ["T1562.001"] },
  // Keystroke logging
  TTY: { label: "TTY input recorded", severity: "Low" },
  USER_TTY: { label: "TTY input recorded", severity: "Low" },
};
