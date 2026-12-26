// How the audit mapper (auditdImport.ts) reads a hex value, and which ordinary records it does not
// raise (#4164). Raw auditd, the Azure Syslog table and Elastic documents share that mapper, so one
// record gets one text and one grade whichever way it came.

import type { Severity } from "./stateTypes.js";

const HEX_RE = /^[0-9A-Fa-f]+$/;
const DECIMAL_RE = /^\d+$/;
// A control character other than NUL (between arguments), tab and line break: not text.
const CONTROL_RE = /[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
// What makes the kernel write a value as hex: a space or lower, a quote, or a non-ASCII byte.
const NEEDED_ENCODING_RE = /[\u0000\s"]|[^\u0000-\u007f]/;

/**
 * A value the kernel wrote as hex, as text on one line; any other value unchanged. The kernel encodes
 * only text that holds a space, a quote or a special character, so `2049` is a port and a 40-digit
 * hash is a hash: neither decodes to such text.
 */
export function decodeAuditHex(value: string): string {
  if (value.length < 2 || value.length % 2 !== 0) return value;
  if (!HEX_RE.test(value) || DECIMAL_RE.test(value)) return value;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.from(value, "hex"));
  } catch {
    return value; // not UTF-8, so not text
  }
  if (CONTROL_RE.test(text) || !NEEDED_ENCODING_RE.test(text)) return value;
  return text.replaceAll("\0", " ").replace(/\s+/g, " ").trim() || value;
}

const SHELL_EXE_RE = /^\/(?:usr\/)?bin\/(?:sh|dash|bash|run-parts)$/;
const PERIOD = "(?:hourly|daily|weekly|monthly|yearly)";
const RUN_PARTS = `(?:/usr)?(?:/bin/)?run-parts --report /etc/cron\\.${PERIOD}`;
const SHELL = "(?:/usr)?(?:/bin/)?(?:sh|dash|bash)";
// Whole commands only: cron's and anacron's own lines from the Debian crontab, and one job file.
const CRON_HOUSEKEEPING_RES = [
  new RegExp(`^(?:${SHELL} -c )?(?:cd / && )?${RUN_PARTS}$`),
  new RegExp(
    `^(?:${SHELL} -c )?test -x /usr/sbin/anacron \\|\\| (?:\\( ?cd / && ${RUN_PARTS} ?\\)|\\{ cd / && ${RUN_PARTS} ?; \\})$`,
  ),
  new RegExp(`^${SHELL} (?:-e )?/etc/cron\\.${PERIOD}/[\\w.-]+$`),
];

/** True for cron running its own periodic folders: the whole command, by the system's own shell. */
export function isCronHousekeeping(exe: string, commandLine: string): boolean {
  if (exe && !SHELL_EXE_RE.test(exe)) return false;
  const command = commandLine.replace(/\s+/g, " ").trim();
  return CRON_HOUSEKEEPING_RES.some((re) => re.test(command));
}

/**
 * Scheduled or start-up persistence in a command line. `systemctl start` alone only starts a unit now;
 * it counts when the same command also enables one.
 */
export const PERSISTENCE_COMMAND_RE =
  /\bcrontab\b|\/etc\/cron|systemctl\s+(?:enable\b|start\b(?=[\s\S]*(?:\benable\b|--now\b)))/i;

export interface AuditTypeDef {
  label: string;
  severity: Severity;
  mitre?: string[];
}

// The programs that put a container's interface on a bridge, at the paths they are installed to.
const CONTAINER_NETWORK_EXE_RE =
  /^\/(?:(?:usr\/)?(?:local\/)?s?bin|opt\/cni\/bin|usr\/lib(?:exec)?\/cni|var\/lib\/rancher\/.*)\/(?:cni|bridge|dockerd|containerd)$/;
const CONTAINER_DEVICE_RE = /^veth[\w.-]*$/;

/**
 * The definition of a record that only looks like its type's threat, or undefined. Low, never Info:
 * the row stays on the timeline.
 */
export function calmAuditType(
  type: string,
  fields: Readonly<Record<string, string>>,
): AuditTypeDef | undefined {
  if (
    type === "AVC" &&
    fields["apparmor"] === "STATUS" &&
    /^profile_(?:load|replace)$/.test(fields["operation"] ?? "")
  )
    return { label: "AppArmor profile loaded", severity: "Low" };
  if (
    type === "ANOM_PROMISCUOUS" &&
    CONTAINER_DEVICE_RE.test(fields["dev"] ?? "") &&
    CONTAINER_NETWORK_EXE_RE.test(fields["exe"] ?? "")
  )
    return { label: "Container network interface entered promiscuous mode", severity: "Low" };
  return undefined;
}
