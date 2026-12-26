// What a Windows share record (Security 5140 / 5145) says about its own outcome (#4152). The event id is
// the same for an allowed and a refused access; only the audit mark in the record's Keywords tells them
// apart. Without a mark the neutral label of WIN_EVENTS stays. Pure.

import { getCI, getPath } from "./siemFieldPick.js";
import { WIN_EVENTS, channelTable, type WinEventDef } from "./winEventTables.js";

type Row = Record<string, unknown>;
type AuditOutcome = NonNullable<WinEventDef["outcome"]>;

const AUDIT_FAILURE = 1n << 52n;
const AUDIT_SUCCESS = 1n << 53n;
const MASK_TEXT = /^(?:0x[0-9a-f]{1,16}|-?\d{1,20})$/i;

// An allowed 5140 proves the connection to the share, not that a file was opened. An allowed 5145 keeps
// its neutral label: an access check is what the record is.
const SHARE_LABELS: Readonly<Record<number, Partial<Record<AuditOutcome, string>>>> = {
  5140: { failed: "Network share access refused", success: "Network share connection allowed" },
  5145: { failed: "Network share access check denied" },
};

function fromMask(mask: bigint): AuditOutcome | undefined {
  if (mask & AUDIT_FAILURE) return "failed";
  return mask & AUDIT_SUCCESS ? "success" : undefined;
}

// One Keywords value: the 64-bit mask (a number, signed or not; hex or decimal text) or its rendered
// name. A number is never read through String(): that rounds one this large and loses the failure bit.
function fromKeyword(value: unknown): AuditOutcome | undefined {
  if (typeof value === "number") return Number.isInteger(value) ? fromMask(BigInt(value)) : undefined;
  if (typeof value !== "string") return undefined;
  const text = value.trim();
  if (/^audit failure$/i.test(text)) return "failed";
  if (/^audit success$/i.test(text)) return "success";
  return MASK_TEXT.test(text) ? fromMask(BigInt(text)) : undefined;
}

/** The record's audit mark, or undefined when it carries none. */
function auditOutcome(rec: Row): AuditOutcome | undefined {
  const raw = getCI(rec, "Keywords") ?? getPath(rec, "winlog.keywords");
  for (const value of Array.isArray(raw) ? raw : [raw]) {
    const outcome = fromKeyword(value);
    if (outcome) return outcome;
  }
  const ecs = getPath(rec, "event.outcome");
  return ecs === "failure" ? "failed" : ecs === "success" ? "success" : undefined;
}

/** The channel's table entry for one record; a share record's entry states the record's own outcome. */
export function windowsEventDef(channel: string, eid: number, rec: Row): WinEventDef | undefined {
  const def = channelTable(channel)[eid];
  const labels = SHARE_LABELS[eid];
  if (!def || !labels || def !== WIN_EVENTS[eid]) return def;
  const outcome = auditOutcome(rec);
  return outcome ? { ...def, label: labels[outcome] ?? def.label, outcome } : def;
}

/**
 * The label of a share record Windows refused, else "" (#4174). For an import that prints a detection
 * tool's own rule title, which reads the same for a refused access and an allowed one.
 */
export function refusedShareLabel(channel: string, eid: number, rec: Row): string {
  if (!SHARE_LABELS[eid]) return "";
  const def = windowsEventDef(channel, eid, rec);
  return def?.outcome === "failed" ? def.label : "";
}
