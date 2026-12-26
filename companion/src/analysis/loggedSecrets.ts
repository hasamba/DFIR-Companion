// The secret check of the log importers (#4263): the shared credential table plus a private key
// written in the message or command. Journal, syslog, audit, shell history, osquery, sysdig/Falco and
// generic SIEM messages use it, so one line has one grade whichever sensor reported it.
//
// The key check is kept out of secretSpillSignal on purpose: web logs, EDR command lines and others call
// that one too, and none of them was measured with it. Pure, no AI.

import { boundedAggKey } from "./aggKey.js";
import { privateKeySignal } from "./privateKeyText.js";
import { secretSpillSignal } from "./secretSpillRules.js";
import { worstSeverity, type Severity } from "./stateTypes.js";

export interface LoggedSecret {
  families: string[];
  keys: string[];
  mitre: string[];
}

/** The secrets `text` shows in clear, or null. */
export function loggedSecretSignal(text: string): LoggedSecret | null {
  const spill = secretSpillSignal(text);
  const key = privateKeySignal(text);
  if (!key) return spill;
  return {
    families: [...(spill?.families ?? []), "private_key"],
    keys: [...new Set([...(spill?.keys ?? []), ...key.keys])].sort(),
    mitre: [...(spill?.mitre ?? []), ...key.mitre],
  };
}

interface GradedRow {
  severity: Severity;
  mitre: readonly string[];
  aggKey: string;
}

/**
 * `row` raised to Medium when `text` shows a secret, in a group apart from ordinary rows. The group gets
 * the families and the long-lived keys, not the text: a token or password that changes on each event
 * must not make a new row (secretSpillRules.ts, `changing`).
 */
export function withLoggedSecret<T extends GradedRow>(row: T, text: string): T {
  const secret = loggedSecretSignal(text);
  if (!secret) return row;
  const variant = [secret.families.join(","), secret.keys.join("+")].join("|");
  return {
    ...row,
    severity: worstSeverity(row.severity, "Medium"),
    mitre: [...new Set([...row.mitre, ...secret.mitre])],
    aggKey: boundedAggKey(`${row.aggKey}|spill:${variant}`.toLowerCase()),
  };
}
