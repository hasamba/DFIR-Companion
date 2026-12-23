// The one-line caution a report prints under a finding heading when a deterministic gate lowered
// it (investigation-guidance #6, #1502). Split out of markdown.ts, which sits at its size ledger:
// each new gate in findingGrounding.ts adds a badge here, not there. Order is the order of the
// gates' certainty — no evidence at all, then evidence that cannot support the claim, then evidence
// that does not match it. One badge per finding; the flags are recomputed every synthesis.

import type { Finding } from "../analysis/stateTypes.js";
import { corroborationLabel } from "../analysis/findingGrounding.js";
import { findingTamperTiming } from "../analysis/defenderTamperCap.js";
import { findingIsLabSetup } from "../analysis/labSetupTransfer.js";
import { severityCapOf, severityRestoredLine } from "../analysis/findingSeverityRestore.js";

/** The markdown line under a finding heading, or "" when nothing qualifies it. */
export function findingCautionLine(f: Finding): string {
  if (f.ungrounded)
    return `> ⚠️ **No cited evidence** — treat as a hypothesis, not a fact (confidence capped).`;
  const restored = severityRestoredLine(f); // #1973: the analyst lifted the cap; say who and over what
  if (restored) return restored;
  if (severityCapOf(f)?.gates.includes("posture-only"))
    return `> ⚠️ **Configuration posture only** — every cited row is a Secure Score recommendation: how the tenant is set up, not activity. Severity capped at Low.`;
  if (f.buildBaseline)
    return `> \u26a0\ufe0f **Build baseline** \u2014 every cited event sits inside the host's own provisioning window (the image being built, not the incident). Severity floored and confidence capped.`;
  if (findingIsLabSetup(f))
    return `> ⚠️ **Lab setup** — every cited event is a file copied into the VM through a hypervisor drag-and-drop folder (or a configured lab-setup path): the operator staging the lab, not the intrusion. Severity capped at Medium.`;
  if (f.decoyBinary)
    return `> ⚠️ **Renamed shell, not the named tool** — every cited event is a binary that identifies as a plain shell (or a file trace of it); the command line is a label, not a run. Severity floored and confidence capped.`;
  if (f.selfDisclaimed)
    return `> ⚠️ **Subject not in evidence** — the finding says so itself and guesses at what happened; an open question, not a finding. Severity floored.`;
  if (f.contentMismatch)
    return `> ⚠️ **Citation mismatch** — a claimed detail (an IP or a program name) never appears in the cited events; severity floored and confidence capped pending verification.`;
  if (f.lateralUnconfirmed)
    return `> ⚠️ **Unconfirmed lateral movement** — the destination host has no confirmed malicious activity of its own; the cited logon may be a legitimate session by a reused account. Severity floored and confidence capped until the source is tied to a compromised node.`;
  const tamperTiming = findingTamperTiming(f); // #1941
  if (tamperTiming === "date-unknown")
    return `> ⚠️ **Date unknown** — the only evidence is PowerShell console history, which has no per-line time; the time shown is the history file's. Severity capped at Medium.`;
  if (tamperTiming === "before-incident")
    return `> ⚠️ **Before the incident** — every cited event is dated well before the main activity burst; kept as a lead. Severity capped at Medium.`;
  if (tamperTiming === "engine-boot")
    return `> ⚠️ **Defender loading its own policy at start-up — kept as a lead** — every cited change was written by the Defender engine minutes after the host started, and no attacker tool touched Defender then. Severity capped at Medium.`;
  if (tamperTiming === "protection-on")
    return `> ⚠️ **Protection turned on** — every cited change switches Defender protection on, which is not tampering. Severity capped at Medium.`;
  if (f.corroboration) return `- Corroboration: ${corroborationLabel(f)}`;
  return "";
}

const TAMPER_TIMING_LABELS: Record<string, string> = {
  "date-unknown": "date unknown",
  "before-incident": "before the incident",
  "engine-boot": "Defender start-up policy load",
  "protection-on": "protection turned on",
};

/**
 * A short label for the same caution, for one-line surfaces such as the Executive Incident Brief
 * (#3216). Same precedence as findingCautionLine; "" when nothing qualifies the finding.
 */
export function findingCautionLabel(f: Finding): string {
  if (f.ungrounded) return "no cited evidence — hypothesis";
  if (severityRestoredLine(f)) return "severity restored by analyst";
  if (severityCapOf(f)?.gates.includes("posture-only")) return "configuration posture only";
  if (f.buildBaseline) return "build baseline";
  if (findingIsLabSetup(f)) return "lab setup";
  if (f.decoyBinary) return "renamed shell, not the named tool";
  if (f.selfDisclaimed) return "subject not in evidence";
  if (f.contentMismatch) return "citation mismatch";
  if (f.lateralUnconfirmed) return "unconfirmed lateral movement";
  const tamperTiming = findingTamperTiming(f);
  if (tamperTiming) return TAMPER_TIMING_LABELS[tamperTiming] ?? "";
  const c = f.corroboration;
  if (c && c.distinctTools <= 1 && c.distinctHosts <= 1 && c.intelSources === 0) return "single source";
  return "";
}
