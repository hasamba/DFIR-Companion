// Shared severity wording for the ticket pushes (Jira, ServiceNow). A ticket's priority follows the
// finding's EFFECTIVE severity (#3199: a dismissed finding counts as Info), but the description keeps
// the original grade as history so the other team can see what was first claimed.

import { getEffectiveSeverity, type Finding } from "../analysis/stateTypes.js";
import { simulationSeverityLabel } from "../analysis/simulationVerdict.js";

// "Severity: …" and "Status: …" lines for a ticket description.
export function ticketSeverityLines(finding: Finding): string[] {
  const effective = getEffectiveSeverity(finding);
  const grade =
    finding.status === "dismissed"
      ? `${effective} (dismissed — originally graded ${finding.severity})`
      : finding.severity;
  const simulation = finding.simulation ? ` ${simulationSeverityLabel(finding)}` : "";
  return [`Severity: ${grade}${simulation}`, `Status: ${finding.status}`];
}
