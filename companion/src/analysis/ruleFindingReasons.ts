// The confidence reason each deterministic backfill writes on the finding it mints (#3227). The report
// reads it as the proof that a rule, not a model, wrote a finding's text.
//
// A reserved finding id is not that proof on its own: the synthesis prompt echoes every prior
// finding by id and tells the model to update it by id, so an `f-auto-*` row can carry the model's
// title and description (responseSchema.ts, renameForgedFindingIds). The model never sees a
// finding's confidence reason — neither the synthesis echo nor the extraction summary shows it — and
// synthesis requires it to write its own, so an exact rule sentence below survives only on a finding
// the rule itself wrote. stateMerge drops one when a model update replaces the text without a reason.
//
// Every backfill builds its reason from these leads, so the list the report checks and the text the
// backfills write cannot drift apart. Each starts with RULE_REASON_MARK, which no build before #3227
// wrote: an older case may hold an f-auto row an extraction rewrote while keeping the old reason, so
// a reason saved before this version proves nothing and its finding stays unlabelled.

/** The lead every rule reason starts with. */
export const RULE_REASON_MARK = "Rule check: ";

/** highSeverityFindings.ts — f-auto-*. Both variants (one tool / corroborated) start with this. */
export const AUTO_FINDING_REASON_LEAD = `${RULE_REASON_MARK}deterministic backfill of an uncovered`;
/** defenderEpisodeFindings.ts — f-defender-*. */
export const DEFENDER_FINDING_REASON = `${RULE_REASON_MARK}a Defender record with the file's own digest, and a process start with the same digest after it, on one host.`;
/** scriptBlockCommandFindings.ts — f-cmd-*. */
export const SCRIPT_COMMAND_FINDING_REASON = `${RULE_REASON_MARK}the commands are read from the logged script text itself, but a logged script block does not establish that they ran.`;
/** scriptBlockCommandFindings.ts — f-cmd-* that holds a 4103 or 800 pipeline record (#4279). */
export const SCRIPT_COMMAND_PIPELINE_FINDING_REASON = `${RULE_REASON_MARK}the commands are read from the logged text itself, but a logged pipeline record does not establish that each of them ran.`;
/** scriptBlockC2Findings.ts — f-c2cfg-*. */
export const SCRIPT_C2_FINDING_REASON = `${RULE_REASON_MARK}the settings are read from the logged script text itself, but script content does not establish that any connection was made.`;
/** activityWaves.ts — f-waves. */
export const WAVES_FINDING_REASON = `${RULE_REASON_MARK}the waves are measured from the event timestamps; a quiet interval between them is not proof of what happened in it.`;
/** gapDetect.ts — f-gap-*. */
export const GAP_FINDING_REASON = `${RULE_REASON_MARK}the silence is measured from the event timestamps; it does not by itself establish why the logs are quiet.`;
/** gapHostHistory.ts — f-gap-host-history. */
export const HOST_HISTORY_FINDING_REASON = `${RULE_REASON_MARK}read from the host's own rename evidence and the event timestamps.`;

/** entraRisk.ts — f-entrarisk-*. */
export const ENTRA_RISK_FINDING_REASON = `${RULE_REASON_MARK}Microsoft's risk rating from an Entra ID Protection export; nothing in this case confirms or clears it.`;

const RULE_REASON_LEADS: readonly string[] = [
  AUTO_FINDING_REASON_LEAD,
  DEFENDER_FINDING_REASON,
  SCRIPT_COMMAND_FINDING_REASON,
  SCRIPT_COMMAND_PIPELINE_FINDING_REASON,
  SCRIPT_C2_FINDING_REASON,
  WAVES_FINDING_REASON,
  GAP_FINDING_REASON,
  HOST_HISTORY_FINDING_REASON,
  ENTRA_RISK_FINDING_REASON,
];

/** Events whose text an AI wrote: a screenshot read (it names its screenshots) or the MCP agent. */
export function isAiWrittenEvent(e: { id: string; sourceScreenshots?: readonly string[] }): boolean {
  return e.id.startsWith("mcp-") || (e.sourceScreenshots?.length ?? 0) > 0;
}

/**
 * True when a confidence reason is one a deterministic backfill wrote. Grading only APPENDS to a
 * reason (" | capped: …"), so a leading match is enough.
 */
export function isRuleFindingReason(reason: string | undefined): boolean {
  return typeof reason === "string" && RULE_REASON_LEADS.some((lead) => reason.startsWith(lead));
}
