import { SENT_PATH_PREFIX, type CustodyRecord } from "../analysis/custody.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import { detectionRulesMarkdown } from "./detectionRules.js";
import { cellMd, codeSpanMd, oneLineMd } from "./mdText.js";

// Extracted from markdown.ts verbatim when that file reached its size ledger (#932 item 5 part C
// needed one builder line). Since then only the escaping of the heading, path and hash (#2052).
/**
 * "Chain of Custody" appendix (#231 item 4): every artifact under custody, with its hash and the
 * full sequence of events that touched it.
 *
 * Grouped by artifact rather than listed as a flat log, because the question a reader of the report
 * actually has is "what happened to THIS piece of evidence" — a chronological dump of every event
 * across every artifact answers it only after manual sorting.
 *
 * An empty case still renders the heading and says so. A court-facing deliverable that silently
 * omits the section is indistinguishable from one where custody was never recorded at all.
 */
export function chainOfCustodySection(
  custody: CustodyRecord[] | undefined,
  lines: string[],
  events: readonly ForensicEvent[] = [],
): void {
  lines.push("## Appendix — Chain of Custody", "");
  custodyRecords(custody ?? [], lines);
  // Which Sigma rule release and settings graded the imported events (#2204): provenance of the
  // grading, beside the provenance of the evidence it graded.
  detectionRulesMarkdown(events, lines);
}

function custodyRecords(records: CustodyRecord[], lines: string[]): void {
  if (records.length === 0) {
    lines.push("No custody records were captured for this case.", "");
    return;
  }

  // Insertion order = the order artifacts entered the case.
  const byArtifact = new Map<string, CustodyRecord[]>();
  for (const record of records) {
    const existing = byArtifact.get(record.artifactPath);
    if (existing) existing.push(record);
    else byArtifact.set(record.artifactPath, [record]);
  }

  lines.push(`${byArtifact.size} artifact(s) under custody, ${records.length} recorded event(s).`, "");
  for (const [artifactPath, chain] of byArtifact) {
    const name = artifactPath.split(/[\\/]/).pop() || artifactPath;
    // The path is attacker-chosen (a filename on mounted evidence or an upload), so it goes through
    // the same one-line, fence-sized code span as other untrusted inline code (#2052).
    lines.push(`### ${oneLineMd(name)}`, "");
    lines.push(`- Path: ${codeSpanMd(artifactPath)}`);
    // The hash from the most recent event: what the artifact was last known to be.
    const last = chain[chain.length - 1];
    lines.push(`- SHA-256: ${codeSpanMd(last.sha256)}`);
    if (last.sha1) lines.push(`- SHA-1: ${codeSpanMd(last.sha1)}`);
    // A receipt-only artifact arrived and was hashed but its bytes were not kept (#2111).
    if (chain.every((r) => r.event === "received")) lines.push("- Status: received — not stored");
    // Bytes sent out (a SO-CRATES upload) that the case never stored (#3242, #3256).
    if (artifactPath.startsWith(SENT_PATH_PREFIX)) lines.push("- Status: sent — not stored");
    // A cloud credential (#2347) has no file; its status is what happened to it last.
    if (last.event === "credential-deleted") lines.push("- Status: cloud credential — deleted, no file");
    if (last.event === "credential-detached")
      lines.push("- Status: cloud credential — detached from this case, no file");
    // A trusted-source mark (#2561) has no file; its status is the mark as it stands now.
    if (last.event === "trusted-source-marked")
      lines.push(
        `- Status: trusted-source mark — ${last.trustedSource?.after ? cellMd(last.trustedSource.after) : "cleared"}, no file`,
      );
    lines.push("");
    lines.push("| # | Event | When (UTC) | By | Source | Trigger |", "| --- | --- | --- | --- | --- | --- |");
    for (const r of chain) {
      lines.push(
        `| ${r.seq ?? ""} | ${cellMd(r.event ?? "collected")} | ${cellMd(r.collectedAt)} | ${cellMd(r.collectedBy)} | ${cellMd(r.source)} | ${cellMd(r.trigger)} |`,
      );
    }
    lines.push("");
  }
}
