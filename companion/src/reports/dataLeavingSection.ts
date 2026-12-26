import type { DataLeavingSummary, EvidenceRef } from "../analysis/dataLeavingTypes.js";
import { humanBytes } from "../analysis/srumNetwork.js";
import { cellMd } from "./mdText.js";

// "Data leaving the network" report section (#3235): the dashboard panel's numbers, computed by the
// same code (analysis/dataLeaving.ts) from the case's byte counters, with the report's scope window
// and false-positive marks applied. Every figure travels with the limit that keeps it honest: volume
// is not content, and a host with no byte telemetry is "volume unknown", never 0 B.

/** Event ids listed under one table row in the report. */
const IDS_PER_ROW = 8;

function bytes(n: number, estimate = false, partial = false): string {
  return `${humanBytes(n)} (${n} bytes)${estimate ? ", estimate" : ""}${partial ? ", partial" : ""}`;
}

function when(t: string): string {
  return t ? t.slice(0, 19).replace("T", " ") : "—";
}

function ids(refs: readonly EvidenceRef[], total: number): string {
  const shown = refs.slice(0, IDS_PER_ROW).map((r) => `\`${cellMd(r.id)}\``);
  return shown.join(", ") + (total > shown.length ? ` +${total - shown.length} more` : "");
}

function destinations(s: DataLeavingSummary, lines: string[]): void {
  if (!s.rows.length) return;
  lines.push(
    "| Host | Process / application | Destination | Bytes out | Source(s) | First | Last | Events |",
    "|---|---|---|---|---|---|---|---|",
  );
  for (const r of s.rows) {
    const host = r.hostBasis === "address" ? `${cellMd(r.host)} (address)` : cellMd(r.host);
    const sources = r.bySource.map((b) => `${cellMd(b.source)} ${humanBytes(b.bytes)}`).join("; ");
    lines.push(
      `| ${host} | ${cellMd(r.process || "—")} | ${cellMd(r.destination)} | ${bytes(r.bytes, r.estimate, r.partial)} | ${sources} | ${when(r.first)} | ${when(r.last)} | ${ids(r.evidence, r.evidenceCount)} |`,
    );
  }
  lines.push("");
}

function undirected(s: DataLeavingSummary, lines: string[]): void {
  if (!s.undirected.length) return;
  lines.push(
    "### Volume with no recorded destination",
    "",
    "SRUM counts bytes per application (local-network traffic included) and an rclone run summary counts what the run moved; neither records where the data went. Not added to any destination.",
    "",
    "| Host | Process / application | Source | Bytes sent | Intervals | First | Last | Events |",
    "|---|---|---|---|---|---|---|---|",
  );
  for (const u of s.undirected)
    lines.push(
      `| ${cellMd(u.host)} | ${cellMd(u.process || "—")} | ${cellMd(u.source)} | ${bytes(u.bytes, false, u.partial)} | ${u.intervals || "—"} | ${when(u.first)} | ${when(u.last)} | ${ids(u.evidence, u.evidenceCount)} |`,
    );
  lines.push("");
}

function staging(s: DataLeavingSummary, lines: string[]): void {
  if (!s.staging.length) return;
  lines.push(
    "### Staged archives and the upload that followed",
    "",
    "A time association made by the exfiltration-correlation pass (the host's earliest archive staging in the window before the upload); it does not show that this archive was what was uploaded.",
    "",
    "| Host | Archive staged | Upload | Gap |",
    "|---|---|---|---|",
  );
  for (const l of s.staging)
    lines.push(
      `| ${cellMd(l.host)} | ${when(l.archive.timestamp)} \`${cellMd(l.archive.id)}\` | ${when(l.upload.timestamp)} \`${cellMd(l.upload.id)}\` | ${l.minutesBetween} min |`,
    );
  lines.push("");
}

function hosts(s: DataLeavingSummary, lines: string[]): void {
  if (!s.hosts.length) return;
  lines.push("### Per host", "", "| Host | Data leaving |", "|---|---|");
  for (const h of s.hosts)
    lines.push(
      `| ${cellMd(h.host)} | ${h.state === "outbound" && h.bytesOut !== undefined ? bytes(h.bytesOut) : cellMd(h.note)} |`,
    );
  lines.push("");
}

/** Renders nothing without a summary (a redacted export, a test render), so those reports are unchanged. */
export function dataLeavingSection(summary: DataLeavingSummary | undefined, lines: string[]): void {
  if (!summary) return;
  lines.push("## Data leaving the network", "");
  lines.push(
    summary.destinations.length
      ? `**${bytes(summary.totalOut, summary.estimate)}** left for ${summary.destinationCount} external destination(s), added up from imported byte counters (no AI).`
      : summary.counts.byteRows
        ? "No bytes to an external destination are recorded in the imported byte counters."
        : "No byte telemetry was imported for this case, so the volume that left is unknown.",
    "",
  );
  for (const n of summary.notes) lines.push(`- ${cellMd(n)}`);
  if (summary.notes.length) lines.push("");
  destinations(summary, lines);
  undirected(summary, lines);
  staging(summary, lines);
  hosts(summary, lines);
}
