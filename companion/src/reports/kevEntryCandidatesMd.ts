import { buildKevEntryCandidates, type KevEntryCandidateRow } from "../analysis/kevEntryCandidates.js";
import type { KevCatalog } from "../analysis/kev.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import { cellMd, oneLineMd } from "./mdText.js";

// Report §4.5.1, second half (#3598): KEV entry-point candidates — exploitation-shaped behaviour on a
// host whose product has KEV entries. A lead to verify by patch level, never a KEV match; the caveat
// line says so above the table. Every value is escaped: hosts and paths come from the evidence.

const CAVEAT =
  "Inferred from the product behind exploitation-shaped activity (a web-server worker spawning a shell, a webshell written into a web root) — not a CVE named in the evidence. KEV gives no affected versions: confirm the build and installed updates as of the incident before citing any of these as the entry point.";

function candidatesCell(row: KevEntryCandidateRow): string {
  const listed = row.candidates.map(
    (c) =>
      `${c.cveID}${c.knownRansomware ? " (ransomware)" : ""}${c.listedAfterEvidence ? " (listed after first evidence)" : ""}`,
  );
  const more =
    row.candidateTotal > row.candidates.length ? [`+${row.candidateTotal - row.candidates.length} more`] : [];
  return cellMd([...listed, ...more].join(", "));
}

function evidenceCell(row: KevEntryCandidateRow): string {
  const first = row.evidence[0];
  const more = row.evidenceTotal > 1 ? ` (+${row.evidenceTotal - 1} more event(s))` : "";
  return cellMd(`${first.value} — ${first.timestamp}${more}`);
}

export function kevEntryCandidatesMd(
  events: readonly ForensicEvent[],
  catalog: KevCatalog,
  lines: string[],
): void {
  const rows = buildKevEntryCandidates(events, catalog);
  if (!rows.length) return;
  lines.push(
    "#### Candidate entry-point CVEs to verify",
    "",
    `_${oneLineMd(CAVEAT)}_`,
    "",
    "| Host | Product | Evidence | KEV candidates (ransomware first) | Collect |",
    "| --- | --- | --- | --- | --- |",
  );
  for (const row of rows) {
    lines.push(
      `| ${cellMd(row.host)} | ${cellMd(row.productLabel)} | ${evidenceCell(row)} | ${candidatesCell(row)} | ${cellMd(row.collectStep)} |`,
    );
  }
  lines.push("");
}
