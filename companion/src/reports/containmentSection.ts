import {
  STATE_LABEL,
  countsSentence,
  type ContainmentRow,
  type ContainmentSummary,
} from "../analysis/containment.js";
import { cellMd } from "./mdText.js";

// The report's containment block (#3230), under "Scope and clearance". Every state is an analyst's
// record of an action taken outside the Companion; the wording says so and never claims a host is
// contained or clean on the Companion's own authority. Every cell is case text (host and account
// names come from evidence the attacker shaped), so each goes through cellMd.

const PROOF_LABEL: Readonly<Record<string, string>> = {
  event: "event",
  "velociraptor-flow": "Velociraptor flow",
  "audit-log": "audit-log row",
  note: "note",
};

function recurrenceCell(row: ContainmentRow): string {
  const r = row.recurrence;
  if (!r) return "—";
  const parts: string[] = [];
  if (r.events > 0) {
    parts.push(
      `**${r.events} High/Critical event(s) dated after it was marked verified clean**` +
        (r.firstAt ? ` (first ${r.firstAt})` : ""),
    );
    if (r.timeUncertain > 0) parts.push(`${r.timeUncertain} with an uncertain time`);
  }
  if (r.possible > 0) parts.push(`${r.possible} possible name-only match(es), not counted`);
  return cellMd(parts.join("; "));
}

function row(r: ContainmentRow): string {
  const proof = r.proof ? `${PROOF_LABEL[r.proof.kind] ?? r.proof.kind}: ${r.proof.ref}` : "—";
  return (
    `| ${cellMd(r.name)} | ${cellMd(STATE_LABEL[r.state])} | ${cellMd(r.by)} | ${cellMd(r.since)} | ` +
    `${cellMd(proof)} | ${recurrenceCell(r)} |`
  );
}

function table(title: string, rows: readonly ContainmentRow[]): string[] {
  if (!rows.length) return [];
  return [
    "",
    `**${title}**`,
    "",
    "| Subject | State | Recorded by | Since | Proof | Recurrence |",
    "|---|---|---|---|---|---|",
    ...rows.map(row),
  ];
}

export function renderContainmentSection(summary: ContainmentSummary): string {
  const { counts } = summary;
  const lines = [
    "### Containment (analyst-recorded)",
    "",
    "_Each state below is an analyst's record of a containment action taken outside DFIR Companion, " +
      "with the analyst's name, time and proof. The Companion does not isolate hosts or reset accounts, " +
      "and a recurrence flag never changes a recorded state._",
    "",
    `**Hosts.** ${countsSentence(counts, "host")}`,
    "",
    `**Accounts.** ${countsSentence(counts, "account")}`,
  ];
  if (counts.recurrences) {
    lines.push(
      "",
      `**Recurrence.** ${counts.recurrences} subject(s) marked verified clean have High/Critical ` +
        `activity in the forensic timeline dated after that mark.`,
    );
  }
  if (counts.untracked && (counts.untracked.hosts || counts.untracked.accounts)) {
    lines.push(
      "",
      `**Not tracked.** ${counts.untracked.hosts} host(s) and ${counts.untracked.accounts} account(s) ` +
        `with High/Critical activity have no containment state recorded.`,
    );
  }
  if (summary.redacted) {
    lines.push("", "_Per-host and per-account rows are withheld from this redacted export._");
    return lines.join("\n");
  }
  lines.push(...table("Host containment", summary.hosts), ...table("Account containment", summary.accounts));
  return lines.join("\n");
}
