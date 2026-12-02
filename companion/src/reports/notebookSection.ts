import type { NotebookEntry } from "../analysis/notebookStore.js";
import { blockMd, oneLineMd } from "./mdText.js";

// The Analyst Notebook report section. Moved out of markdown.ts, which sits at its size ledger.
export function analystNotebook(entries: NotebookEntry[], lines: string[]): void {
  lines.push("## Analyst Notebook", "");
  lines.push(
    "_Investigator working notes and open questions recorded during the investigation. Tracked hypotheses are in the Hypotheses section._",
    "",
  );
  if (!entries.length) {
    lines.push("_(no notebook entries)_", "");
    return;
  }
  const TYPE_LABEL: Record<NotebookEntry["type"], string> = {
    note: "Note",
    question: "Question",
    handoff: "Handoff",
  };
  for (const e of entries) {
    const label = TYPE_LABEL[e.type] ?? e.type;
    const who = e.author ? ` — ${oneLineMd(e.author)}` : "";
    const ts = e.timestamp ? ` _(${e.timestamp.slice(0, 16).replace("T", " ")} UTC)_` : "";
    lines.push(`**[${label}]**${who}${ts}`, "");
    lines.push(blockMd(e.text), "");
  }
}
