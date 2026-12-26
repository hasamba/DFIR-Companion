import { plainHeadAndTail } from "../analysis/ai/promptDescription.js";
import { byEventTime } from "../analysis/forensicSort.js";
import type { Finding, ForensicEvent } from "../analysis/stateTypes.js";

// The commands of the rows a finding cites (#4153). A row merged from an endpoint product and a Windows
// process record keeps the product's generic text, so the finding's cited lines did not say what was
// run. Worked out when a report renders, from the rows that report shows; nothing is stored.
//
// The dashboard card has the same list: findingCommandsHtml in public/js/dashboard-action-text.js.

/** Commands spelled out per finding; the rest are counted. */
export const FINDING_COMMANDS_SHOWN = 12;
/** One command in the list, start and end kept: the row holds the whole text. */
const COMMAND_MAX = 300;
const COMMAND_TAIL = 100;

export interface FindingCommands {
  shown: string[];
  /** Distinct commands past the shown ones. */
  more: number;
}

const commandOf = (e: ForensicEvent): string =>
  (e.commandLine || e.canonical?.process?.commandLine || "").replace(/\s+/gu, " ").trim();

/** Distinct commands of the cited rows in `visible`, oldest first. Letter case is kept apart: Linux reads it. */
export function findingCommands(
  citedIds: readonly string[],
  visible: ReadonlyMap<string, ForensicEvent>,
): FindingCommands {
  const rows = citedIds.flatMap((id) => visible.get(id) ?? []).sort(byEventTime);
  const distinct = [...new Set(rows.map(commandOf).filter(Boolean))];
  const shown = distinct
    .slice(0, FINDING_COMMANDS_SHOWN)
    .map((command) => plainHeadAndTail(command, COMMAND_MAX, COMMAND_TAIL));
  return { shown, more: distinct.length - shown.length };
}

/** The ids each finding cites: its own list, else the rows that link back to it (#222). */
export function citedIdsOf(events: readonly ForensicEvent[]): (f: Finding) => readonly string[] {
  const linked = new Map<string, string[]>();
  for (const e of events)
    for (const fid of e.relatedFindingIds) {
      const ids = linked.get(fid);
      if (ids) ids.push(e.id);
      else linked.set(fid, [e.id]);
    }
  return (f) => (f.relatedEventIds?.length ? f.relatedEventIds : (linked.get(f.id) ?? []));
}
