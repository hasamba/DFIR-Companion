import { autoRow, type AutoRow } from "./autoFindingRows.js";
import { factsOf, listed } from "./autoFindingText.js";
import { markHidesFinding, type FalsePositiveCover, type FalsePositiveMarker } from "./falsePositive.js";
import { recordedAccountNames } from "./recordedAccountNames.js";
import { isDeterministicFindingId } from "./responseSchema.js";
import type { Finding, InvestigationState } from "./stateTypes.js";

/**
 * What each mark on a rule finding covers, in words, for the lists of marks the AI reads (#4192).
 *
 * A rule writes the same title for two acts of one kind. The bare title told the model to leave that
 * wording out for every account, so an intruder's act was dismissed with the administrator's. Here the
 * marked findings' own rows give the host, the account and the time the mark is about.
 *
 * The rows are in the case state: a marked rule finding is hidden from every view, not deleted. The
 * account and host follow factsOf, so a name the anonymiser could not mask is never written.
 */

const MAX_NAMES = 4;
const OTHERS =
  "the same wording for another account, host or time is NOT covered: assess that activity normally";

function rowsByFinding(
  state: InvestigationState,
  findings: readonly Finding[],
): ReadonlyMap<string, readonly AutoRow[]> {
  const rows = new Map(findings.map((f) => [f.id, [] as AutoRow[]] as const));
  const citedBy = new Map<string, string[]>();
  for (const f of findings)
    for (const eventId of f.relatedEventIds ?? [])
      citedBy.set(eventId, [...(citedBy.get(eventId) ?? []), f.id]);
  const names = recordedAccountNames(state.forensicTimeline); // the account as the finding names it (#4234)
  state.forensicTimeline.forEach((e, index) => {
    const ids = new Set([...e.relatedFindingIds, ...(citedBy.get(e.id) ?? [])].filter((id) => rows.has(id)));
    if (!ids.size) return;
    const row = autoRow(e, index, names);
    for (const id of ids) rows.get(id)!.push(row);
  });
  return rows;
}

function coverText(rows: readonly AutoRow[]): string {
  const { hosts, actors, first, last } = factsOf(rows);
  const facts = [
    hosts.length ? `host ${listed(hosts, MAX_NAMES)}` : "",
    actors.length ? `account ${listed(actors, MAX_NAMES)}` : "",
    first ? (first === last ? `${first} UTC` : `${first} to ${last} UTC`) : "",
  ].filter(Boolean);
  return `${facts.length ? `covers only ${facts.join(", ")}` : "covers one finding only"}; ${OTHERS}`;
}

/** Mark id -> what the mark covers. A mark that is not about a rule finding has no entry. */
export function falsePositiveCover(
  state: InvestigationState,
  markers: readonly FalsePositiveMarker[],
): FalsePositiveCover {
  const marks = markers.filter((m) => m.kind === "finding");
  if (!marks.length) return new Map();
  const ruleFindings = state.findings.filter((f) => isDeterministicFindingId(f.id));
  const hidden = marks.map((mark) => ({
    mark,
    findings: ruleFindings.filter((f) => markHidesFinding(mark, f)),
  }));
  // One pass over the timeline for every mark together, not one per mark (#3916).
  const rows = rowsByFinding(state, [...new Set(hidden.flatMap((h) => h.findings))]);
  return new Map(
    hidden
      // A mark that carries an id is about one finding even while that finding is not in the case.
      .filter(({ mark, findings }) => findings.length > 0 || mark.findingId)
      .map(({ mark, findings }) => [mark.id, coverText(findings.flatMap((f) => rows.get(f.id) ?? []))]),
  );
}
