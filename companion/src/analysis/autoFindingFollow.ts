import { AUTO_FINDING_ID_PREFIX, isDeterministicFindingId } from "./responseSchema.js";
import { stateEventResolver, type EventResolver } from "./eventAliasLookup.js";
import { capAtWord } from "./wordSafeCap.js";
import { SEVERITY_RANK, type Finding, type InvestigationState, type Severity } from "./stateTypes.js";

/**
 * Auto findings follow the AI finding that explains their rows (#3826).
 *
 * The High backfill mints an f-auto-* finding per uncovered High row group. When the model later
 * writes ONE finding that cites all of those rows and dismisses it (or rates it Low as benign setup),
 * the auto findings used to stay open as High: the analyst saw hundreds of open findings the AI had
 * already explained. Now an open, High auto finding whose rows are ALL cited by one AI finding takes
 * that finding's call — dismissed when it is dismissed, its Low/Info severity when it is rated that
 * low — with a sentence naming it appended to the description.
 *
 * Nothing is deleted and the change is recorded on the finding (`followsFinding`), so it reverses:
 * every pass first puts back what an earlier pass changed, then decides again. An AI finding that is
 * reopened (or raised above Low) no longer qualifies, and its auto findings go back to what they were.
 *
 * Deliberately narrow:
 *   - Only an OPEN auto finding is changed; one the analyst or Watson acted on is left alone.
 *   - Never a Critical auto finding (as the dismissed-cluster fold, #2092).
 *   - The coverer is a model finding, never another deterministic one.
 *   - One row outside the AI finding and the auto finding stays as it is.
 *
 * The finding field lives here, not in stateTypes.ts, which sits at its size ledger.
 */

/** What following an AI finding changed on an auto finding, so the change can be put back. */
export interface AutoFindingFollow {
  findingId: string;
  action: "dismiss" | "demote";
  fromStatus: Finding["status"];
  fromSeverity: Severity;
  note: string;
}
export interface FindingFollowMark {
  followsFinding?: AutoFindingFollow;
}

type Marked = Finding & FindingFollowMark;

const LOW_RANK = SEVERITY_RANK.Low;
const MAX_TITLE = 120;

export function followOf(f: Finding): AutoFindingFollow | undefined {
  return (f as Marked).followsFinding;
}

/** The finding as it was before it followed an AI finding: the mark gone, its own call back. */
export function withoutFollow(f: Finding): Finding {
  const mark = followOf(f);
  if (!mark) return f;
  const { followsFinding: _m, ...rest } = f as Marked;
  const description = rest.description.endsWith(mark.note)
    ? rest.description.slice(0, -mark.note.length)
    : rest.description;
  return {
    ...rest,
    description,
    ...(mark.action === "dismiss" && rest.status === "dismissed" ? { status: mark.fromStatus } : {}),
    ...(mark.action === "demote" ? { severity: mark.fromSeverity } : {}),
  };
}

/** Every finding's cited rows (alias-resolved), from both directions of the link. */
function rowsByFinding(state: InvestigationState, resolve: EventResolver): Map<string, Set<string>> {
  const rows = new Map<string, Set<string>>();
  const add = (fid: string, eid: string): void => {
    const set = rows.get(fid) ?? new Set<string>();
    set.add(resolve(eid));
    rows.set(fid, set);
  };
  for (const e of state.forensicTimeline) for (const fid of e.relatedFindingIds) add(fid, e.id);
  for (const f of state.findings) for (const eid of f.relatedEventIds ?? []) add(f.id, eid);
  return rows;
}

/** A model finding the AI dismissed or rated Low/Info: its rows are explained as benign. */
function isBenignCall(f: Finding): boolean {
  if (isDeterministicFindingId(f.id)) return false;
  return f.status === "dismissed" || SEVERITY_RANK[f.severity] >= LOW_RANK;
}

/** Dismissed coverers first, then the lowest severity, then id — so the choice is stable. */
function coverOrder(a: Finding, b: Finding): number {
  const dismissed = Number(b.status === "dismissed") - Number(a.status === "dismissed");
  if (dismissed) return dismissed;
  const rank = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  return rank || a.id.localeCompare(b.id);
}

function noteFor(coverer: Finding, action: AutoFindingFollow["action"]): string {
  const title = capAtWord(coverer.title.replace(/\s+/g, " ").trim(), MAX_TITLE);
  const call = action === "dismiss" ? "dismissed it" : `rated it ${coverer.severity}`;
  return (
    ` Follows AI finding ${coverer.id} ("${title}"), which cites every row of this auto finding: ` +
    `the AI ${call}.`
  );
}

function follow(f: Finding, coverer: Finding): Finding {
  const action: AutoFindingFollow["action"] = coverer.status === "dismissed" ? "dismiss" : "demote";
  const note = noteFor(coverer, action);
  const mark: AutoFindingFollow = {
    findingId: coverer.id,
    action,
    fromStatus: f.status,
    fromSeverity: f.severity,
    note,
  };
  const changed = action === "dismiss" ? { status: "dismissed" as const } : { severity: coverer.severity };
  return { ...f, ...changed, description: `${f.description}${note}`, followsFinding: mark } as Marked;
}

function canFollow(f: Finding): boolean {
  return (
    f.id.startsWith(AUTO_FINDING_ID_PREFIX) && f.status === "open" && f.severity === "High" && !f.watsonReview
  );
}

/**
 * Every open High auto finding fully covered by a benign AI call follows it; every earlier follow
 * is undone first. Pure and idempotent. Returns `state` itself when no finding changes.
 */
export function followCoveringFindings(state: InvestigationState): InvestigationState {
  const marked = state.findings.some((f) => followOf(f));
  const base = marked ? state.findings.map(withoutFollow) : state.findings;
  const coverers = base.filter(isBenignCall).sort(coverOrder);
  if (coverers.length === 0 && !marked) return state;
  const rows = rowsByFinding({ ...state, findings: base }, stateEventResolver(state));
  const coveredBy = (f: Finding): Finding | undefined => {
    const own = rows.get(f.id);
    if (!own?.size) return undefined;
    return coverers.find((c) => {
      const cited = rows.get(c.id);
      return !!cited && cited.size >= own.size && [...own].every((id) => cited.has(id));
    });
  };
  let changed = marked;
  const findings = base.map((f) => {
    const coverer = canFollow(f) ? coveredBy(f) : undefined;
    if (!coverer) return f;
    changed = true;
    return follow(f, coverer);
  });
  return changed ? { ...state, findings } : state;
}
