// What another writer does to the evidence while a run waits for its model, and what of it is gone
// once the run has saved. Conclusions are the run's to rewrite; evidence is not.
//
// Every field of the saved state is named here, so a new one has to say which it is.
import type { StateStore } from "../../src/analysis/stateStore.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";

/** Rewritten by a run, or never changed by another writer while one runs. */
const NOT_EVIDENCE: Readonly<Record<string, string>> = {
  caseId: "identity",
  updatedAt: "a save stamp",
  findings: "the run's conclusions",
  mitreTechniques: "the run's conclusions",
  nextSteps: "the run's conclusions",
  uncertainties: "the run's conclusions",
  lastSummary: "the run's conclusions",
  keyQuestions: "the run answers them; analyst edits are routes writeEffects drives",
  attackerPath: "the run rewrites it unless an analyst mark holds it (#3215)",
  narrativeTimeline: "as attackerPath",
};

interface Edit {
  updatedAt: string;
  /** What of the edit is gone from the state. */
  lost(after: InvestigationState): string[];
}

const at = (round: number): string => `2026-05-14T15:${String(round % 60).padStart(2, "0")}:00.000Z`;

/** Change one row, remove one and add one of each evidence list, as an import or a re-grade does. */
export async function editEvidence(store: StateStore, caseId: string, round: number): Promise<Edit> {
  const state = await store.load(caseId);
  const note = `edited while a run waited ${round}`;
  const [changed, removed] = state.forensicTimeline;
  if (!changed || !removed) throw new Error("the case holds too few events to edit");
  const added = { ...changed, id: `added-${round}`, timestamp: at(round), description: `added ${note}` };
  const ioc = state.iocs[0];
  if (!ioc) throw new Error("the case holds no IOC to edit");
  const addedIoc = {
    ...ioc,
    id: `added-ioc-${round}`,
    value: `added${round}.tango.example`,
    type: "domain" as const,
  };
  const line = { timestamp: at(round), windowSequence: 0, description: note, sourceScreenshots: [] };
  const thread = { id: `thread-${round}`, description: note, status: "open" as const };
  const rule = {
    id: `rule-${round}`,
    match: "exact" as const,
    pattern: `excluded${round}.tango.example`,
    addedAt: at(round),
  };
  await store.save({
    ...state,
    iocExcludeRules: [...state.iocExcludeRules, rule],
    forensicTimeline: [
      ...state.forensicTimeline
        .filter((e) => e.id !== removed.id)
        .map((e) => (e.id === changed.id ? { ...e, description: note, severity: "Low" as const } : e)),
      added,
    ],
    iocs: [...state.iocs.filter((i) => i.id !== ioc.id), addedIoc],
    timeline: [...state.timeline, line],
    openThreads: [...state.openThreads, thread as (typeof state.openThreads)[number]],
  });
  const edited = await store.load(caseId);
  return {
    updatedAt: edited.updatedAt,
    lost(after) {
      const rows = new Map(after.forensicTimeline.map((e) => [e.id, e]));
      const row = rows.get(changed.id);
      const checks: readonly (readonly [string, boolean])[] = [
        ["a changed event went back", row?.description === note && row.severity === "Low"],
        ["a removed event came back", !rows.has(removed.id)],
        ["an added event is gone", rows.has(added.id)],
        [
          "a removed IOC came back",
          !after.iocs.some((i) => i.value.toLowerCase() === ioc.value.toLowerCase()),
        ],
        [
          "a finding still cites the removed IOC",
          after.findings.every((f) => !f.relatedIocs.includes(ioc.id)),
        ],
        ["an added exclude rule is gone", after.iocExcludeRules.some((r) => r.id === rule.id)],
        ["an added IOC is gone", after.iocs.some((i) => i.value === addedIoc.value)],
        ["an added log line is gone", after.timeline.some((t) => t.description === note)],
        ["an added thread is gone", after.openThreads.some((t) => t.id === thread.id)],
        ...unclassified(edited, after),
      ];
      return checks.filter(([, kept]) => !kept).map(([what]) => what);
    },
  };
}

const EDITED = ["forensicTimeline", "iocs", "iocExcludeRules", "timeline", "openThreads"];

/** A field this file does not know: a run must not drop it. */
function unclassified(edited: InvestigationState, after: InvestigationState): [string, boolean][] {
  return Object.keys(edited)
    .filter((key) => !EDITED.includes(key) && !(key in NOT_EVIDENCE))
    .map((key) => [`the field ${key} is gone; name it in concurrentEdit.ts`, key in after]);
}
