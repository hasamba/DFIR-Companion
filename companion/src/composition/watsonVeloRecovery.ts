import type { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import { type DecisionRestoreDeps, restoreDecisionRecords } from "../analysis/ai/watson/decisionRestore.js";
import type { WatsonReactor } from "../analysis/ai/watson/reactor.js";
import { markStrandedLaunches } from "../analysis/ai/watson/velo/launchResolve.js";
import { generationOf, runInCaseScope } from "../storage/caseIncarnation.js";
import type { CaseStore } from "../storage/caseStore.js";
import {
  type AcceptedQuestionSource,
  clearLeftovers,
  leftoverQuestions,
  markCaseLost,
} from "./watsonLostQuestions.js";
import type { WatsonFlowWatcher } from "./watsonVeloResults.js";

// Watson phase 3, at startup: a launch whose intent was saved but whose outcome never was (the
// server stopped between the two saves) is still `launching`. Mark each one `uncertain` so the
// analyst checks Velociraptor and decides — it is never re-launched on its own. Fire-and-forget;
// a case that fails is logged and skipped. A case with no stranded launch is not rewritten.
// Then (Task 5) each case's result watches resume: ended ones notify once, expired ones time out
// once, the rest are polled again. Last (#2774), a reaction whose case events were saved before
// the restart is re-armed with a fresh quiet window; the reactor's own gates still apply when it ends.
// First (#3790), an open case whose chat ends in an unanswered analyst message (the round was killed)
// gets one error note saying the answer was lost. A closed or archived case is not written to.
// #3938: every unanswered analyst message is marked, and Telegram questions accepted before the stop
// whose round never ran are written into the chat first; the dashboard and the mirror are told.
// #3945: a decision's activity record (and a Telegram decision's chat note) a stop lost is written.
/** What resumes per case after the launch sweep (the app's `locals` carry both). */
export interface WatsonStartupResumers {
  watsonFlowWatcher?: Pick<WatsonFlowWatcher, "resume">;
  watsonReactor?: Pick<WatsonReactor, "resume">;
  /** #3938: the Telegram mirror's accepted questions. */
  acceptedQuestions?: AcceptedQuestionSource;
  /** Tells the dashboard and the Telegram mirror a chat changed (the app's onWatson). */
  onChatChange?: (caseId: string) => void;
  /** #3945: the activity log, for decision records a hard stop lost. */
  activity?: DecisionRestoreDeps["activity"];
}

/** #3945: one open case's decision records and Telegram notes a hard stop lost, written once. */
async function restoreDecisions(
  chatStore: WatsonChatStore,
  caseId: string,
  log: (line: string) => void,
  resumers: WatsonStartupResumers,
): Promise<void> {
  if (!resumers.activity) return;
  const restored = await restoreDecisionRecords({ chatStore, activity: resumers.activity }, caseId).catch(
    (err: unknown) => {
      log(`[watson] could not restore decision records in ${caseId}: ${(err as Error).message}`);
      return { records: 0, notes: 0 };
    },
  );
  const { records, notes } = restored;
  if (records) log(`[watson] ${records} decision record(s) in ${caseId} restored after restart`);
  if (notes) {
    log(`[watson] ${notes} Telegram decision note(s) in ${caseId} restored after restart`);
    resumers.onChatChange?.(caseId);
  }
}

export async function recoverWatsonLaunches(
  store: CaseStore,
  chatStore: WatsonChatStore | undefined,
  log: (line: string) => void,
  resumers: WatsonStartupResumers = {},
): Promise<void> {
  if (!chatStore) return;
  const { watsonFlowWatcher: watcher, watsonReactor: reactor } = resumers;
  let cases: Awaited<ReturnType<CaseStore["listCases"]>>;
  try {
    cases = await store.listCases();
  } catch (err) {
    log(`[watson] launch recovery could not list cases: ${(err as Error).message}`);
    return;
  }
  const leftovers = await leftoverQuestions(resumers.acceptedQuestions, log);
  const open = new Set<string>();
  const handled: string[] = [];
  for (const listed of cases) {
    const caseId = listed.caseId;
    try {
      if (listed.status !== "closed" && listed.status !== "archived") {
        open.add(caseId);
        const lost = await runInCaseScope(
          store.casesRoot,
          caseId,
          () => markCaseLost(chatStore, caseId, leftovers, resumers.acceptedQuestions),
          generationOf(listed),
        );
        handled.push(...lost.written);
        const restore = () => restoreDecisions(chatStore, caseId, log, resumers);
        await runInCaseScope(store.casesRoot, caseId, restore, generationOf(listed));
        if (lost.notes) {
          log(`[watson] ${lost.notes} unanswered message(s) in ${caseId} marked lost after restart`);
          resumers.onChatChange?.(caseId);
        }
      }
      const sweep = () => markStrandedLaunches(chatStore, caseId);
      const n = await runInCaseScope(store.casesRoot, caseId, sweep, generationOf(listed));
      if (n) log(`[watson] ${n} interrupted Velociraptor launch(es) in ${caseId} marked uncertain`);
      if (watcher)
        await runInCaseScope(store.casesRoot, caseId, () => watcher.resume(caseId), generationOf(listed));
      if (reactor)
        await runInCaseScope(store.casesRoot, caseId, () => reactor.resume(caseId), generationOf(listed));
    } catch (err) {
      log(`[watson] launch recovery failed for ${caseId}: ${(err as Error).message}`);
    }
  }
  // A question for a case that is closed, archived or gone cannot be marked there: it is dropped.
  const dropped = leftovers.filter((r) => !open.has(r.caseId)).map((r) => r.key);
  await clearLeftovers(resumers.acceptedQuestions, [...handled, ...dropped], log);
}
