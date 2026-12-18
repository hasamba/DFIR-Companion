import type { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import type { WatsonReactor } from "../analysis/ai/watson/reactor.js";
import { markLostAnswer } from "../analysis/ai/watson/strandedTurns.js";
import { markStrandedLaunches } from "../analysis/ai/watson/velo/launchResolve.js";
import { generationOf, runInCaseScope } from "../storage/caseIncarnation.js";
import type { CaseStore } from "../storage/caseStore.js";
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
/** What resumes per case after the launch sweep (the app's `locals` carry both). */
export interface WatsonStartupResumers {
  watsonFlowWatcher?: Pick<WatsonFlowWatcher, "resume">;
  watsonReactor?: Pick<WatsonReactor, "resume">;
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
  for (const listed of cases) {
    const caseId = listed.caseId;
    try {
      if (listed.status !== "closed" && listed.status !== "archived") {
        const lost = await runInCaseScope(
          store.casesRoot,
          caseId,
          () => markLostAnswer(chatStore, caseId),
          generationOf(listed),
        );
        if (lost) log(`[watson] unanswered message in ${caseId} marked lost after restart`);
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
}
