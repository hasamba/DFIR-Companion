// Every open collect request, as the analyst sees it (#3231): its window, whether a later import has
// covered it (open / partial / satisfied), the UTC period still missing, and the plain-text request to
// send a third party. Read-time, from the FORENSIC timeline only — the same events the synthesis'
// satisfied-collections check reads; never the super-timeline (CLAUDE.md §7). PURE — no I/O.

import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import {
  missingText,
  openCollectTargets,
  satisfactionOf,
  type OpenCollectTarget,
} from "./collectSatisfaction.js";
import { formatMissingRange, formatUtcRange, hasWindow, type CollectWindow } from "./collectWindow.js";
import { collectRequestText } from "./collectRequestText.js";

export type CollectRequestStatus = "open" | "partial" | "satisfied";

export interface CollectRequestView {
  requestKey: string; // host|source[|windowStart|windowEnd] — the dashboard button's key
  from: OpenCollectTarget["from"];
  status: CollectRequestStatus;
  windowText?: string;
  missingText?: string;
  copyText: string;
}

export function collectRequestsView(
  state: Pick<InvestigationState, "nextSteps" | "keyQuestions">,
  events: readonly ForensicEvent[],
  distinctBareHosts?: ReadonlySet<string>,
): CollectRequestView[] {
  return openCollectTargets(state).map((t) => {
    const got = satisfactionOf(t, events, 3, distinctBareHosts);
    const status: CollectRequestStatus = !got ? "open" : got.missing?.length ? "partial" : "satisfied";
    const windowText = hasWindow(t) ? formatUtcRange(t.windowStart, t.windowEnd) : undefined;
    const missing = got && status === "partial" ? missingText(got) : "";
    const missingRanges =
      got?.missing && hasWindow(t)
        ? got.missing.map((r) => formatMissingRange(r, t as Required<CollectWindow>)).join(", ")
        : undefined;
    return {
      requestKey: t.requestKey ?? t.key,
      from: t.from,
      status,
      ...(windowText ? { windowText } : {}),
      ...(missing ? { missingText: missing } : {}),
      copyText: collectRequestText({
        claim: t.question ?? t.action ?? t.summary,
        host: t.host,
        ...(t.logSource ? { logSource: t.logSource } : {}),
        ...(t.artifact ? { artifact: t.artifact } : {}),
        ...(t.expectedOutcome ? { expectedOutcome: t.expectedOutcome } : {}),
        ...(windowText ? { windowText } : {}),
        ...(missingRanges ? { missingText: missingRanges } : {}),
      }),
    };
  });
}
