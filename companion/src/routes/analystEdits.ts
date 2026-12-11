import type { Express, Request, Response } from "express";
import { requestAuthentication } from "../auth/types.js";
import { logActivityWithWarning } from "../analysis/activityLog.js";
import {
  AnalystEditConflict,
  acceptAiText,
  editAnalystText,
  keepAnalystText,
} from "../analysis/analystEdits.js";
import type { AnalystTextField } from "../analysis/analystEditTypes.js";
import {
  QuestionNotFoundError,
  acceptAiAnswer,
  editAnalystAnswer,
  keepAnalystAnswer,
} from "../analysis/timeline/analystQuestions.js";
import type { InvestigationState, QuestionStatus } from "../analysis/stateTypes.js";
import { sendPipelineError } from "./presidioApproval.js";
import type { RouteContext } from "./context.js";
import { CaseFrozenWhileWaitingError, runUnfrozenExclusive } from "./importCaseGuard.js";

/**
 * Analyst edits to AI-written case text (#3215): the Attack Path, the Narrative Timeline and each
 * key-question answer. Every write is attributed and timestamped (analystEditTypes.ts), logged to
 * the Activity Log, and serialized on the per-case StateLock so it cannot race synthesis's locked
 * write. Synthesis then keeps the analyst's text and stores its own different text beside it; the
 * accept / keep-mine routes resolve that, and only for the AI version the analyst was shown.
 */

/** Generous: a full narrative is a few thousand characters. Bounds a runaway paste, nothing else. */
export const MAX_ANALYST_TEXT_CHARS = 200_000;

const QUESTION_STATUSES: readonly QuestionStatus[] = ["answered", "partial", "unknown", "unanswerable"];

const SECTIONS: Readonly<Record<string, { field: AnalystTextField; label: string }>> = {
  "attack-path": { field: "attackerPath", label: "Attack Path" },
  narrative: { field: "narrativeTimeline", label: "Narrative Timeline" },
};

class BadRequest extends Error {}

function analystName(req: Request): string {
  return requestAuthentication(req)?.identity.displayName ?? "analyst";
}

function text(body: unknown, key: string, required: boolean): string | undefined {
  const v = (body as Record<string, unknown> | undefined)?.[key];
  if (v === undefined && !required) return undefined;
  if (typeof v !== "string") throw new BadRequest(`${key} must be a string`);
  if (v.length > MAX_ANALYST_TEXT_CHARS)
    throw new BadRequest(`${key} is longer than ${MAX_ANALYST_TEXT_CHARS} characters`);
  return v;
}

function status(body: unknown, key: string, required: boolean): QuestionStatus | undefined {
  const v = (body as Record<string, unknown> | undefined)?.[key];
  if (v === undefined && !required) return undefined;
  if (!QUESTION_STATUSES.includes(v as QuestionStatus))
    throw new BadRequest(`${key} must be one of ${QUESTION_STATUSES.join(", ")}`);
  return v as QuestionStatus;
}

function sendEditError(res: Response, err: unknown): Response {
  if (err instanceof BadRequest) return res.status(400).json({ error: err.message });
  if (err instanceof QuestionNotFoundError) return res.status(404).json({ error: err.message });
  if (err instanceof CaseFrozenWhileWaitingError) return res.status(423).json({ error: err.message });
  if (err instanceof AnalystEditConflict) return res.status(409).json({ error: err.message, conflict: true });
  return sendPipelineError(res, err);
}

export function registerAnalystEditRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;

  /**
   * Load, change and save one case under the lock, broadcast it, and log the action. A failed
   * Activity Log append does not undo the saved edit; it comes back as `warning` for the dashboard.
   */
  async function mutate(
    req: Request,
    res: Response,
    change: (state: InvestigationState) => InvestigationState,
    activity: { action: string; detail: string; targetType: string; targetId: string },
    reply: (state: InvestigationState) => Record<string, unknown>,
  ): Promise<Response> {
    const stateStore = options.stateStore;
    if (!stateStore) return res.status(501).json({ error: "state store not configured" });
    const caseId = req.params.id;
    try {
      const saved = await runUnfrozenExclusive(ctx, caseId, async () => {
        // #3547: the overview only. Every edit here changes case text or key questions, never a
        // forensic row, so the rows are neither read nor rewritten (saveOverview leaves them as
        // stored). The broadcast below reads only the case id.
        const next = change(await stateStore.loadOverview(caseId));
        await stateStore.saveOverview(next);
        return next;
      });
      options.onState?.(saved);
      const warning = await logActivityWithWarning(options.activityLogStore, options.onActivity, caseId, {
        actor: analystName(req),
        category: "collaboration",
        ...activity,
      });
      return res.status(200).json({ ...reply(saved), ...(warning ? { warning } : {}) });
    } catch (err) {
      return sendEditError(res, err);
    }
  }

  const now = (): string => new Date().toISOString();

  function textReply(field: AnalystTextField) {
    return (s: InvestigationState) => ({ [field]: s[field], analystEdit: s.analystEdits?.[field] ?? null });
  }

  /** Save the analyst's text for one section. An explicit "" is a deliberate clear (as before #3215). */
  function saveSection(section: string, bodyKey: string) {
    const { field, label } = SECTIONS[section];
    return async (req: Request, res: Response) => {
      let value: string;
      let baseText: string | undefined;
      try {
        value = text(req.body, bodyKey, true) as string;
        baseText = text(req.body, "baseText", false);
      } catch (err) {
        return sendEditError(res, err);
      }
      return mutate(
        req,
        res,
        (s) => editAnalystText(s, field, value, analystName(req), now(), baseText),
        {
          action: "analyst-edit",
          detail: `analyst edited the ${label}`,
          targetType: "section",
          targetId: section,
        },
        textReply(field),
      );
    };
  }

  app.put("/cases/:id/narrative", saveSection("narrative", "narrativeTimeline"));
  app.put("/cases/:id/attack-path", saveSection("attack-path", "attackerPath"));

  // Resolve the AI version waiting beside an edited section: accept it, or keep the analyst's text.
  app.post("/cases/:id/analyst-edits/:section/:decision", async (req: Request, res: Response) => {
    const section = SECTIONS[req.params.section];
    const decision = req.params.decision;
    if (!section || (decision !== "accept-ai" && decision !== "keep-mine"))
      return res.status(404).json({ error: "unknown section or decision" });
    let expected: string;
    try {
      expected = text(req.body, "aiVersion", true) as string;
    } catch (err) {
      return sendEditError(res, err);
    }
    const accept = decision === "accept-ai";
    return mutate(
      req,
      res,
      (s) => (accept ? acceptAiText : keepAnalystText)(s, section.field, expected),
      {
        action: accept ? "analyst-edit-accept-ai" : "analyst-edit-keep-mine",
        detail: accept
          ? `analyst replaced their ${section.label} with the AI version`
          : `analyst kept their ${section.label} and discarded the AI version`,
        targetType: "section",
        targetId: req.params.section,
      },
      textReply(section.field),
    );
  });

  const questionReply = (qid: string) => (s: InvestigationState) => ({
    question: s.keyQuestions.find((q) => q.id === qid) ?? null,
  });

  app.put("/cases/:id/questions/:qid/answer", async (req: Request, res: Response) => {
    const qid = req.params.qid;
    let input: { answer: string; status?: QuestionStatus; baseAnswer?: string };
    try {
      input = {
        answer: text(req.body, "answer", true) as string,
        status: status(req.body, "status", false),
        baseAnswer: text(req.body, "baseAnswer", false),
      };
    } catch (err) {
      return sendEditError(res, err);
    }
    return mutate(
      req,
      res,
      (s) => ({ ...s, keyQuestions: editAnalystAnswer(s.keyQuestions, qid, input, analystName(req), now()) }),
      {
        action: "analyst-edit",
        detail: `analyst edited the answer to key question ${qid}`,
        targetType: "question",
        targetId: qid,
      },
      questionReply(qid),
    );
  });

  app.post("/cases/:id/questions/:qid/:decision", async (req: Request, res: Response) => {
    const { qid, decision } = req.params;
    if (decision !== "accept-ai" && decision !== "keep-mine")
      return res.status(404).json({ error: "unknown decision" });
    let shown: { status: QuestionStatus; answer: string };
    try {
      shown = {
        status: status(req.body, "aiStatus", true) as QuestionStatus,
        answer: text(req.body, "aiAnswer", true) as string,
      };
    } catch (err) {
      return sendEditError(res, err);
    }
    const accept = decision === "accept-ai";
    return mutate(
      req,
      res,
      (s) => ({
        ...s,
        keyQuestions: (accept ? acceptAiAnswer : keepAnalystAnswer)(s.keyQuestions, qid, shown),
      }),
      {
        action: accept ? "analyst-edit-accept-ai" : "analyst-edit-keep-mine",
        detail: accept
          ? `analyst replaced their answer to key question ${qid} with the AI version`
          : `analyst kept their answer to key question ${qid} and discarded the AI version`,
        targetType: "question",
        targetId: qid,
      },
      questionReply(qid),
    );
  });
}
