import type { Express, Request, Response } from "express";
import { statfs } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { RouteContext } from "./context.js";
import { logActivityWithWarning } from "../analysis/activityLog.js";
import { isSuperCapUnlimited } from "../analysis/superTimelineCap.js";
import { appendDropLog, formatDropLogLines, type DropLogEntry } from "../analysis/dropLog.js";
import {
  choiceFor,
  dropReviewStoreFor,
  DROP_REVIEW_FILE,
  filesByType,
  totalBytes,
  type Choices,
  type DropDecision,
  type DropReview,
  type ReviewFile,
} from "../analysis/dropReviewStore.js";
import { adviceFor, dropReviewType, lacksAuditLogs } from "../analysis/dropReviewTypes.js";
import { authenticatedActorFields } from "../auth/identityContext.js";

/**
 * The review of a large drop (#4334): the types with their advice, the files of one type, the choices, Start,
 * and Import from the waiting list. No route moves or reads a dropped file: each records a decision, which the
 * next drop sweep follows. The closed-case gate (caseWriteAllowlist.ts) refuses the writes on a closed case.
 */

const MAX_PATHS = 100_000;
const pathList = z.array(z.string().min(1).max(4096)).max(MAX_PATHS);
const choicesSchema = z.record(
  z.string().max(64),
  z.object({ choice: z.enum(["import", "choose", "later"]), picked: pathList.default([]) }),
);
/** The investigator name the dashboard holds; a signed-in user's own name stands before it. */
const actor = z.string().trim().max(200).optional();
const bodySchema = z.object({ id: z.string().min(1).max(64), choices: choicesSchema, actor });
const laterSchema = z
  .object({ types: z.array(z.string().max(64)).max(100).optional(), paths: pathList.optional(), actor })
  .refine((b) => b.types?.length || b.paths?.length);

const NOT_OPEN =
  "this review is no longer open: it was started, or its files changed. Reload to see what waits";

function typeRows(review: DropReview) {
  return [...filesByType(review.files)].map(([id, files]) => {
    const { label, reason, first, notImported, whole } = dropReviewType(id);
    const bytes = totalBytes(files);
    const { choice, picked } = choiceFor(review.choices, id, bytes);
    const advice = adviceFor(id, bytes);
    const why = advice === "part" && first ? `${reason}. ${first}` : reason;
    return {
      ...{ id, label, reason: why, advice, files: files.length, bytes, choice, picked },
      ...(notImported ? { notImported } : {}),
      ...(whole ? { whole } : {}),
    };
  });
}

/** A type decided as one has no file choice. A picked file that is gone is no error: it cannot import. */
function badChoice(choices: Choices): string | undefined {
  const bad = Object.entries(choices).find(([id, c]) => c.choice === "choose" && dropReviewType(id).whole);
  return bad && `${dropReviewType(bad[0]).label}: import all of it, or set it to Later`;
}

const summary = (made: readonly DropDecision[], state: DropDecision["state"]): string => {
  const files = made.filter((d) => d.state === state);
  const types = [...filesByType(files)].map(([id, f]) => `${dropReviewType(id).label}: ${f.length}`);
  return `${files.length}${types.length ? ` (${types.join(", ")})` : ""}`;
};

const listFile = ({ relpath, size, from, to }: ReviewFile) => ({ relpath, size, from, to });

export function registerDropReviewRoutes(app: Express, ctx: RouteContext): void {
  const { store, options } = ctx;
  const reviews = dropReviewStoreFor(store);

  /** Answers 404 / 403 itself. */
  const allowed = async (req: Request, res: Response, write = false): Promise<boolean> => {
    const caseId = req.params.id;
    const meta = await store.getCaseMeta(caseId).catch(() => null);
    const visible = options.teamAuth?.visibleCaseIds(req);
    if (!meta || (visible && !visible.has(caseId))) {
      res.status(404).json({ error: `case ${caseId} does not exist` });
      return false;
    }
    if (write && options.teamAuth && !options.teamAuth.canWriteCase(req, caseId)) {
      res.status(403).json({ error: "you need write access to this case to choose what it imports" });
      return false;
    }
    return true;
  };

  const guarded =
    (write: boolean, run: (req: Request, res: Response, caseId: string) => Promise<unknown>) =>
    async (req: Request, res: Response): Promise<void> => {
      if (!(await allowed(req, res, write))) return;
      try {
        await run(req, res, req.params.id);
      } catch (err) {
        const why = (err as Error).message.slice(0, 300);
        res.status(500).json({ error: `state/${DROP_REVIEW_FILE} could not be read or saved: ${why}` });
      }
    };

  /** What was chosen and by whom, in the activity log and in drop-log.txt. */
  const record = async (
    caseId: string,
    action: string,
    detail: string,
    files: readonly DropDecision[],
    by: string | undefined,
  ) => {
    const who = authenticatedActorFields()?.actorDisplayName ?? (by || "analyst");
    const at = new Date().toISOString();
    const lines: DropLogEntry[] = [
      { status: "PENDING", relpath: "./", reason: `drop review by ${who} — ${detail}` },
      ...files.map((d): DropLogEntry => {
        const reason =
          d.state === "later" ? "set to Later: kept in drop/, not examined" : "chosen for import";
        return { status: "PENDING", relpath: d.relpath, reason };
      }),
    ];
    // The decision is saved already, so a record that cannot be written is logged, never an error (#4346).
    const warn = (what: string): void => ctx.serverLogger.warn(`[drop] ${caseId}: ${what}`);
    await appendDropLog(join(store.caseDir(caseId), "drop"), formatDropLogLines(lines, at)).catch(
      (e: unknown) => warn(`drop-log.txt could not be written — ${(e as Error).message}`),
    );
    const lost = await logActivityWithWarning(options.activityLogStore, options.onActivity, caseId, {
      ...{ actor: who, category: "import", action, detail },
    });
    if (lost) warn(lost);
    options.onDropStatus?.(caseId);
  };

  const capacity = async (caseId: string) => {
    const superStore = options.superTimelineStore;
    const rows = await superStore?.meta(caseId).then(
      (m) => m.rows,
      () => undefined,
    );
    const free = await statfs(store.caseDir(caseId)).catch(() => null); // unknown: the card leaves it out
    return {
      ...(free ? { freeBytes: Number(free.bavail) * Number(free.bsize) } : {}),
      // null: no limit is set (#4384), so the card says that instead of a share of a made-up number.
      ...(superStore && rows !== undefined
        ? { superRows: rows, superCap: isSuperCapUnlimited(superStore.cap) ? null : superStore.cap }
        : {}),
    };
  };

  app.get(
    "/cases/:id/drop/review",
    guarded(false, async (_req, res, caseId) => {
      const { review, decisions } = await reviews.load(caseId);
      const later = decisions.filter((d) => d.state === "later");
      return res.status(200).json({
        review: review && {
          ...{ id: review.id, createdAt: review.createdAt, types: typeRows(review) },
          ...{ files: review.files.length, bytes: totalBytes(review.files) },
          lacksAudit: lacksAuditLogs(filesByType(review.files).keys()),
          ...(await capacity(caseId)),
        },
        later: [...filesByType(later)].map(([id, files]) => {
          const { label, whole } = dropReviewType(id);
          return { id, label, files: files.length, bytes: totalBytes(files), ...(whole ? { whole } : {}) };
        }),
        ...reviews.progress(caseId),
      });
    }),
  );

  app.get(
    "/cases/:id/drop/review/files",
    guarded(false, async (req, res, caseId) => {
      const { review, decisions } = await reviews.load(caseId);
      const from =
        req.query.list === "later" ? decisions.filter((d) => d.state === "later") : (review?.files ?? []);
      const files = filesByType<ReviewFile>(from).get(String(req.query.type)) ?? [];
      return res.status(200).json({ files: files.map(listFile) });
    }),
  );

  /** Checks the body against the open review; answers 400 / 409 itself. */
  const checked = async (req: Request, res: Response, caseId: string) => {
    const parsed = bodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'send { id, choices: { "<type>": { choice: "import" | "choose" | "later", picked: [] } } }',
      });
      return null;
    }
    const { review } = await reviews.load(caseId);
    if (review?.id !== parsed.data.id) {
      res.status(409).json({ error: NOT_OPEN });
      return null;
    }
    const bad = badChoice(parsed.data.choices);
    if (bad) res.status(400).json({ error: bad });
    return bad ? null : parsed.data;
  };

  app.put(
    "/cases/:id/drop/review/choices",
    guarded(true, async (req, res, caseId) => {
      const body = await checked(req, res, caseId);
      if (!body) return;
      if (!(await reviews.setChoices(caseId, body.id, body.choices)))
        return res.status(409).json({ error: NOT_OPEN });
      return res.status(200).json({ saved: true });
    }),
  );

  app.post(
    "/cases/:id/drop/review/start",
    guarded(true, async (req, res, caseId) => {
      const body = await checked(req, res, caseId);
      if (!body) return;
      const made = await reviews.start(caseId, body.id, body.choices);
      if (!made) return res.status(409).json({ error: NOT_OPEN });
      const detail = `import ${summary(made, "import")}; later ${summary(made, "later")}`;
      await record(caseId, "drop-review-start", detail, made, body.actor);
      const importing = made.filter((d) => d.state === "import").length;
      return res.status(200).json({ importing, later: made.length - importing });
    }),
  );

  app.post(
    "/cases/:id/drop/review/later/import",
    guarded(true, async (req, res, caseId) => {
      const parsed = laterSchema.safeParse(req.body);
      if (!parsed.success)
        return res
          .status(400)
          .json({ error: "send { types: [...] } or { paths: [...] }: what to import now" });
      const types = new Set(parsed.data.types);
      const paths = new Set(parsed.data.paths);
      const wanted = (d: DropDecision): boolean => {
        const type = dropReviewType(d.type);
        return types.has(type.id) || (!type.whole && paths.has(d.relpath));
      };
      const released = await reviews.importLater(caseId, wanted);
      if (released.length)
        await record(
          caseId,
          "drop-review-later",
          `import from Later ${summary(released, "import")}`,
          released,
          parsed.data.actor,
        );
      return res.status(200).json({ importing: released.length });
    }),
  );
}
