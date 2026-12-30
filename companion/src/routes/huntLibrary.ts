// The hunt library routes (#4388). Reading is open to every signed-in user; adding from a case and
// copying into one need write on that case; replace, delete and import are the instance
// administrator's (auth/policy.ts).
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import type { Express, Request, Response } from "express";
import { z } from "zod";
import { logActivity } from "../analysis/activityLog.js";
import { withoutHidden } from "../analysis/huntLibraryClientValues.js";
import {
  cleanLibraryContent,
  HuntLibraryInvalid,
  libraryFile,
  MAX_IMPORT_BYTES,
  parseLibraryFile,
} from "../analysis/huntLibraryFile.js";
import {
  HuntRewriteError,
  huntVocabulary,
  namesClientValue,
  libraryVariables,
  replaceWithVariables,
  reviewHunt,
  unseenMarks,
  type HuntReview,
} from "../analysis/huntLibraryRewrite.js";
import {
  HuntLibraryChanged,
  HuntLibraryFull,
  HuntLibraryNameTaken,
  HuntLibraryStore,
  type HuntLibraryContent,
  type HuntLibraryEntry,
} from "../analysis/huntLibraryStore.js";
import type { SavedHunt, SavedHuntStore } from "../analysis/savedHuntStore.js";
import { currentIdentity } from "../auth/identityContext.js";
import type { RouteContext } from "./context.js";
import { huntCaseKnownValues } from "./huntLibraryKnown.js";

const huntIdSchema = z.string().uuid();
const previewSchema = z.object({
  huntId: huntIdSchema,
  name: z.string().max(200).optional(),
  description: z.string().max(2_000).optional(),
});
const publishSchema = z.object({
  huntId: huntIdSchema,
  name: z.string().max(200),
  description: z.string().max(2_000),
  picks: z.array(z.object({ start: z.number().int().nonnegative(), varName: z.string().max(64) })).max(200),
  keepDefaults: z.array(z.string().max(64)).max(100),
  reviewedHash: z.string().max(64),
  acknowledged: z.array(z.string().max(21_000)).max(400),
});
const revisionSchema = z.coerce.number().int().positive();
const replaceSchema = publishSchema.extend({ revision: revisionSchema });
const copySchema = z.object({
  values: z.record(z.string().max(1_000)),
  author: z.string().max(200).default("anonymous"),
});

type PublishBody = z.infer<typeof publishSchema>;
type KnownValues = Awaited<ReturnType<typeof huntCaseKnownValues>>;

class Refused extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly extra: object = {},
  ) {
    super(message);
  }
}

interface Deps {
  ctx: RouteContext;
  savedHunts: SavedHuntStore;
  library: HuntLibraryStore;
}

const actor = (): string => currentIdentity()?.displayName || "analyst";

function body<T extends z.ZodTypeAny>(schema: T, req: Request): z.output<T> {
  const read = schema.safeParse(req.body as unknown);
  if (!read.success) throw new Refused(400, "invalid request body", { issues: read.error.issues });
  return read.data;
}

function refusalOf(error: unknown): Refused | null {
  if (error instanceof Refused) return error;
  if (error instanceof HuntLibraryNameTaken || error instanceof HuntLibraryChanged) {
    const { id, revision, name, description, query } = error.current;
    return new Refused(409, error.message, { entryId: id, revision, entry: { name, description, query } });
  }
  if (error instanceof HuntLibraryFull) return new Refused(409, error.message);
  if (error instanceof HuntLibraryInvalid || error instanceof HuntRewriteError) {
    return new Refused(400, error.message);
  }
  return null;
}

function handled(handler: (req: Request, res: Response) => Promise<unknown>) {
  return async (req: Request, res: Response): Promise<void> => {
    try {
      await handler(req, res);
    } catch (error) {
      const refused = refusalOf(error);
      const status = refused?.status ?? 500;
      res.status(status).json({ error: (error as Error).message, ...refused?.extra });
    }
  };
}

async function savedHunt(deps: Deps, caseId: string, huntId: string): Promise<SavedHunt> {
  const hunt = (await deps.savedHunts.list(caseId)).find((item) => item.id === huntId);
  if (!hunt) throw new Refused(404, "saved hunt not found");
  return hunt;
}

async function entryOf(deps: Deps, rawId: string): Promise<HuntLibraryEntry> {
  const id = huntIdSchema.safeParse(rawId);
  const entry = id.success ? await deps.library.get(id.data) : null;
  if (!entry) throw new Refused(404, "library hunt not found");
  return entry;
}

const reviewedHash = (hunt: SavedHunt): string =>
  createHash("sha256")
    .update(JSON.stringify([hunt.name, hunt.query, hunt.parameters]))
    .digest("hex");

/** The hunt as it is scanned, shown and stored: without invisible characters. */
function visibleHunt(hunt: SavedHunt): SavedHunt {
  const parameters = Object.fromEntries(
    Object.entries(hunt.parameters).map(([name, value]) => [
      name,
      typeof value === "string" ? withoutHidden(value) : value,
    ]),
  );
  return { ...hunt, name: visibleName(hunt.name), query: withoutHidden(hunt.query), parameters };
}

const visibleName = (name: string): string => withoutHidden(name).replace(/[\n\r\t]+/g, " ");

async function review(
  deps: Deps,
  caseId: string,
  hunt: SavedHunt,
  text: { name: string; description: string },
) {
  const stateStore = deps.ctx.options.stateStore;
  if (!stateStore) throw new Refused(501, "indexed state store is not configured");
  const known = await huntCaseKnownValues(deps.ctx.store, stateStore, caseId);
  const shown = visibleHunt(hunt);
  const name = visibleName(text.name);
  const description = withoutHidden(text.description);
  const input = { query: shown.query, parameters: shown.parameters, name, description };
  const result: HuntReview = reviewHunt(input, known);
  const screen = {
    ...result,
    hunt: { name: shown.name, query: shown.query, dataset: shown.dataset },
    name,
    description,
    cleaned: shown.query !== hunt.query,
    reviewedHash: reviewedHash(hunt),
  };
  return { result, screen, shown, vocabulary: () => huntVocabulary(input, known) };
}

/** The server does the replacement itself, from the stored hunt: the client sends no query text. */
async function libraryContent(deps: Deps, caseId: string, input: PublishBody): Promise<HuntLibraryContent> {
  const hunt = await savedHunt(deps, caseId, input.huntId);
  if (reviewedHash(hunt) !== input.reviewedHash) {
    throw new Refused(409, "The saved hunt changed after the preview. Review it again.", { stale: true });
  }
  const { result, screen, shown, vocabulary } = await review(deps, caseId, hunt, input);
  if (result.tooManyMarks) throw new Refused(400, "Too many marked values. Shorten the hunt first.");
  if (screen.name !== input.name || screen.description !== input.description) {
    throw new Refused(409, "Hidden characters were removed. Check the text, then save.", { review: screen });
  }
  if (unseenMarks(result, input.picks, input.acknowledged).length > 0) {
    throw new Refused(409, "Review the marked values first.", { review: screen });
  }
  const words = vocabulary();
  const leaking = input.picks.find((pick) => namesClientValue(pick.varName, words));
  if (leaking) throw new Refused(400, `$${leaking.varName} names a client value. Choose another name.`);
  const rewritten = replaceWithVariables(shown.query, input.picks);
  return cleanLibraryContent({
    name: screen.name,
    description: screen.description,
    query: rewritten.query,
    dataset: hunt.dataset,
    variables: libraryVariables(result, rewritten.added, input.keepDefaults),
  });
}

/** The case log for an action taken in a case. The server log carries no name or query text. */
function record(deps: Deps, action: string, entryId: string, caseId?: string): void {
  deps.ctx.serverLogger.info(`[hunt-library] ${action} ${entryId} by ${actor()}`);
  if (!caseId) return;
  const { activityLogStore, onActivity } = deps.ctx.options;
  void logActivity(activityLogStore, onActivity, caseId, {
    category: "hunt",
    action: `hunt-library-${action}`,
    actor: actor(),
    detail: `library hunt ${entryId}`,
  });
}

function copyParameters(entry: HuntLibraryEntry, values: Record<string, string>) {
  return Object.fromEntries(
    entry.variables.map(({ name, default: kept }) => {
      const typed = Object.prototype.hasOwnProperty.call(values, name) ? values[name] : "";
      const value = typed !== "" ? typed : kept;
      if (value === null || value === "") throw new Refused(400, `Enter a value for $${name}.`);
      return [name, value];
    }),
  );
}

function registerReviewRoutes(app: Express, deps: Deps): void {
  app.post(
    "/cases/:id/hunt-library/preview",
    handled(async (req, res) => {
      const input = body(previewSchema, req);
      const hunt = await savedHunt(deps, req.params.id, input.huntId);
      const text = { name: input.name ?? hunt.name, description: input.description ?? "" };
      const { screen } = await review(deps, req.params.id, hunt, text);
      res.json(screen);
    }),
  );

  app.post(
    "/cases/:id/hunt-library/publish",
    handled(async (req, res) => {
      const content = await libraryContent(deps, req.params.id, body(publishSchema, req));
      const entry = await deps.library.add(content, actor());
      record(deps, "publish", entry.id, req.params.id);
      res.status(201).json(entry);
    }),
  );

  app.put(
    "/cases/:id/hunt-library/:entryId",
    handled(async (req, res) => {
      const current = await entryOf(deps, req.params.entryId);
      const input = body(replaceSchema, req);
      const content = await libraryContent(deps, req.params.id, input);
      const entry = await deps.library.replace(current.id, content, input.revision);
      if (!entry) throw new Refused(404, "library hunt not found");
      record(deps, "replace", entry.id, req.params.id);
      res.json(entry);
    }),
  );
}

function registerCopyRoute(app: Express, deps: Deps): void {
  app.post(
    "/cases/:id/hunt-library/:entryId/copy",
    handled(async (req, res) => {
      const input = body(copySchema, req);
      const entry = await entryOf(deps, req.params.entryId);
      const hunt = await deps.savedHunts.create(req.params.id, {
        name: entry.name,
        query: entry.query,
        dataset: entry.dataset,
        author: input.author,
        parameters: copyParameters(entry, input.values),
      });
      record(deps, "copy", entry.id, req.params.id);
      res.status(201).json(hunt);
    }),
  );
}

function importTooLarge(req: Request): boolean {
  const declared = Number(req.headers["content-length"]);
  if (declared > MAX_IMPORT_BYTES) return true;
  return !declared && Buffer.byteLength(JSON.stringify(req.body ?? null)) > MAX_IMPORT_BYTES;
}

function registerLibraryRoutes(app: Express, deps: Deps): void {
  app.get(
    "/hunt-library",
    handled(async (_req, res) => {
      res.json(await deps.library.list());
    }),
  );

  app.get(
    "/hunt-library/export",
    handled(async (_req, res) => {
      res.setHeader("content-disposition", 'attachment; filename="hunt-library.json"');
      res.json(libraryFile(await deps.library.list()));
    }),
  );

  app.post(
    "/hunt-library/import",
    handled(async (req, res) => {
      if (importTooLarge(req)) throw new Refused(413, "A library file is limited to 1 MB.");
      const { entries, rejected } = parseLibraryFile(req.body as unknown);
      const result = await deps.library.importEntries(entries, actor());
      deps.ctx.serverLogger.info(
        `[hunt-library] import by ${actor()}: ${result.added.length + result.renamed.length} added`,
      );
      res.json({ ...result, rejected: [...rejected, ...result.rejected] });
    }),
  );

  app.delete(
    "/hunt-library/:entryId",
    handled(async (req, res) => {
      const entry = await entryOf(deps, req.params.entryId);
      const revision = revisionSchema.safeParse(req.query.revision);
      if (!revision.success) throw new Refused(400, "name the revision you are deleting");
      if (!(await deps.library.remove(entry.id, revision.data)))
        throw new Refused(404, "library hunt not found");
      record(deps, "delete", entry.id);
      res.status(204).end();
    }),
  );
}

/** `savedHunts` is the workbench's own store, so both write a case's hunts under one lock. */
export function registerHuntLibraryRoutes(app: Express, ctx: RouteContext, savedHunts: SavedHuntStore): void {
  const library = new HuntLibraryStore(join(dirname(ctx.store.casesRoot), "hunt-library"));
  const deps: Deps = { ctx, savedHunts, library };
  registerLibraryRoutes(app, deps);
  registerReviewRoutes(app, deps);
  registerCopyRoute(app, deps);
}
