import { createHash } from "node:crypto";
import type { Express, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import { TRUSTED_SOURCE_EVENT, TRUSTED_SOURCE_PATH_PREFIX } from "../analysis/custody.js";
import {
  FRIENDLY_ATTRIBUTIONS,
  IOC_ATTRIBUTION_LABELS,
  cleanActor,
  cleanAttributionValue,
  isIocAttributionLabel,
  type IocAttributionLabel,
} from "../analysis/iocAttribution.js";
import { IocAttributionStore } from "../analysis/iocAttributionStore.js";
import { normalizeAddress } from "../analysis/attackerAddressRaise.js";
import { syncTrustedActivity } from "../analysis/trustedActivitySync.js";
import {
  TRUSTED_AUTHOR_PREFIX,
  classifyMark,
  honouredTrustedRows,
  parseTrustedMarks,
} from "../analysis/trustedSourceMarks.js";
import { requestAuthentication } from "../auth/types.js";
import { registerAttackerImpactRoute } from "./attackerImpactRoute.js";
import { actorFrom } from "./collectionGenerations.js";
import type { RouteContext } from "./context.js";
import { runUnfrozenExclusive } from "./importCaseGuard.js";
import { trustedSyncDeps } from "./trustedActivityDeps.js";

const isFriendly = (l: IocAttributionLabel | null | undefined): boolean =>
  !!l && FRIENDLY_ATTRIBUTIONS.has(l);

// The analyst's attribution label on an IOC (#2543 part 1b): attacker / ours / responder / unknown.
// GET lists every label of the case; PUT sets one value's label, or clears it with `label: null`.
// Every change is written to the case activity log with the analyst and the old → new label, like
// the false-positive routes. A label never starts a run. An `ours`/`responder` label on a value the
// trusted-source matcher can read (an IP, an AWS key id or principal ARN) also re-tags that source's
// routine rows `trusted-activity` and writes a custody entry (#2561); synthesis is told which rows are
// trusted. An `attacker` label on an address raises its Low and Medium rows to High, and taking it off
// gives them their own grades back (#4029); attackerImpactRoute.ts counts them beforehand.
// GET /cases/:id/trusted-activity lists the rows whose trusted tag still holds, reading only
// the trusted tags and the rows they name (#3505).
//
// Its own module rather than routes/findings.ts because that file sits at its size ledger.
export function registerIocAttributionRoutes(app: Express, ctx: RouteContext): void {
  const { store, options } = ctx;
  const labels = new IocAttributionStore(store);
  registerAttackerImpactRoute(app, ctx);

  app.get("/cases/:id/ioc-attribution", async (req: Request, res: Response) => {
    try {
      return res.status(200).json(await labels.load(req.params.id));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.put("/cases/:id/ioc-attribution", async (req: Request, res: Response) => {
    const value = cleanAttributionValue(req.body?.value);
    if (!value)
      return res.status(400).json({ error: "value is required (one line, at most 2048 characters)" });
    const raw = req.body?.label;
    if (raw !== null && !isIocAttributionLabel(raw))
      return res
        .status(400)
        .json({ error: `label must be one of ${IOC_ATTRIBUTION_LABELS.join(", ")} (or null to clear)` });
    const who = actorFrom(requestAuthentication(req), Boolean(options.teamAuth));
    const actor = who && who.id !== "local" ? who.displayName : cleanActor(req.body?.actor);
    try {
      const { map, change } = await labels.set(req.params.id, value, raw, actor || "anonymous");
      if (change.before !== change.after) {
        void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
          category: "triage",
          action: change.after ? "set-ioc-attribution" : "clear-ioc-attribution",
          actor,
          detail: `ioc ${value}: ${change.before ?? "unset"} → ${change.after ?? "unset"}`,
          targetType: "ioc",
          targetId: value,
        });
      }
      // A trusted-source transition owes a custody entry. An unchanged save re-checks the chain, so
      // re-saving the same label repairs an entry a failed write left out (Codex code review).
      const before = change.before ?? null;
      const after = change.after ?? null;
      const owed =
        before !== after
          ? isFriendly(before) || isFriendly(after)
            ? before
            : undefined
          : await custodyOwed(req.params.id, value, after);
      if (
        owed !== undefined &&
        !(await recordTrustedMark(req.params.id, value, { before: owed, after }, actor, who?.id))
      )
        return res.status(500).json({
          error:
            "The label was saved, but its custody entry could not be written. Save the same label again to retry.",
          map,
        });
      const applied = await applyToRows(req.params.id, value, actor);
      // The body stays the plain label map; what the save did to the events rides beside it.
      res.setHeader("X-Attacker-Rows", JSON.stringify({ raised: applied.raised, lowered: applied.lowered }));
      if (!applied.ok)
        return res.status(500).json({
          error:
            "The label was saved, but the event grades could not be updated. Set the label again to retry.",
          map,
        });
      return res.status(200).json(map);
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get("/cases/:id/trusted-activity", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    try {
      const none = { rows: {}, count: 0 };
      if (!options.stateStore || !options.tagsStore) return res.status(200).json(none);
      const map = await labels.load(caseId);
      // #3505: every star or tag click re-asks this list. With no friendly mark nothing can be
      // honoured (honouredTrustedRows answers empty on its first check), so nothing else is read.
      if (!parseTrustedMarks(map).friendly.length) return res.status(200).json(none);
      // Only the trusted tags and the forensic rows they name — never the whole case.
      const tags = await options.tagsStore.taggerTagsByAuthorPrefix(caseId, TRUSTED_AUTHOR_PREFIX);
      if (!tags.length) return res.status(200).json(none);
      const ids = [...new Set(tags.map((t) => t.targetId))];
      const rows = (await options.stateStore.forensicRowsById(caseId, ids)).map((r) => r.event);
      // Honour against the marks as they are now: a mark cleared while the rows were read must not
      // come back in a late answer (Codex code review).
      const honoured = honouredTrustedRows(rows, tags, await labels.load(caseId));
      return res.status(200).json({ rows: Object.fromEntries(honoured), count: honoured.size });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  /**
   * Raise or give back the rows the labels now cover (#4029). Runs on EVERY save of an address, changed
   * or not, so saving the same label again finishes what a failed save left. It never starts a synthesis:
   * the conclusions are marked out of date instead. False when the rows could not be brought in line.
   */
  async function applyToRows(caseId: string, value: string, actor: string): Promise<AppliedRows> {
    if (!options.stateStore || !normalizeAddress(value)) return { ...NO_ROWS, ok: true };
    try {
      const done = await ctx.syncAttackerRows(caseId, (id, fn) => runUnfrozenExclusive(ctx, id, fn));
      if (!done) return NO_ROWS; // the labels could not be read back: nothing was changed
      // A row that could not be copied out is still raised: setting the label again finishes it.
      const applied = { ok: !done.kept, raised: done.raised, lowered: done.lowered };
      if (!done.changed) return applied;
      await ctx.markConclusionsOutOfDate(caseId, "an attacker address label changed event grades");
      const parts = [
        done.raised ? `${done.raised} event(s) raised to High` : "",
        done.lowered ? `${done.lowered} event(s) back to their own grade` : "",
        done.demoted.length ? `${done.demoted.length} of them moved to the super-timeline` : "",
        done.refusedInbound ? `${done.refusedInbound} refused inbound connection(s) left as they were` : "",
      ].filter(Boolean);
      void logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: "triage",
        action: "attacker-address-grades",
        actor,
        detail: `attacker address ${value}: ${parts.join(", ") || "event notes updated"}`,
        targetType: "ioc",
        targetId: value,
      });
      if (options.onStateChanged) options.onStateChanged(caseId);
      else options.onState?.(await options.stateStore.load(caseId));
      return applied;
    } catch (err) {
      ctx.serverLogger.error(
        `[ioc-attribution] case=${caseId} label on ${value} saved, but the event grades were not updated: ${(err as Error).message}`,
      );
      return NO_ROWS;
    }
  }

  /**
   * For an unchanged save: the label custody last recorded for this value, when it differs from the
   * current one (a write that failed earlier), or undefined when nothing is owed.
   */
  async function custodyOwed(
    caseId: string,
    value: string,
    current: IocAttributionLabel | null,
  ): Promise<IocAttributionLabel | null | undefined> {
    if (!options.custodyStore) return undefined;
    const path = `${TRUSTED_SOURCE_PATH_PREFIX}${value}`;
    const last = (await options.custodyStore.load(caseId)).filter((r) => r.artifactPath === path).at(-1);
    const recorded = (last?.trustedSource?.after ?? null) as IocAttributionLabel | null;
    if (last ? recorded === current : !isFriendly(current)) return undefined;
    return recorded;
  }

  /** Re-tag the case, then pin the mark in custody. False when the custody entry could not be written. */
  async function recordTrustedMark(
    caseId: string,
    value: string,
    change: { before: IocAttributionLabel | null; after: IocAttributionLabel | null },
    actor: string,
    actorId: string | undefined,
  ): Promise<boolean> {
    const deps = trustedSyncDeps(options, store, (m) => ctx.serverLogger.info(m));
    const { tagged } = deps ? await syncTrustedActivity(deps, caseId) : { tagged: 0 };
    if (!options.custodyStore) return true;
    const readable = classifyMark(value, change.after ?? change.before ?? "ours");
    const trustedSource = { value, before: change.before, after: change.after, rowsTagged: tagged };
    const at = new Date().toISOString();
    try {
      await options.custodyStore.record(caseId, {
        artifactPath: `${TRUSTED_SOURCE_PATH_PREFIX}${value}`,
        sha256: createHash("sha256")
          .update(JSON.stringify({ ...trustedSource, by: actor, at }))
          .digest("hex"),
        caseId,
        event: TRUSTED_SOURCE_EVENT,
        collectedBy: actor || "anonymous",
        ...(actorId ? { actorId } : {}),
        collectedAt: at,
        source: readable ? `${readable.kind} ${value}` : `${value} (not a source the matcher reads)`,
        trigger: `trusted-source mark ${change.before ?? "unset"} → ${change.after ?? "unset"}; ${tagged} forensic row(s) tagged trusted-activity`,
        trustedSource,
      });
      return true;
    } catch (err) {
      ctx.serverLogger.error(
        `[ioc-attribution] case=${caseId} trusted mark on ${value} set, but its custody entry failed: ${(err as Error).message}`,
      );
      return false;
    }
  }
} /** What a label save did to the forensic rows. */
interface AppliedRows {
  ok: boolean;
  raised: number;
  lowered: number;
}
const NO_ROWS: AppliedRows = { ok: false, raised: 0, lowered: 0 };
