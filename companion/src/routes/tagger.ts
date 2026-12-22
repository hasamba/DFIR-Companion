import type { Express, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import {
  createFieldCoverage,
  createTaggerAccumulator,
  feedTaggerScope,
  fieldCoverageHint,
} from "../analysis/tagger.js";
import { compileText, TaggerRulesConflictError } from "../analysis/taggerStore.js";
import {
  regexTimeoutLines,
  regexTimeoutSummary,
  runAndApplyTagger,
  readTaggerSettings,
  TAGGER_AUTHOR_PREFIX,
} from "../analysis/taggerRun.js";
import { sendPipelineError } from "./presidioApproval.js";
import type { RouteContext } from "./context.js";
import { lockedWriteStatus, runUnfrozenExclusive } from "./importCaseGuard.js";
import { syncTrustedActivity } from "../analysis/trustedActivitySync.js";
import { trustedSyncDeps } from "./trustedActivityDeps.js";
import { resyncAttackerRows } from "./attackerRows.js";
import { liftRaises, relayRaises } from "../analysis/attackerAddressRaise.js";
import { hashManifestValue } from "../analysis/analysisRunHash.js";
import { investigationOutput } from "../analysis/analysisRunSnapshot.js";

/**
 * Tagger domain: the content-based event tagger (Timesketch tagger analyzer, ported). Rules live in
 * a YAML file; matching events get tags (always), and — on the forensic timeline — raised severity /
 * unioned MITRE, per analysis/tagger.ts. Manual runs and rule editing live here; the automatic
 * post-import run lives in the pipeline.
 *
 *   - GET    /tagger/rules               — the active ruleset (raw YAML + a parsed summary + its source).
 *   - PUT    /tagger/rules               — validate + persist edited rule YAML (400 on an invalid ruleset).
 *   - POST   /tagger/rules/add           — merge one reviewed rule (single-entry YAML) into the ruleset.
 *   - DELETE /tagger/rules/:ruleId       — remove one rule by id (any rule; 404 if absent).
 *   - POST   /tagger/rules/reset         — restore the shipped default ruleset (discard customizations).
 *   - POST   /cases/:id/tagger/run       — run the ruleset over the case; report per-rule match counts.
 *   - POST   /cases/:id/tagger/clear     — remove every tagger-authored tag (reversible; analyst tags kept).
 *   - POST   /cases/:id/tagger/suggest-rule — AI: draft one rule from a plain-English description (ephemeral).
 *   - POST   /cases/:id/tagger/preview   — dry-run a candidate rule; report its match count (no writes).
 */
export function registerTaggerRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;
  const logLine = (msg: string): void => ctx.serverLogger.info(msg);

  // The active ruleset: raw YAML for the editor + a compact per-rule summary + where it came from
  // (env override / user file / bundled default).
  app.get("/tagger/rules", async (_req: Request, res: Response) => {
    if (!options.taggerStore) return res.status(501).json({ error: "tagger not configured" });
    try {
      const active = await options.taggerStore.readActive();
      let ruleSummary: Array<{
        id: string;
        description?: string;
        tags: string[];
        mitre: string[];
        severity?: string;
        view?: string;
      }> = [];
      let error: string | undefined;
      try {
        const compiled = await options.taggerStore.load();
        ruleSummary = compiled.rules.map((r) => ({
          id: r.id,
          description: r.description,
          tags: r.tags,
          mitre: r.mitre,
          severity: r.severity,
          view: r.view,
        }));
      } catch (err) {
        error = (err as Error).message; // a hand-edited file can be invalid; report it, still return the text
      }
      return res.status(200).json({
        text: active.text,
        source: active.source,
        // The editor sends this back on save; a mismatch means somebody else edited the rules in
        // the meantime and the submission is refused instead of overwriting them.
        revision: active.revision,
        ruleCount: ruleSummary.length,
        rules: ruleSummary,
        error,
      });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Validate + persist edited rule YAML. An invalid ruleset is rejected (400) BEFORE the file is
  // written, so a bad edit never clobbers a working ruleset. A `revision` from GET /tagger/rules is
  // refused with 409 when the file has changed since — a whole-document save would otherwise delete
  // a rule somebody added while this editor was open. 409 and 400 are deliberately different: one
  // says "reload, you are out of date", the other "your YAML is wrong".
  app.put("/tagger/rules", async (req: Request, res: Response) => {
    if (!options.taggerStore) return res.status(501).json({ error: "tagger not configured" });
    // #3841: a missing or non-string `text` is a malformed client, not "clear the ruleset" — refuse
    // it before the store, or it saves "" and wipes every rule. An explicit `{ text: "" }` still saves.
    if (typeof req.body?.text !== "string")
      return res.status(400).json({ error: "body must be { text: string, revision?: string }" });
    const text: string = req.body.text;
    const revision = typeof req.body?.revision === "string" ? req.body.revision : undefined;
    try {
      const compiled = await options.taggerStore.save(text, revision);
      logLine(`[tagger] rules updated — ${compiled.rules.length} rule(s)`);
      return res.status(200).json({ ruleCount: compiled.rules.length, revision: compiled.revision });
    } catch (err) {
      if (err instanceof TaggerRulesConflictError) {
        logLine("[tagger] rules save refused — the editor was out of date");
        return res.status(409).json({ error: err.message, revision: err.currentRevision });
      }
      return res.status(400).json({ error: (err as Error).message });
    }
  });

  // Run the ruleset over the case and apply the results. Scope (both | forensic | super) comes from
  // settings. Serializes the forensic-timeline write on the per-case state mutex so a concurrent
  // import/synthesis can't clobber it. Reports per-rule match counts for the dashboard.
  app.post("/cases/:id/tagger/run", async (req: Request, res: Response) => {
    if (!options.taggerStore || !options.tagsStore || !options.stateStore) {
      return res.status(501).json({ error: "tagger not configured" });
    }
    const caseId = req.params.id;
    const { scope } = readTaggerSettings();
    try {
      const startedAt = new Date().toISOString();
      // ONE read (#3590): the rules that grade, their hash and their rule-pack label (#2349) cannot
      // come from different sets. Throws on an invalid ruleset → 400 below; a label that cannot be
      // worked out is left off the run record.
      const snap = await options.taggerStore.snapshot();
      const ruleset = snap.ruleset;
      if (!ruleset.rules.length)
        return res.status(200).json({ scope, totalMatched: 0, tagsWritten: 0, mutatedCount: 0, perRule: [] });

      // #3349: a case closed while the run waited for the lock is refused (423), not re-tagged.
      const summary = await runUnfrozenExclusive(ctx, caseId, async () => {
        const stored = await options.stateStore!.load(caseId);
        const own = liftRaises(stored.forensicTimeline); // #4029: rules read the rows' own grades
        const state = { ...stored, forensicTimeline: own.events };
        // The super side streams in one batch at a time (#1444) — never the whole array.
        const acc = createTaggerAccumulator(ruleset);
        await feedTaggerScope(
          acc,
          scope,
          state.forensicTimeline,
          options.superTimelineStore ? options.superTimelineStore.eventBatches(caseId) : null,
        );
        const applied = await runAndApplyTagger({
          caseId,
          result: acc.finish(),
          ruleset,
          forensicTimeline: state.forensicTimeline,
          tagsStore: options.tagsStore!,
          mutateForensic: scope !== "super",
        });
        if (applied.mutatedCount > 0) {
          await options.stateStore!.save({
            ...state,
            forensicTimeline: relayRaises(applied.forensicTimeline, own.marks),
            updatedAt: new Date().toISOString(),
          });
        }
        return applied;
      });

      options.onTags?.(caseId);
      if (summary.mutatedCount > 0) await resyncAttackerRows(ctx, caseId);
      if (summary.mutatedCount > 0) options.onState?.(await options.stateStore.load(caseId));
      if (options.analysisRunStore) {
        const state = await options.stateStore.load(caseId);
        await options.analysisRunStore.record(caseId, {
          kind: "deterministic",
          startedAt,
          finishedAt: new Date().toISOString(),
          versions: {
            schema: "tagger/v1",
            rules: hashManifestValue(snap.text),
          },
          input: {
            artifacts: [],
            eventIds: state.forensicTimeline.map((event) => event.id),
            entityIds: [],
          },
          configuration: {
            // Which rules graded the case — bundled, a rule pack, an edited copy (#2349).
            parameters: {
              analyzer: "tagger",
              mode: "manual",
              ...(snap.label !== undefined ? { rulePack: snap.label } : {}),
            },
            filteringPolicy: { scope },
          },
          output: investigationOutput(state),
        });
      }
      void logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: "triage",
        action: "tagger-run",
        actor: "tagger",
        detail: `tagged ${summary.result.totalMatched} event(s), ${summary.tagsWritten} tag(s), ${summary.mutatedCount} severity/MITRE update(s)${regexTimeoutSummary(summary.result)}`,
      });
      await retagTrusted(caseId); // a run can raise a trusted row out of eligibility (#2561)
      return res.status(200).json({
        scope,
        totalMatched: summary.result.totalMatched,
        tagsWritten: summary.tagsWritten,
        mutatedCount: summary.mutatedCount,
        perRule: summary.result.perRule.map((r) => ({
          id: r.id,
          description: r.description,
          matched: r.matched,
          view: r.view,
          ...(r.timedOut ? { timedOut: r.timedOut } : {}),
        })),
      });
    } catch (err) {
      return res.status(lockedWriteStatus(err, 400)).json({ error: (err as Error).message });
    }
  });

  // Remove every tagger-authored tag (author prefixed "tagger:"), leaving analyst tags untouched.
  app.post("/cases/:id/tagger/clear", async (req: Request, res: Response) => {
    if (!options.tagsStore) return res.status(501).json({ error: "tags not configured" });
    const caseId = req.params.id;
    try {
      const removed = await options.tagsStore.removeByAuthorPrefix(caseId, TAGGER_AUTHOR_PREFIX);
      if (removed) options.onTags?.(caseId);
      // The trusted-activity tags are `tagger:`-authored too, but they follow the analyst's marks,
      // not the rule set: put back the ones the marks still decide (#2561).
      await retagTrusted(caseId);
      // A clear with nothing to remove is a no-op: no "removed 0" audit line (#3909).
      if (removed > 0) {
        void logActivity(options.activityLogStore, options.onActivity, caseId, {
          category: "triage",
          action: "tagger-cleared",
          actor: "tagger",
          detail: `removed ${removed} tagger tag(s)`,
        });
      }
      return res.status(200).json({ removed });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Suggest ONE tagger rule from a plain-English description (PR #112 follow-up). AI-gated. Returns
  // a candidate for review — nothing is persisted here. Body: { description }.
  app.post("/cases/:id/tagger/suggest-rule", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for tagger rule suggestion" });
    const description = typeof req.body?.description === "string" ? req.body.description.trim() : "";
    if (!description) return res.status(400).json({ error: "description is required" });
    try {
      const outcome = await options.pipeline.suggestTaggerRule(req.params.id, description);
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "tagger-suggest-rule",
        detail: `suggested rule from: "${description.slice(0, 120)}" — ${outcome.kind}`,
      });
      return res.status(200).json(outcome);
    } catch (err) {
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Dry-run a candidate rule over the case's scoped events and report how many it would match PLUS a
  // capped sample of the matching events (so the analyst can see WHAT it covers, not just a count).
  // No AI, no tags written, no state mutated. Body: { ruleYaml } (a single-entry rule map). 400 on invalid.
  app.post("/cases/:id/tagger/preview", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "tagger not configured" });
    const ruleYaml = typeof req.body?.ruleYaml === "string" ? req.body.ruleYaml : "";
    const { scope } = readTaggerSettings();
    try {
      const ruleset = compileText(ruleYaml); // throws on invalid → 400 below
      const state = await options.stateStore.load(req.params.id);
      // A capped, trimmed view of the matching events for the dashboard preview list — the
      // accumulator keeps the first N matches as it streams (#1444), so nothing else is held.
      const PREVIEW_SAMPLE_CAP = 100;
      const acc = createTaggerAccumulator(ruleset, PREVIEW_SAMPLE_CAP);
      // Field fill counts ride the same pass, so a 0-match preview can say WHY (#12).
      const coverage = createFieldCoverage(ruleset);
      const both: typeof acc = {
        ...acc,
        add(events) {
          acc.add(events);
          coverage.add(events);
        },
      };
      await feedTaggerScope(
        both,
        scope,
        liftRaises(state.forensicTimeline).events,
        options.superTimelineStore ? options.superTimelineStore.eventBatches(req.params.id) : null,
      );
      const result = acc.finish();
      const sample = acc.sample().map((e) => ({
        id: e.id,
        timestamp: e.timestamp,
        asset: e.asset ?? "",
        description: e.description.slice(0, 200),
      }));
      // A regex that ran out of time is stated per rule (#3903): those events were not graded by it.
      const slow = result.perRule.filter((r) => r.timedOut);
      const timedOut = slow.length
        ? {
            timedOut: slow.reduce((n, r) => n + (r.timedOut ?? 0), 0),
            timedOutNote: regexTimeoutLines(result).join("; "),
          }
        : {};
      if (result.totalMatched > 0)
        return res.status(200).json({ matched: result.totalMatched, scope, sample, ...timedOut });
      const fieldCoverage = coverage.counts();
      const scanned = coverage.scanned();
      const hint = fieldCoverageHint(fieldCoverage, scanned);
      return res.status(200).json({ matched: 0, scope, sample, fieldCoverage, scanned, hint, ...timedOut });
    } catch (err) {
      return res.status(400).json({ error: (err as Error).message });
    }
  });

  // Merge one reviewed rule into the ruleset. No AI. Body: { ruleYaml } (single-entry map). 400 on
  // invalid; the store de-collides the id and validates before persisting.
  app.post("/tagger/rules/add", async (req: Request, res: Response) => {
    if (!options.taggerStore) return res.status(501).json({ error: "tagger not configured" });
    const ruleYaml = typeof req.body?.ruleYaml === "string" ? req.body.ruleYaml : "";
    try {
      const { id, ruleCount } = await options.taggerStore.addRuleYaml(ruleYaml);
      logLine(`[tagger] rule added: ${id} — ${ruleCount} rule(s)`);
      return res.status(200).json({ id, ruleCount });
    } catch (err) {
      return res.status(400).json({ error: (err as Error).message });
    }
  });

  // Remove one rule by id (any rule, default or added). 404 when the id isn't present.
  app.delete("/tagger/rules/:ruleId", async (req: Request, res: Response) => {
    if (!options.taggerStore) return res.status(501).json({ error: "tagger not configured" });
    try {
      const { removed, ruleCount } = await options.taggerStore.removeRule(req.params.ruleId);
      if (!removed) return res.status(404).json({ error: `rule "${req.params.ruleId}" not found` });
      logLine(`[tagger] rule removed: ${req.params.ruleId} — ${ruleCount} rule(s)`);
      return res.status(200).json({ ruleCount });
    } catch (err) {
      return res.status(400).json({ error: (err as Error).message });
    }
  });

  // Reset the ruleset to the shipped default (discards all customizations).
  app.post("/tagger/rules/reset", async (_req: Request, res: Response) => {
    if (!options.taggerStore) return res.status(501).json({ error: "tagger not configured" });
    try {
      const { ruleCount } = await options.taggerStore.resetToDefault();
      logLine(`[tagger] rules reset to default — ${ruleCount} rule(s)`);
      return res.status(200).json({ ruleCount });
    } catch (err) {
      return res.status(400).json({ error: (err as Error).message });
    }
  });

  async function retagTrusted(caseId: string): Promise<void> {
    const deps = trustedSyncDeps(options, ctx.store, (m) => ctx.serverLogger.info(m));
    if (deps) await syncTrustedActivity(deps, caseId);
  }
}
