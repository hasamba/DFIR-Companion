// Re-grade an imported case with the current Sigma rules (#2206).
//
//   GET  /cases/:id/sigma/regrade — the preview: what a re-grade would change. Writes nothing.
//        With ?release=<preview token> (#2209) it measures the STAGED, not-yet-installed release
//        instead: the same read-only preview, graded with that release's snapshot.
//   POST /cases/:id/sigma/regrade — the apply: re-grades the stored rows and reports the counts.
//
// The apply holds the case's import section (no import runs beside it) and takes the state lock
// one step at a time, never nested: (1) the super-timeline copies are rewritten by id, (2) changed
// rows are merged through the same-id merge a re-import uses (pipeline.mergeSigmaRegrade), (3) the
// fields the merge unions are replaced, (4) the forensic gate's demote removes rows now below it.
// It never promotes: no `promotedAt`, no promoted marker. It starts no synthesis (#1599) — it marks
// the conclusions out of date, as a manual promotion does. The content tagger does not re-run.
// A step that throws puts both timelines back before the section is released: the forensic rows
// from the import journal (the checkpoint Undo would build), the super copies from the plan.
//
// POST is refused in the public demo (demoModeReadOnlyGate), for a missing case
// (caseWriteExistsGate) and, below, for a closed or archived case (423). #2227: it is single-flight
// per case (a second POST while one runs or waits answers 409) and its section is sized for the
// memory guard from the stored import files it re-reads (a refusal answers 503). The GET preview
// stays on the heavy-read gate (composition/heavyReadGate.ts) and, #2366, is sized for the same
// memory guard the same way — without the import section, since it writes nothing. Its refusal
// answers 503 too, without the server-busy marker, so the dashboard shows it instead of retrying.

import { resyncAttackerRows } from "./attackerRows.js";
import type { Express, Request, Response } from "express";
import type { RouteContext } from "./context.js";
import { logActivity } from "../analysis/activityLog.js";
import { resolveForensicMinSeverity } from "../analysis/forensicGate.js";
import { rewriteRows } from "../analysis/forensicRowRewrite.js";
import { sigmaImportNote, sigmaSetLabel, type SigmaGradingSnapshot } from "../analysis/sigmaImportGrade.js";
import {
  finalizeRegradedRow,
  sigmaMatchedRow,
  regradeMergeRow,
  type RegradePlan,
  type RegradeRow,
} from "../analysis/sigmaRegrade.js";
import { sigmaRuleMitreIndex } from "../analysis/sigmaRegradeSources.js";
import { SigmaStoreError } from "../analysis/sigmaRuleStore.js";
import { ImportMemoryRefusedError } from "../analysis/importMemoryGuard.js";
import { CaseKeyedSet } from "../storage/caseKeyedState.js";
import type { SuperRowsUndo } from "../analysis/importUndo.js";
import type { ImportBaseline } from "../analysis/importBaseline.js";
import { restoreImportBaseline } from "../analysis/importUndoRows.js";
import { frozenCaseRefusal } from "./importCaseGuard.js";
import { beginImportSection, type ImportSection } from "./importSection.js";
import { loadRegradePlan, regradeNotes, storedImportBytes } from "./sigmaRegradePlan.js";

/** The case was closed or archived while the re-grade waited (#2437); answered 423. */
class FrozenCaseError extends Error {}

type Prepared = { plan: RegradePlan; snapshot: SigmaGradingSnapshot };

const REGRADE_RUNNING = "a Sigma re-grade of this case is already running — wait for it to finish";
const REGRADE_REFUSAL_WORDING = {
  saved: "The case's imports are unchanged",
  retry: "run the re-grade again",
};
const PREVIEW_REFUSAL_WORDING = { ...REGRADE_REFUSAL_WORDING, retry: "preview the re-grade again" };

export function registerSigmaRegradeRoutes(app: Express, ctx: RouteContext): void {
  const { options, store: cases } = ctx;
  // Cases with a re-grade apply held or queued (#2227): parallel POSTs must not stack whole-corpus
  // passes ahead of the case's imports. Per app and per case incarnation (#1866).
  const running = new CaseKeyedSet(() => cases.casesRoot);

  async function prepare(caseId: string, snapshot: SigmaGradingSnapshot): Promise<Prepared> {
    const gate = resolveForensicMinSeverity(
      options.forensicGateControlStore
        ? (await options.forensicGateControlStore.load(caseId)).minSeverity
        : undefined,
      process.env.DFIR_FORENSIC_MIN_SEVERITY,
    );
    const plan = await loadRegradePlan(
      {
        stateStore: options.stateStore!,
        superTimelineStore: options.superTimelineStore,
        importsDir: cases.importsDir(caseId),
        snapshot,
        gate,
        ruleMitre: sigmaRuleMitreIndex(snapshot.ruleSet, options.sigmaRuleStore?.lookupRuleSet()),
      },
      caseId,
    );
    return { plan, snapshot };
  }

  const summary = ({ plan, snapshot }: Prepared, staged = false) => ({
    enabled: true,
    ...(staged ? { staged: true } : {}),
    release: snapshot.ruleSet.release,
    // #2499: "SigmaHQ r… + Suzaku …" — what the dashboard names as the rules used.
    rules: sigmaSetLabel(snapshot.ruleSet),
    token: snapshot.token,
    current: plan.files.length > 0 && plan.files.every((f) => f.status === "current"),
    counts: plan.counts,
    files: plan.files,
    notes: regradeNotes(plan),
  });

  const unavailable = (res: Response): boolean => {
    if (options.pipeline && options.stateStore) return false;
    res.status(501).json({ error: "re-grading needs the analysis pipeline and the state store" });
    return true;
  };

  app.get("/cases/:id/sigma/regrade", async (req: Request, res: Response) => {
    if (unavailable(res)) return;
    const caseId = req.params.id;
    try {
      if (!(await cases.caseExists(caseId)))
        return res.status(404).json({ error: `case ${caseId} not found` });
      const release = stagedToken(req.query.release);
      if (release !== undefined && !options.sigmaRuleStore)
        return res.status(501).json({ error: "Sigma rules are not configured on this server" });
      const active = options.pipeline!.sigmaSnapshot();
      if (!active) return res.json({ enabled: false, notes: ["Sigma grading is switched off."] });
      // #2209: the staged release, filtered the way it would be once installed. Read-only.
      const snapshot =
        release === undefined ? active : await options.sigmaRuleStore!.pendingSnapshot(release);
      // #2366: the preview re-reads every stored file like the apply, so the guard sizes it the same way.
      const releaseAdmission = await ctx.importLock.admitWithoutSection(caseId, {
        incomingBytes: await storedImportBytes(cases.importsDir(caseId)),
        uncapped: true,
        wording: PREVIEW_REFUSAL_WORDING,
      });
      try {
        return res.json(summary(await prepare(caseId, snapshot), release !== undefined));
      } finally {
        releaseAdmission();
      }
    } catch (err) {
      const status =
        err instanceof SigmaStoreError ? err.status : err instanceof ImportMemoryRefusedError ? 503 : 500;
      return res.status(status).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/sigma/regrade", async (req: Request, res: Response) => {
    if (unavailable(res)) return;
    const caseId = req.params.id; // a frozen case is refused by the central gate (#2437)
    const snapshot = options.pipeline!.sigmaSnapshot();
    if (!snapshot)
      return res.status(409).json({ error: "Sigma grading is switched off — switch it on to re-grade" });
    if (running.has(caseId)) return res.status(409).json({ error: REGRADE_RUNNING });
    running.add(caseId);
    let section: ImportSection | undefined;
    let jobId: string | undefined;
    try {
      // #2425: a job — in the Jobs panel, "busy", in the case's one-job slot, so it never rewrites
      // rows under a running synthesis. Neither cancellable nor exclusive. LOCK ORDER
      // (analysis/importLock.ts): the job slot first, then the import section, never the reverse.
      const job = options.jobManager?.register({
        caseId,
        kind: "sigma-regrade",
        label: regradeLabel(snapshot),
      });
      jobId = job?.jobId;
      await job?.ready;
      // #2437: the case may have been closed while this queued (closing cancels the synthesis it
      // waited on). Checked again after each wait, so a frozen case is never rewritten.
      await refuseIfFrozen(caseId);
      section = await beginImportSection(ctx.importLock, caseId, options.stateStore, {
        incomingBytes: await storedImportBytes(cases.importsDir(caseId)),
        uncapped: true, // the re-parse reads every stored file with no DFIR_MAX_EVENTS cap
        wording: REGRADE_REFUSAL_WORDING,
      });
      await refuseIfFrozen(caseId);
      const { changed, body } = await applyHeld(caseId, snapshot, section);
      section.release();
      section = undefined;
      if (jobId) await options.jobManager?.finish(jobId);
      // AFTER the job ends (#2425): the mark skips its "idle" push while the case is busy, and this
      // run's own job would count. #1599: the re-grade starts no run of its own.
      if (changed) await ctx.markConclusionsOutOfDate(caseId, "Sigma re-grade");
      return res.json(body);
    } catch (err) {
      section?.release();
      section = undefined;
      const frozen = err instanceof FrozenCaseError;
      const code = frozen ? "case_frozen" : "sigma_regrade_failed";
      if (jobId) await options.jobManager?.fail(jobId, err, { code, retryable: false });
      const status = frozen ? 423 : err instanceof ImportMemoryRefusedError ? 503 : 500;
      return res.status(status).json({ error: (err as Error).message });
    } finally {
      section?.release();
      running.delete(caseId);
    }
  });

  async function refuseIfFrozen(caseId: string): Promise<void> {
    const refusal = await frozenCaseRefusal(cases, caseId, "re-grading its evidence");
    if (refusal) throw new FrozenCaseError(refusal);
  }

  /** The apply, with the case's job slot and import section held: plan, write, checkpoint, activity. */
  async function applyHeld(caseId: string, snapshot: SigmaGradingSnapshot, section: ImportSection) {
    const prepared = await prepare(caseId, snapshot);
    const work = prepared.plan.rows.filter((r) => r.kind !== "unchanged");
    const applied = work.length ? await applyRegrade(caseId, prepared, work, section.baseline) : undefined;
    const demoted = applied?.demoted ?? 0;
    const changed = work.some((r) => r.kind === "changed");
    // #2220: the checkpoint carries the super copies, so Undo puts both timelines back.
    if (changed && section.baseline)
      await ctx.pushImportCheckpoint(
        caseId,
        section.baseline,
        regradeLabel(snapshot),
        undefined,
        applied?.superRows,
      );
    const c = prepared.plan.counts;
    void logActivity(options.activityLogStore, options.onActivity, caseId, {
      category: "triage",
      action: "sigma-regrade",
      detail: `Sigma re-grade with ${sigmaSetLabel(snapshot.ruleSet)}: ${c.raised} raised, ${c.lowered} lowered, ${c.unchanged} unchanged, ${demoted} left the forensic timeline`,
    });
    // `changed` tells the caller to mark the conclusions out of date once its job has ended.
    return { changed, body: { ...summary(prepared), applied: true, demoted } };
  }

  /**
   * The write: super copies, merge, cleanup, demote. Returns how many rows the demote removed and,
   * when super rows were rewritten, their before and after copies for the undo checkpoint (#2220).
   * When a step throws, both timelines are put back to `baseline` and the error is rethrown.
   */
  async function applyRegrade(
    caseId: string,
    prepared: Prepared,
    work: RegradeRow[],
    baseline: ImportBaseline | null,
  ): Promise<{ demoted: number; superRows?: SuperRowsUndo }> {
    const rehomed = work.flatMap((r) => (r.super ? [r.super] : []));
    let superRows: SuperRowsUndo | undefined;
    try {
      if (rehomed.length && options.superTimelineStore) {
        // Set first: a partial super write is rolled back as well.
        superRows = { restore: rehomed.map((s) => s.before), reapply: rehomed.map((s) => s.after) };
        await options.superTimelineStore.rehome(caseId, superRows.reapply);
        options.onSuperTimeline?.(caseId);
      }
      const demoted = await writeForensic(caseId, prepared, work);
      return { demoted, ...(superRows ? { superRows } : {}) };
    } catch (err) {
      await rollBack(caseId, baseline, superRows);
      throw err;
    }
  }

  /** The forensic half of the write: merge, cleanup, demote. Returns how many rows left. */
  async function writeForensic(caseId: string, { plan, snapshot }: Prepared, work: RegradeRow[]) {
    const stateStore = options.stateStore!;
    const merged = work.filter((r) => r.kind === "changed" && (r.forensic || r.entersForensic));
    const c = plan.counts;
    await options.pipeline!.mergeSigmaRegrade(caseId, merged.map(regradeMergeRow), {
      label: regradeLabel(snapshot),
      at: new Date().toISOString(),
      note:
        `Sigma re-grade: ${c.raised} row(s) raised, ${c.lowered} lowered, ${c.unchanged} unchanged` +
        sigmaImportNote(
          snapshot,
          plan.rows.filter((r) => sigmaMatchedRow((r.forensic ?? r.super)!.after)).length,
        ),
    });
    const planned = new Map(work.map((r) => [r.id, r]));
    await ctx.runStateExclusive(caseId, async () => {
      const rows = await stateStore.forensicRowsById(caseId, [...planned.keys()]);
      await rewriteRows(stateStore, caseId, rows, (e) => {
        const r = planned.get(e.id);
        if (!r) return e;
        const lifted = !r.forensic && r.super ? r.super.before : undefined;
        return finalizeRegradedRow(e, (r.forensic ?? r.super)!.after, lifted);
      });
    });
    const demoted = await ctx.demoteForensic(caseId);
    options.onStateChanged?.(caseId);
    return demoted.length;
  }

  /**
   * Undo a failed apply in place (#2206): the forensic timeline from the armed import journal, then
   * the super copies the plan read. Each half runs even when the other fails; a half that cannot be
   * put back is logged, never hidden. The caller still answers with the original error.
   */
  async function rollBack(caseId: string, baseline: ImportBaseline | null, superRows?: SuperRowsUndo) {
    const fail = (what: string, why: string) =>
      ctx.serverLogger.error(`[sigma-regrade] case=${caseId} apply failed and ${what} (${why})`);
    try {
      const restored =
        baseline &&
        (await ctx.runStateExclusive(caseId, () => restoreImportBaseline(options.stateStore!, baseline)));
      if (!restored) fail("the forensic timeline could not be put back", "no import journal");
      else await resyncAttackerRows(ctx, caseId); // #4029: a label may have changed since the journal
    } catch (err) {
      fail("the forensic timeline could not be put back", (err as Error).message);
    }
    options.onStateChanged?.(caseId);
    if (!superRows || !options.superTimelineStore) return;
    try {
      await options.superTimelineStore.rehome(caseId, superRows.restore);
    } catch (err) {
      fail("the super-timeline rows could not be put back", (err as Error).message);
    }
    options.onSuperTimeline?.(caseId);
  }
}

/** The `release` query value: a preview token, or undefined when absent. Only ever a lookup key. */
function stagedToken(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  return typeof raw === "string" ? raw.slice(0, 200) : "";
}

function regradeLabel(snapshot: SigmaGradingSnapshot): string {
  return `Sigma re-grade (${sigmaSetLabel(snapshot.ruleSet)})`;
}
