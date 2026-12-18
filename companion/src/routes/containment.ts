import type { Express, Request, Response } from "express";
import { requestAuthentication } from "../auth/types.js";
import { logActivityWithWarning } from "../analysis/activityLog.js";
import { canonicalHostName } from "../analysis/hostAlias.js";
import { FalsePositiveStore } from "../analysis/falsePositive.js";
import { currentState, STATE_LABEL } from "../analysis/containment.js";
import {
  loadAliasIndexFor,
  loadContainmentSummary,
  type ContainmentLoadSources,
} from "../analysis/containmentLoad.js";
import {
  ContainmentStore,
  ContainmentTransitionError,
  NAME_MAX,
  NOTE_MAX,
  PROOF_KINDS,
  PROOF_REF_MAX,
  SUBJECT_KINDS,
  statesFor,
  type ContainmentProof,
  type ContainmentState,
  type SubjectKind,
} from "../analysis/containmentStore.js";
import { humanIdentityFor } from "./evidenceAttestation.js";
import type { RouteContext } from "./context.js";

/**
 * Containment state per host and per account (#3230).
 *   - POST /cases/:id/containment — record one analyst change (append-only) { kind, name, to, note?, proof? };
 *     answers with the fresh summary.
 * The summary itself is read with the Scope & Clearance ledger (GET /cases/:id/host-scope carries it
 * as `containment`), so the panel adds no case-open read of its own.
 *
 * The analyst's name comes from the authenticated session, never from the body, and a team-mode
 * service token cannot record a change. The Companion never isolates or resets anything: a change is
 * the analyst's record of an action taken elsewhere. Every change lands in the case's Activity Log.
 */
export function registerContainmentRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;
  const containment = new ContainmentStore(store);
  const sources = containmentSources(ctx, containment);

  async function summary(caseId: string) {
    return loadContainmentSummary(sources, caseId, { state: await options.stateStore!.load(caseId) });
  }

  app.post("/cases/:id/containment", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    const analyst = humanIdentityFor(requestAuthentication(req), Boolean(options.teamAuth));
    if (!analyst)
      return res.status(403).json({ error: "recording containment requires a human analyst session" });
    const parsed = parseChange(req.body);
    if ("error" in parsed) return res.status(400).json({ error: parsed.error });
    const caseId = req.params.id;
    try {
      const aliasIndex = await loadAliasIndexFor(sources, caseId);
      const { change } = await containment.append(caseId, { ...parsed, analyst }, (changes) =>
        currentState(changes, parsed.kind, parsed.name, aliasIndex),
      );
      const warning = await logActivityWithWarning(options.activityLogStore, options.onActivity, caseId, {
        category: "triage",
        action: `containment-${change.kind}`,
        detail:
          `${change.kind === "host" ? "Host" : "Account"} ${change.name}: ` +
          `${STATE_LABEL[change.from]} → ${STATE_LABEL[change.to]}` +
          (change.proof ? ` (proof: ${change.proof.kind} ${change.proof.ref})` : "") +
          (change.note ? ` — ${change.note}` : ""),
        targetType: change.kind,
        targetId: change.name,
      });
      const body = await summary(caseId);
      return res.status(200).json({ ...body, change, ...(warning ? { warning } : {}) });
    } catch (err) {
      if (err instanceof ContainmentTransitionError) return res.status(400).json({ error: err.message });
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}

/** The loader's sources from the app options; shared with the Scope & Clearance and cockpit routes. */
export function containmentSources(
  ctx: RouteContext,
  containment: ContainmentStore = new ContainmentStore(ctx.store),
): ContainmentLoadSources {
  const { options, store } = ctx;
  return {
    containment,
    falsePositives: new FalsePositiveStore(store),
    ...(options.assetOverridesStore ? { assetOverrides: options.assetOverridesStore } : {}),
    ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
    ...(options.clockSkewStore ? { clockSkew: options.clockSkewStore } : {}),
    ...(options.hostDuplicateDismissalStore ? { dismissals: options.hostDuplicateDismissalStore } : {}),
  };
}

type ParsedChange = {
  kind: SubjectKind;
  name: string;
  to: ContainmentState;
  note: string;
  proof?: ContainmentProof;
};

const text = (v: unknown, max: number): string => (typeof v === "string" ? v.trim().slice(0, max) : "");

/** Validates the body at the boundary. Exported for the unit tests. */
export function parseChange(body: unknown): ParsedChange | { error: string } {
  const b = (body ?? {}) as Record<string, unknown>;
  const kind = b.kind as SubjectKind;
  if (!SUBJECT_KINDS.includes(kind)) return { error: `kind must be one of ${SUBJECT_KINDS.join(", ")}` };
  const rawName = text(b.name, NAME_MAX + 1);
  if (!rawName) return { error: "name is required" };
  if (rawName.length > NAME_MAX) return { error: `name must be at most ${NAME_MAX} characters` };
  if (/[\r\n\t]/.test(rawName)) return { error: "name must be a single line" };
  const name = kind === "host" ? canonicalHostName(rawName) : rawName;
  if (!name) return { error: "name must contain a host name, not only dots" };
  const to = b.to as ContainmentState;
  if (!statesFor(kind).includes(to)) return { error: `to must be one of ${statesFor(kind).join(", ")}` };
  const note = text(b.note, NOTE_MAX);
  let proof: ContainmentProof | undefined;
  if (b.proof !== undefined && b.proof !== null) {
    const p = b.proof as Record<string, unknown>;
    const pk = p.kind as ContainmentProof["kind"];
    const ref = text(p.ref, PROOF_REF_MAX);
    if (!PROOF_KINDS.includes(pk)) return { error: `proof.kind must be one of ${PROOF_KINDS.join(", ")}` };
    if (ref) proof = { kind: pk, ref };
  }
  if (to === "verified-clean" && !note && !proof) {
    return { error: 'a note or a proof is required to record "verified clean"' };
  }
  return { kind, name, to, note, ...(proof ? { proof } : {}) };
}
