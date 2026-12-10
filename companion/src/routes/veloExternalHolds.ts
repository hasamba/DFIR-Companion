// Size holds for POST /cases/:id/velociraptor/import-external: the pasted hunt id, flow id and
// "Uploaded Files" link. A bundle hunt's collect pass already held results over the hunt artifact
// size limits; this import read and imported them whatever their size. Each artifact and each uploaded
// report file is now measured first, and one over a limit waits in drop/_held/ for Import anyway or
// Skip, the same way. See analysis/veloSourceHolds.ts.

import type { Severity } from "../analysis/stateTypes.js";
import type { VeloRef } from "../analysis/veloRef.js";
import { loadSourceHolds, type HeldRecord, type HoldSource } from "../analysis/veloSourceHolds.js";
import type { HuntUpload } from "../integrations/velociraptor/velociraptorApi.js";
import type { RouteContext } from "./context.js";
import type { ArtifactHooks } from "./veloExternalImportJob.js";
import { uploadOutcomeFields, type VeloUploadsOutcome } from "./veloUploadFields.js";

type CasePaths = RouteContext["store"];

/** `hooks` plus the size hold, so the import loop leaves a held artifact out. */
export async function sizeHoldHooks(
  store: CasePaths,
  caseId: string,
  source: HoldSource,
  superOnly: boolean,
  hooks: ArtifactHooks = {},
): Promise<ArtifactHooks> {
  const holds = await loadSourceHolds(store, caseId, source, superOnly);
  return {
    ...hooks,
    async hold(artifact, rows) {
      if (await holds.note(artifact, rows)) return undefined;
      return holds.skippedRecords().find((r) => r.name === artifact)?.error ?? "held";
    },
  };
}

/** Where an uploads-only ref's held files go: the hunt, or the flow (its host is not looked up here). */
function uploadSource(ref: VeloRef): HoldSource {
  return ref.kind === "hunt"
    ? { kind: "hunt", huntId: ref.huntId }
    : { kind: "flow", flowId: ref.flowId, clientId: ref.clientId, host: "" };
}

const NO_UPLOADS = "no uploaded report files found for this %s yet (or none matched a supported format)";
const IMPORT_FAILED_WHY =
  "unsupported format, or an AI-dependent format (CSV/log) while AI is off for this case";
const NONE_IMPORTED = `found uploaded file(s) but none could be imported — ${IMPORT_FAILED_WHY}`;
// The held list also carries uploads the analyst already chose to Skip, so neither note says "waiting".
const ALL_HELD =
  "every uploaded file is over the hunt artifact size limit — see the held files list (Import anyway or Skip)";
const SOME_HELD = `some uploads are over the size limit (see the held files list) and the other %n could not be imported — ${IMPORT_FAILED_WHY}`;

/** The note for an uploads import: none when something imported, else why nothing did. */
function uploadsNote(imported: number, held: number, tried: number): string | undefined {
  if (imported) return undefined;
  if (!held) return NONE_IMPORTED;
  return tried ? SOME_HELD.replace("%n", String(tried)) : ALL_HELD;
}

interface UploadsDeps {
  ctx: RouteContext;
  caseId: string;
  ref: VeloRef;
  minSeverity?: Severity;
  read: () => Promise<HuntUpload[]>;
}

/**
 * The uploads-only import (the GUI's "Uploaded Files" tab URL) for a hunt or a flow: read the uploads,
 * hold the ones over the per-PC limit, import the rest. Answers the route's 200 body.
 */
export async function importExternalUploads(d: UploadsDeps): Promise<Record<string, unknown>> {
  const { ctx, caseId, ref } = d;
  const ids =
    ref.kind === "hunt"
      ? { kind: "hunt", huntId: ref.huntId }
      : { kind: "flow", clientId: ref.clientId, flowId: ref.flowId };
  const found = await d.read();
  if (!found.length) {
    const note = NO_UPLOADS.replace("%s", ref.kind);
    return { ...ids, addedEvents: 0, addedIocs: 0, uploadsOnly: true, note };
  }
  const holds = await loadSourceHolds(ctx.store, caseId, uploadSource(ref));
  const uploads = await holds.uploads(found);
  const held: HeldRecord[] = holds.skippedRecords();
  const id = ref.kind === "hunt" ? ref.huntId : ref.flowId;
  const out: VeloUploadsOutcome = uploads.length
    ? await ctx.ingestVeloUploads(caseId, uploads, {
        minSeverity: d.minSeverity,
        label: `velo-${ref.kind}-uploads_${id}`,
      })
    : { addedEvents: 0, addedIocs: 0, imported: [], skipped: [] };
  if (uploads.length) ctx.options.onVeloHunt?.(caseId); // as before: whenever an ingest ran
  const note = uploadsNote(out.imported.length, held.length, uploads.length);
  return {
    ...ids,
    uploadsOnly: true,
    ...uploadOutcomeFields(out),
    ...(held.length ? { heldUploads: held } : {}),
    addedEvents: out.addedEvents,
    addedIocs: out.addedIocs,
    ...(note ? { note } : {}),
  };
}

/** A pasted flow's hold source: its held files carry the flow's host back in (`asset=<host>`). */
export function flowSource(ref: { flowId: string; clientId: string }, hostname: string): HoldSource {
  return { kind: "flow", flowId: ref.flowId, clientId: ref.clientId, host: hostname };
}
