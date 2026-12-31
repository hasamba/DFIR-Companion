// Defender advanced hunting import (#3688, #3713). Deterministic (no AI call).

import { withSignInAttempt } from "./signInAttempt.js";
import { withPersonSignIns, type PersonSignInAttempt } from "./personSignInRows.js";
import { mdePersonSignIns } from "../personSignInRead.js";
import { ahTableOf } from "../mdeHuntingTables.js";
import { addsRecords } from "../cloudRecordGate.js";
import { overCapNote } from "./overCapNote.js";
import { stampLabelAddresses } from "../labelAddressStamp.js";
import {
  cloudRecordNote,
  planCloudRecords,
  recordCloudRecordDebug,
  settleCloudRecords,
} from "./cloudRecordIngest.js";
import {
  parseMdeHunting,
  mdeSignInIdentities,
  MDE_HUNTING_SOURCE,
  type MdeHuntingImportOptions,
} from "../mdeHuntingImport.js";
import { readMdeHuntingRecords, mdeHuntingCsvTimeNote } from "../mdeHuntingRecords.js";
import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import { type InvestigationState, type Severity } from "../stateTypes.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, crossUploadSprayRows, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { recordParsedImport } from "./parsedDebug.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { undatedTimeClause } from "../undatedTime.js";
import { signInCutClause } from "../cloudStreamDisclosure.js";
import { signInPatternRows } from "./signInPatternRows.js";
import { reviewPatternRows } from "./patternRowSupportPass.js";
import { signInEpisodeId } from "./signInAfterFailuresRows.js";

// Import a Microsoft 365 Defender / Defender XDR advanced-hunting export (#2097). Deterministic (no
// AI call): plain rows default Low; DCSync-shaped replication, AD FS DKM reads, Domain Admins
// enumeration and delegated permission grants are graded up by mdeHuntingImport.ts, as are Defender
// detections, offensive tools (#3707) and process creations whose command line the shared command
// tables grade (#3744).
async function importMdeHuntingRows(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    mdehunting?: MdeHuntingImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
  signIns: string, // this attempt's hold on the sign-ins it stores (#4063)
  people: PersonSignInAttempt, // the successful person sign-ins (#4386)
): Promise<InvestigationState> {
  // Sign-in rows (#3688) dedupe against the case's record ledger BEFORE aggregation, so the old and
  // new names of one sign-in table — in one file or two — never put the same sign-in in twice.
  // JSON, NDJSON or the portal's CSV Export (#3714), read once for the ledger and the mappers.
  const read = readMdeHuntingRecords(text);
  const records = read.records;
  const timeNote = mdeHuntingCsvTimeNote(read);
  let positions: ReadonlyMap<number, number> = new Map();
  const plan = await planCloudRecords(ctx, caseId, opts.idPrefix, () => {
    const signIns = mdeSignInIdentities(records);
    positions = signIns.positions;
    return signIns.identities;
  });
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  await people.add(records, (row) => (ahTableOf(row) === "signin" ? mdePersonSignIns(row) : []));
  const parsedRaw = parseMdeHunting(text, {
    ...opts.mdehunting,
    debug: opts.debug,
    records,
    recordGate: plan.gate,
    signInPositions: positions,
    provenance: plan.provenance,
  });
  // User sign-ins feed cross-upload spray and MFA fatigue exactly as Graph sign-ins do (#3713):
  // stored as Entra ("m365") observations, so both sources pair in one store.
  const {
    events: crossRows,
    retentionNote,
    truncated,
  } = await crossUploadSprayRows(
    ctx,
    caseId,
    opts,
    parsedRaw.sprayCandidates,
    { source: MDE_HUNTING_SOURCE, importer: "mdehunting", mappingVersion: "mde-spray-cross-v1" },
    parsedRaw.signInObservations,
    { batch: signIns, shared: addsRecords(plan.gate) ? parsedRaw.sharedSignIns : [] },
  );
  const signIn = await signInPatternRows(ctx, caseId, opts.idPrefix, {
    own: parsedRaw.signInObservations,
    stated: [],
    people: people.evidence(),
  });
  const cutNote = [signInCutClause(signIn.cut, truncated), signIn.dormantNote].filter(Boolean).join("; ");
  const derived = [...crossRows, ...signIn.fatigue, ...signIn.skips, ...signIn.takeover, ...signIn.dormant];
  const parsed = {
    ...parsedRaw,
    events: applySeverityFloor([...parsedRaw.events, ...derived], opts.minSeverity),
  };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length + derived.length, parsed.events.length);
  if (crossRows.length > 0) opts.debug?.fallback("cross_upload_spray", crossRows.length);
  if (signIn.fatigue.length > 0) opts.debug?.fallback("mfa_fatigue", signIn.fatigue.length);
  if (signIn.takeover.length > 0) opts.debug?.fallback("signin_after_failures", signIn.takeover.length);
  if (parsed.events.length === 0 && parsed.iocs.length === 0) {
    await reviewPatternRows(ctx, caseId, parsedRaw); // #4048
    return noteEmptyImport(
      ctx,
      caseId,
      opts,
      "Defender advanced hunting",
      parsed.total,
      [dedupNote, retentionNote, cutNote].filter(Boolean).join("; ") || undefined,
    );
  }

  const delta = deltaSchema.parse({
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) =>
      stampLabelAddresses({
        ...e,
        // A fatigue row keeps its stable id, so a re-emitted episode upserts its one row (#2306).
        id: signInEpisodeId(e) ?? `${opts.idPrefix}e${i + 1}`,
        sources: e.sources?.length ? e.sources : [MDE_HUNTING_SOURCE],
      }),
    ),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Defender advanced hunting import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length + derived.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      (dedupNote ? `, ${dedupNote}` : "") +
      (retentionNote ? `; ${retentionNote}` : "") +
      (cutNote ? `; ${cutNote}` : "") +
      (timeNote ? `; ${timeNote}` : "") +
      (parsedRaw.undatedTimes ? `; ${undatedTimeClause(parsedRaw.undatedTimes)}` : ""),
    summary: "",
  });

  const state = await ctx.withStateLock(caseId, async () => {
    const s = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return s;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, parsed.events, opts.debug);
  await reviewPatternRows(ctx, caseId, parsedRaw);
  return state;
}

export const importMdeHunting = withPersonSignIns<
  Parameters<typeof importMdeHuntingRows>[3],
  InvestigationState
>((ctx, caseId, text, opts, people) =>
  withSignInAttempt<typeof opts, InvestigationState>((c, id, t, o, batch) =>
    importMdeHuntingRows(c, id, t, o, batch, people),
  )(ctx, caseId, text, opts),
);
