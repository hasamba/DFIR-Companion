import { overCapNote } from "./overCapNote.js";
import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { SiemParseResult } from "../siemImport.js";
import { stampLabelAddresses } from "../labelAddressStamp.js";
import { FORTIGATE_SOURCE, parseFortigateLogProgress } from "../fortigateImport.js";
import { PANOS_SOURCE, parsePanosLogProgress } from "../panosImport.js";
import type { FirewallImportOptions } from "../firewallVpn.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, noteParsed, abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { cloudRecordNote, recordCloudRecordDebug, settleCloudRecords } from "./cloudRecordIngest.js";
import { planLogRecords } from "./logRecordIngest.js";
import { legacyOverlapNote } from "./logOverlapNotice.js";

/**
 * FortiGate and PAN-OS / GlobalProtect firewall and VPN logs (#3237). Deterministic (no AI call):
 * VPN log-ins become logon events, traffic rows network events, threat/IPS rows keep the device's
 * severity. Grading lives in firewallVpn.ts; the merge → tagger → demote order is the shared one.
 */

export type FirewallKind = "fortigate" | "panos";

const VENDOR: Record<
  FirewallKind,
  { label: string; source: string; parse: typeof parseFortigateLogProgress }
> = {
  fortigate: { label: "FortiGate", source: FORTIGATE_SOURCE, parse: parseFortigateLogProgress },
  panos: { label: "PAN-OS", source: PANOS_SOURCE, parse: parsePanosLogProgress },
};

export async function importFirewall(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    kind: FirewallKind;
    label: string;
    idPrefix: string;
    importedAt: string;
    firewall?: FirewallImportOptions;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder;
    onParseProgress?: (done: number, total: number, detail?: string) => void | Promise<void>;
    signal?: AbortSignal;
  },
): Promise<InvestigationState> {
  const vendor = VENDOR[opts.kind];
  // Dedup against the case's record ledger as the lines stream (#3294); settled after the save.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw: SiemParseResult = await vendor.parse(
    text,
    {
      ...opts.firewall,
      debug: opts.debug,
      ...(ledgerPlan.ledger ? { recordLedger: ledgerPlan.ledger } : {}),
    },
    (done, total) => opts.onParseProgress?.(done, total, `reading ${vendor.label} log lines`),
    opts.signal,
  );
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const plan = ledgerPlan.result();
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, vendor.label, parsed.total, dedupNote || undefined);
  const overlapNote = await legacyOverlapNote(ctx, caseId, opts.kind, parsed.events, opts.signal);

  const delta = deltaSchema.parse({
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) =>
      stampLabelAddresses({
        ...e,
        id: `${opts.idPrefix}e${i + 1}`,
        sources: e.sources?.length ? e.sources : [vendor.source],
      }),
    ),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `${vendor.label} import: ${parsed.events.length} event(s) from ${parsed.total} line(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      (dedupNote ? `, ${dedupNote}` : "") +
      (overlapNote ? `; ${overlapNote}` : ""),
    summary: "",
  });

  const state = await ctx.withStateLock(caseId, async () => {
    abortIfCancelled(opts.signal);
    const saved = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return saved;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, parsed.events, opts.debug);
  return state;
}
