import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { SiemParseResult } from "../siemImport.js";
import { FORTIGATE_SOURCE, parseFortigateLogProgress } from "../fortigateImport.js";
import { PANOS_SOURCE, parsePanosLogProgress } from "../panosImport.js";
import type { FirewallImportOptions } from "../firewallVpn.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, noteParsed, abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";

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
  const parsedRaw: SiemParseResult = await vendor.parse(
    text,
    { ...opts.firewall, debug: opts.debug },
    (done, total) => opts.onParseProgress?.(done, total, `reading ${vendor.label} log lines`),
    opts.signal,
  );
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, vendor.label, parsed.total);

  const delta = deltaSchema.parse({
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [vendor.source],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `${vendor.label} import: ${parsed.events.length} event(s) from ${parsed.total} line(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (parsed.groups > parsed.kept ? `, ${parsed.groups - parsed.kept} group(s) over the cap` : ""),
    summary: "",
  });

  return ctx.withStateLock(caseId, async () => {
    abortIfCancelled(opts.signal);
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}
