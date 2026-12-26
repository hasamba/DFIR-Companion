import { readFile } from "node:fs/promises";
import { parseSiemUpload } from "../elasticLinuxImport.js";
import { parseSiemJsonLinesFile } from "../siemJsonLinesFile.js";
import { parseEvtxXmlFile } from "../evtxXmlFile.js";
import { decodeImportedText } from "../../ingest/decodeText.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportContext } from "./importContext.js";
import { importHayabusaFile } from "./hayabusaIngest.js";
import { importAzureDnsFile } from "./azureDnsImports.js";
import { importAzureTrafficFile } from "./azureTrafficImports.js";
import { commitEvtxXmlParsed, commitSiemParsed, evtxXmlParseProgress } from "./platformImports.js";

/**
 * The two Windows-log importers that measured a memory peak following the FILE (#2814), read from the
 * stored evidence file in parts (#2823): a SIEM / EDR JSON Lines export and a Windows Event XML
 * export. Each parses with its streamed twin (analysis/siemJsonLinesFile.ts, analysis/evtxXmlFile.ts)
 * and commits through the very tail its whole-text importer uses (platformImports.ts), so the events,
 * IOCs, timeline note, severity floor and capped-import note are the whole-text importer's.
 *
 * The route decides a file streams (routes/importWindowsLogStream.ts) only when it can: UTF-8, 32 MB
 * or more, and for SIEM a JSON Lines head. A SIEM file whose JSON Lines lines yield no record at all is
 * parsed whole here after all — the whole-text importer's last-resort branch, which needs the text.
 */

// "hayabusa" (#3594): a Hayabusa JSON Lines timeline over the whole-read cap — see hayabusaJsonLinesFile.ts.
// "azuredns" (#3691): Azure DNS query logs (ASimDnsActivityLogs / DNSQueryLogs), aggregated while read.
// "azuretraffic" (#3693): an Azure traffic analytics JSON Lines export — see azureTrafficImports.ts.
export type WindowsLogStreamKind = "siem" | "evtxxml" | "hayabusa" | "azuredns" | "azuretraffic";

export interface WindowsLogFileOptions {
  label: string;
  idPrefix: string;
  importedAt: string;
  minSeverity?: Severity;
  onProgress?: (done: number, total: number) => void | Promise<void>;
  onParseProgress?: (done: number, total: number, detail?: string) => void | Promise<void>;
  debug?: ImportDebugRecorder;
  signal?: AbortSignal;
  startBatch?: number;
  /** The analyst-declared host: a Hayabusa timeline's host fallback (#3594). SIEM / EVTX XML ignore it. */
  assetHost?: string;
  /** A Hayabusa result pulled from Velociraptor: titled "Velociraptor Hayabusa" (#3594). */
  fromVelociraptor?: boolean;
}

export async function importWindowsLogFile(
  ctx: ImportContext,
  caseId: string,
  kind: WindowsLogStreamKind,
  storedPath: string,
  opts: WindowsLogFileOptions,
): Promise<InvestigationState> {
  if (kind === "hayabusa") {
    const { assetHost, fromVelociraptor, ...rest } = opts;
    return importHayabusaFile(ctx, caseId, storedPath, {
      ...rest,
      hayabusa: {
        ...(assetHost ? { hostFallback: assetHost, hostFallbackBasis: "analyst" as const } : {}),
        ...(fromVelociraptor ? { fromVelociraptor: true } : {}),
      },
    });
  }
  if (kind === "azuredns") {
    const {
      assetHost: _host,
      fromVelociraptor: _velo,
      startBatch: _batch,
      onParseProgress: _pp,
      ...rest
    } = opts;
    return importAzureDnsFile(ctx, caseId, storedPath, rest);
  }
  if (kind === "azuretraffic") {
    const { assetHost: _h, fromVelociraptor: _v, startBatch: _batch, onParseProgress: _p, ...rest } = opts;
    return importAzureTrafficFile(ctx, caseId, storedPath, rest);
  }
  const siem = { debug: opts.debug };
  if (kind === "siem") {
    const parsed =
      (await parseSiemJsonLinesFile(storedPath, siem, { signal: opts.signal })) ??
      parseSiemUpload(decodeImportedText(await readFile(storedPath)), siem);
    return commitSiemParsed(ctx, caseId, parsed, opts);
  }
  if ((opts.startBatch ?? 0) >= 1) {
    // A resumed job whose one batch already committed, as importEvtxXml answers it.
    await opts.onProgress?.(1, 1);
    return ctx.opts.stateStore.load(caseId);
  }
  const progress = evtxXmlParseProgress(opts.onParseProgress);
  const parsed = await parseEvtxXmlFile(storedPath, siem, progress.read, progress.process, opts.signal);
  return commitEvtxXmlParsed(ctx, caseId, parsed, opts);
}
