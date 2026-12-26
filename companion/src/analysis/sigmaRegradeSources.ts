// Re-grade an imported case with the current Sigma rules (#2206): the per-importer hooks.
//
// Each Sigma-graded source is parsed again from the stored import file with the SAME parser the
// import used, so the record mapping, the CloudTrail replica merge, the Entra audit first-row rule
// and the web log's pack choice and veto are the importer's own — not a copy. The parse runs with
// aggregation off, no severity floor and no row cap, so every record comes back as its own row,
// before grouping; sigmaRegrade.ts pairs those rows with the stored ones by raw-record locator.
//
// App Gateway rows (#3719) are located by record NUMBER (`record:<n>`). A streamed import numbered
// its records with the stream reader, a whole-file one with readCloudRecords, and the two can
// enumerate a file differently (an empty `{}` record, a broken array the stream recovers). The
// re-parse reads the file whole, so a file whose two enumerations differ is not re-graded: its rows
// are reported unmatched, never paired with a neighbouring record (Codex plan review R1). A file the
// import read WHOLE needs no comparison: its locators come from the reader the re-parse uses
// (#3719 review F2).

import { parseCloudTrail } from "./awsImport.js";
import { parseM365Audit } from "./m365Import.js";
import { parseCombinedLog } from "./combinedLogImport.js";
import { parseCloudActivity } from "./cloudActivityImport.js";
import { parseGoogleWorkspaceReport } from "./googleWorkspaceParse.js";
import { parseAppGateway } from "./appGatewayImport.js";
import { readCloudRecords } from "./cloudRecords.js";
import { fileIsGzip, openCloudRecordStream } from "./cloudStreamReader.js";
import { CLOUD_STREAM_MIN_BYTES } from "./cloudStreamLimits.js";
import { dropReadLimitsFromEnv, isOversize } from "./dropScan.js";
import { stat } from "node:fs/promises";
import type { SigmaGradingSnapshot } from "./sigmaImportGrade.js";
import type { ForensicEvent } from "./stateTypes.js";
import type { SiemEvent } from "./siemImport.js";
import type { SigmaRuleMitre } from "./sigmaRegrade.js";
import type { SigmaRuleSet } from "./sigmaRuleSet.js";

/** The importers whose rows the import-time Sigma engine grades (#2202, #2203, #2204). */
export const SIGMA_REGRADE_IMPORTERS: ReadonlySet<string> = new Set([
  "aws-cloudtrail",
  "m365",
  "m365-audit",
  "combined-log",
  // GCP Cloud Audit Log rows (#2346) and Azure Activity rows (#2500): both parsed again from the
  // stored cloud-activity file.
  "gcp-audit",
  "azure-activity",
  // Google Workspace rows (#2522). Only rows imported since then carry the envelope that pairs them;
  // an older generic Workspace row has no envelope, so the re-grade never selects it.
  "google-workspace",
  // App Gateway access rows (#3719). WAF and connection-only rows carry no producer: never selected.
  "azure-app-gateway",
]);

/** Importers whose rows are located by record number, so the two readers must agree (R1). */
export const RECORD_NUMBERED_IMPORTERS: ReadonlySet<string> = new Set(["azure-app-gateway"]);

const ALL = { aggregate: false, maxEvents: Number.MAX_SAFE_INTEGER } as const;

/** The importer that wrote a row, when it is one the re-grade can parse again. */
export function regradeImporterOf(e: Pick<ForensicEvent, "canonical">): string | undefined {
  const importer = e.canonical?.producer?.importer;
  return importer && SIGMA_REGRADE_IMPORTERS.has(importer) ? importer : undefined;
}

/** The stored import file a row came from: the first of its labels that names one. */
export function storedFileOf(
  e: Pick<ForensicEvent, "sourceScreenshots">,
  files: ReadonlySet<string>,
): string | undefined {
  return (e.sourceScreenshots ?? []).find((s) => files.has(s));
}

/**
 * True when a row carries the hash of the text it was parsed from and the stored file's text hash
 * (`sourceArtifactHash` of its decoded, decompressed text — taken once per file by the caller) is
 * not it. Every import the re-grade reads puts the hash on its rows: whole-file CloudTrail, M365 and
 * Cloud Activity (#2353), every streamed cloud import (#2337), web access logs and App Gateway logs
 * (#4228). A row imported before its importer did so carries none and is paired by file name alone.
 */
export function storedFileChanged(e: Pick<ForensicEvent, "canonical">, textHash: string): boolean {
  const hash = e.canonical?.evidence?.sourceArtifactHash;
  return !!hash && hash !== textHash;
}

/** Every record of one stored file, graded by `snapshot`, one row per record. */
export function reparseForRegrade(
  importer: string,
  text: string,
  snapshot: SigmaGradingSnapshot,
): SiemEvent[] {
  if (importer === "aws-cloudtrail") return parseCloudTrail(text, { ...ALL, sigma: snapshot }).events;
  if (importer === "m365" || importer === "m365-audit")
    return parseM365Audit(text, { ...ALL, sigma: snapshot }).events;
  if (importer === "combined-log") return parseCombinedLog(text, { ...ALL, sigma: snapshot }).events;
  if (importer === "gcp-audit" || importer === "azure-activity")
    return parseCloudActivity(text, { ...ALL, sigma: snapshot }).events;
  if (importer === "google-workspace")
    return parseGoogleWorkspaceReport(text, { ...ALL, sigma: snapshot }).events;
  // The whole-file parse learns the same in-file WAF join the import did, so the rows read the same.
  if (importer === "azure-app-gateway") return parseAppGateway(text, { ...ALL, sigma: snapshot }).events;
  return [];
}

/**
 * True when the stored cloud file was imported by the whole-file reader. The file decides, never the
 * rows: both readers put the file's hash on them (#4228). A file streams when it is gzip, when it is
 * CLOUD_STREAM_MIN_BYTES or larger (routes/importCloudStream.ts streamsCloudImport), or when it came
 * through the drop folder and is over the drop cap (composition/dropStreamed.ts). The cap is read as
 * it is set now, not as it was at the import. Anything else is treated as possibly streamed.
 */
export async function importedWholeFile(path: string): Promise<boolean> {
  try {
    const { size } = await stat(path);
    if (size >= CLOUD_STREAM_MIN_BYTES || isOversize(size, dropReadLimitsFromEnv().maxBytes)) return false;
    return !(await fileIsGzip(path));
  } catch {
    return false;
  }
}

/**
 * True when the stream reader numbers the stored file's records exactly as the whole-file reader
 * does — same count, same records, same order — so a `record:<n>` locator names one record whichever
 * path imported it. `path` is the stored file (gzip read decompressed); `text` its decoded text.
 */
export async function sameRecordNumbering(path: string, text: string): Promise<boolean> {
  const whole = readCloudRecords(text).records;
  let i = 0;
  try {
    const stream = await openCloudRecordStream(path);
    for await (const rec of stream.records) {
      // Leaving the loop early closes the stream (its generator's finally destroys the file read).
      if (i >= whole.length || JSON.stringify(rec) !== JSON.stringify(whole[i])) return false;
      i++;
    }
  } catch {
    return false; // a read the stream refuses cannot vouch for its numbering
  }
  return i === whole.length;
}

/**
 * Rule id → techniques, from the rules a rule set loaded plus any `extra` set (the same release
 * with no rule switched off, so a rule the analyst disabled still resolves).
 */
export function sigmaRuleMitreIndex(...sets: readonly (SigmaRuleSet | undefined)[]): SigmaRuleMitre {
  const index = new Map<string, readonly string[]>();
  for (const set of sets) {
    if (!set) continue;
    for (const src of set.sources.values()) {
      const loaded = [...src.always, ...[...src.index.values()].flatMap((m) => [...m.values()].flat())];
      for (const r of loaded) if (!index.has(r.ref.id)) index.set(r.ref.id, r.ref.mitre);
    }
  }
  return (id) => index.get(id);
}
