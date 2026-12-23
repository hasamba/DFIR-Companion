import { shortHostKey } from "./hostShortKey.js";
import { isPostureRow } from "./postureRows.js";
import type { ForensicEvent } from "./stateTypes.js";

/**
 * Rows that date the collection, not the incident (#4007).
 *
 * A Secure Score recommendation (#4042) is a third: its date belongs to the recommendation.
 *
 * Two kinds. A configuration snapshot row (#2305) holds what the tenant held when it was read, so its
 * timestamp is the collection time. A PowerShell transcript of the collection tool's own run records
 * the investigator's session, so it too is dated at collection and its machine is the investigator's.
 * Neither may set the busiest period, a second wave or a dwell gap, and the collecting machine is not
 * a case host to collect from. Both are read off stored fields, so cases imported earlier are covered.
 * Pure, no I/O.
 */

/** The line the transcript importer adds to every row of a collection-tool run. */
export const COLLECTOR_RUN_NOTE = "Collection tool run: the investigator's own session, not host activity";

/** The source label of a PowerShell transcript row. */
export const PSTRANSCRIPT_SOURCE = "PowerShell transcript";
/** The closing words of every configuration snapshot row (#2305). */
export const OBSERVED_WORDING = "state observed at collection; history unknown";
/** The artifact name of each snapshot shape's rows; cloudSnapshotParse types it against its shapes. */
export const SNAPSHOT_SHAPE_LABELS = {
  inboxRules: "MES inbox rules snapshot",
  transportRules: "MES transport rules snapshot",
  oauthGrants: "MES OAuth permissions snapshot",
  mfaState: "MES MFA methods snapshot",
  riskyUsers: "MES risky users snapshot",
  riskDetections: "MES risk detections snapshot",
} as const;
const COMMAND_HEAD = /^PowerShell transcript command[^:]*: /;

/** Microsoft-Extractor-Suite calls that only a collection run makes. One of them must be present. */
const DISTINCT_COLLECTOR =
  /^(?:(?:import|install|update)-module\s+(?:-name\s+)?["']?microsoft-extractor-suite\b|(?:connect-m365|get-ual(?:all|graph|specificactivity|statistics)?|get-mailboxrules|get-transportrules|get-oauthpermissions(?:graph)?|get-allevidence|start-evidencecollection)(?![\w-]))/i;
/** The suite's other calls: part of a run, too generic to identify one. */
const OTHER_COLLECTOR =
  /^(?:connect-azure(?:az)?|get-(?:mfa|users|adminusers|mailboxauditlog|mailboxauditstatus|messagetracelog|adminauditlog|adsigninlogs(?:graph)?|adauditlogs(?:graph)?|activitylogs|directoryactivitylogs|devices|licenses|productlicenses|riskyusers|riskydetections|sessions|messageids|email|attachment))(?![\w-])/i;
/** Session setup around a run: modules, sign-in, moving to the output folder. */
const SETUP =
  /^(?:(?:install|import|update)-module\s+(?:-name\s+)?["']?(?:microsoft\.graph[\w.]*|exchangeonlinemanagement|az(?:\.[\w.]+)?|azuread(?:preview)?|msonline|powershellget)["']?(?:\s+-\w+(?:\s+[\w.]+)?)*$|(?:get-module|get-installedmodule|set-executionpolicy|connect-mggraph|connect-exchangeonline|connect-azaccount|connect-azuread|disconnect-\w+|cd|chdir|set-location|sl|pwd|get-location|mkdir|md|dir|ls|get-childitem|cls|clear-host|exit|start-transcript|stop-transcript|get-help|get-date)(?![\w-]))/i;
/** The one expression a suite call is normally typed with: a date range counted back from now. */
const RELATIVE_DATE = /\(\s*get-date\s*\)(?:\.add(?:days|hours|months)\(\s*-?\d+\s*\))?/gi;
/** A second statement, a pipeline, a variable or an expression: not a plain setup or suite call. */
const CHAINED = /[;|&`{}()[\]$\n\r]/;

/** Whether the typed commands of one transcript are a collection-tool run and nothing else. */
export function isCollectorRun(commands: readonly string[]): boolean {
  let distinct = false;
  for (const raw of commands) {
    const c = raw.trim();
    if (!c) continue;
    if (CHAINED.test(c.replace(RELATIVE_DATE, ""))) return false;
    if (DISTINCT_COLLECTOR.test(c)) distinct = true;
    else if (!OTHER_COLLECTOR.test(c) && !SETUP.test(c)) return false;
  }
  return distinct;
}

const isSevere = (e: ForensicEvent): boolean => e.severity === "Critical" || e.severity === "High";

const isTranscriptRow = (e: ForensicEvent): boolean =>
  !!e.sources?.length && e.sources.every((s) => s === PSTRANSCRIPT_SOURCE);

/** Host key of a row's asset, "" when it names none. */
export const collectionHostKey = (asset: string | undefined): string => shortHostKey(asset).toLowerCase();

interface HostRows {
  other: boolean;
  rows: ForensicEvent[];
}

function hostRuns(host: HostRows): boolean {
  if (host.other || host.rows.some(isSevere)) return false;
  // Only the importer writes the last line: the typed command opens the message.
  if (host.rows.every((e) => e.message?.endsWith(`\n${COLLECTOR_RUN_NOTE}`))) return true;
  // Rows imported before the note: judge the commands they hold.
  return isCollectorRun(
    host.rows
      .filter((e) => COMMAND_HEAD.test(e.description))
      .map((e) => e.description.replace(COMMAND_HEAD, "")),
  );
}

/**
 * Hosts whose every row here is a collection-tool transcript (short host keys). A host with any other
 * telemetry, or with a High/Critical row, stays an ordinary case host.
 */
export function collectorRunHosts(events: readonly ForensicEvent[]): ReadonlySet<string> {
  const hosts = new Map<string, HostRows>();
  const transcriptHosts = new Set<string>();
  for (const e of events) if (isTranscriptRow(e)) transcriptHosts.add(collectionHostKey(e.asset));
  transcriptHosts.delete("");
  if (!transcriptHosts.size) return transcriptHosts;
  for (const e of events) {
    const key = collectionHostKey(e.asset);
    if (!transcriptHosts.has(key)) continue;
    const host = hosts.get(key) ?? { other: false, rows: [] };
    hosts.set(key, host);
    if (isTranscriptRow(e)) host.rows.push(e);
    else host.other = true;
  }
  return new Set([...hosts].filter(([, h]) => hostRuns(h)).map(([key]) => key));
}

const SNAPSHOT_LABELS: ReadonlySet<string> = new Set(Object.values(SNAPSHOT_SHAPE_LABELS));
/** Entra risk rows (#4012) carry Entra's own date when the export gives one. */
const DATED_LABELS: ReadonlySet<string> = new Set([
  SNAPSHOT_SHAPE_LABELS.riskyUsers,
  SNAPSHOT_SHAPE_LABELS.riskDetections,
]);

/**
 * A snapshot observation timed when the tenant was read. A risk row timed at the export's own date is
 * not one: that is when the risk was recorded, so it counts. The importer opens every message with
 * the collection time.
 */
export function isSnapshotRow(e: ForensicEvent): boolean {
  const label = e.artifactName ?? "";
  if (!SNAPSHOT_LABELS.has(label) || !e.description.includes(OBSERVED_WORDING)) return false;
  return !DATED_LABELS.has(label) || !!e.message?.startsWith(`Observed at ${e.timestamp} — `);
}

export interface CollectorMachines {
  /** Machines seen only running the collection tool (#4007): short host keys, never a target. */
  collectorHosts?: string[];
}

/** Inventory lines telling the model which machine only ran the collection. */
export function collectorHostLines(hosts: readonly string[] = []): string[] {
  return hosts.map(
    (h) => `- ${h}: the collection machine (only the collection tool's own run); do not collect from it`,
  );
}

/** The rows whose time says when something happened: snapshot and collector-run rows left out. */
export function withoutCollectionTimeRows(events: readonly ForensicEvent[]): ForensicEvent[] {
  const collectors = collectorRunHosts(events);
  return events.filter(
    (e) =>
      !isSnapshotRow(e) &&
      !isPostureRow(e) &&
      !(collectors.size && collectors.has(collectionHostKey(e.asset))),
  );
}
