// Record identities for the line-oriented log importers (#3294), shaped like a cloud record's
// (cloudRecordIdentity.ts) so the case's record ledger (cloudRecordStore.ts) is reused unchanged.
//
//   fortigate / panos / asa / syslog   key  log:<importer>|sha256:<hex of the normalized line>|#<n>
//   aws-vpc-flow / azure-vnet-flow     hash the same line hash
//   (#3361: an AWS flow line, timed by its `start`; an Azure tuple prefixed with its
//    target|mac|rule context, timed by its own timestamp)
//   okta / google-workspace / k8s-audit / azure-storage / crowdstrike: the provider's own record id
//   (providerRecordIdentity.ts, #3361), this line identity when a record has none
//   snort / combined-log               hash the same line hash, timed by the record's own time
//   falco / sysdig / srum-network      hash the same, over the record's canonical JSON (no line)
//   zeek-conn                          key  log:zeek-conn|<uid>|<raw ts>
//                                      hash sha256 of orig_bytes|resp_bytes|orig_pkts|resp_pkts|duration
//
// The normalized line is the exact source line with a trailing \r and surrounding whitespace removed —
// nothing else, so two exports whose lines differ by a relay header are different records. `#<n>` is
// the 1-based count of that line hash so far in this import: two genuinely identical lines in one file
// (the same message in the same second) stay two records, and an overlapping file's copies match them
// one for one. Occurrences are counted per minute bucket of the record's parsed time; a bucket is
// evicted once the newest time seen is more than 10 minutes past it, so memory stays bounded. Lines
// without a time share one bucket that is never evicted. Known limit: an identical line more than 10
// minutes out of file order restarts at #1.
//
// A Zeek conn record has its own uid, so it needs no occurrence; a uid-less one falls back to its line
// (or, for a JSON export with no line per record, its canonical JSON form). Pure.

import { createHash } from "node:crypto";
import { canonicalJson, type CloudRecordIdentity } from "./cloudRecordIdentity.js";
import { getCI, str } from "./siemFieldPick.js";

export { LOG_GROUP_PREFIX, logLedgerGroup, recordParserGroupPrefix } from "./logLedgerGroup.js";

export type LogRecordImporter =
  | "fortigate"
  | "panos"
  | "asa"
  | "syslog"
  | "zeek-conn"
  | "aws-vpc-flow"
  | "azure-vnet-flow"
  | "okta"
  | "google-workspace"
  | "k8s-audit"
  | "azure-storage"
  | "crowdstrike"
  | "wazuh" // #3361 B2: provider-id SIEM and host logs (siemRecordIdentity.ts)
  | "security-onion"
  | "journald"
  | "auditd"
  | "hayabusa"
  | "chainsaw"
  | "snort" // #3361 part C: the exact alert line
  | "combined-log" // the exact access-log line
  | "falco" // a Falco alert's canonical JSON
  | "sysdig" // a sysdig event's canonical JSON
  | "srum-network" // a SrumECmd NetworkUsages row (its header-keyed canonical JSON)
  | "azure-traffic-analytics"; // #3693: one observed pair of a traffic analytics row (its canonical JSON + the pair)

const MINUTE_MS = 60_000;
const EVICT_AFTER_MS = 10 * MINUTE_MS;
const UNDATED = "undated";

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

/** The exact source line with a trailing \r and surrounding whitespace removed. */
export function normalizeLogLine(raw: string): string {
  return raw.trim();
}

export type LineIdentifier = (rawLine: string, timestamp: string) => CloudRecordIdentity;

/** A stateful identifier for one import's lines, in file order. */
export function createLineIdentifier(importer: LogRecordImporter): LineIdentifier {
  const buckets = new Map<string, Map<string, number>>();
  let newest = -Infinity;

  const evict = (): void => {
    for (const name of buckets.keys())
      if (name !== UNDATED && newest - Number(name) * MINUTE_MS > EVICT_AFTER_MS) buckets.delete(name);
  };
  const bucketOf = (timestamp: string): Map<string, number> => {
    const ms = timestamp ? Date.parse(timestamp) : NaN;
    const name = Number.isFinite(ms) ? String(Math.floor(ms / MINUTE_MS)) : UNDATED;
    if (Number.isFinite(ms) && ms > newest) {
      newest = ms;
      evict();
    }
    const bucket = buckets.get(name) ?? new Map<string, number>();
    buckets.set(name, bucket);
    return bucket;
  };

  return (rawLine, timestamp) => {
    const hash = sha256(normalizeLogLine(rawLine));
    const bucket = bucketOf(timestamp);
    const occurrence = (bucket.get(hash) ?? 0) + 1;
    bucket.set(hash, occurrence);
    return { key: `log:${importer}|sha256:${hash}|#${occurrence}`, payloadHash: hash, hashIdentified: true };
  };
}

const field = (row: Record<string, unknown>, name: string): string => str(getCI(row, name)).trim();
const CONN_PAYLOAD = ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "duration"] as const;

// Zeek writes `ts` as epoch seconds (TSV / JSON default) or ISO 8601 (JSON with an ISO timestamp option).
// A ts outside the Date range (e.g. 1e20) is finite but has no ISO form: such a row goes to the
// undated bucket instead of aborting the upload.
function isoOfZeekTs(ts: string): string {
  const n = Number(ts);
  const d = ts && Number.isFinite(n) ? new Date(n * 1000) : null;
  if (d) return Number.isFinite(d.getTime()) ? d.toISOString() : "";
  return ts;
}

/**
 * The identity of one Zeek conn record. `line` is the record's exact source line when the format has
 * one (TSV), "" otherwise; `identify` is the import's uid-less fallback identifier ("zeek-conn").
 */
export function zeekConnIdentity(
  row: Record<string, unknown>,
  line: string,
  identify: LineIdentifier,
): CloudRecordIdentity {
  const uid = field(row, "uid");
  const ts = field(row, "ts");
  if (!uid) return identify(line || canonicalJson(row), isoOfZeekTs(ts));
  return {
    key: `log:zeek-conn|${uid}|${ts}`,
    payloadHash: sha256(CONN_PAYLOAD.map((name) => field(row, name)).join("|")),
    hashIdentified: false,
  };
}
