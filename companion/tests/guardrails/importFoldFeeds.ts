// How importFoldLaw.test.ts puts one file hash into the CSV, XML and plain-line formats, and why some
// formats cannot be given one. Every non-JSON import sample is in exactly one of the two tables.
import type { ImportSample, Row } from "./importSampleKit.js";

export const FILE_HASH = "ab".repeat(32);
export const SECOND_ADDR = "203.0.113.6";

export type Feed =
  /** The hash goes after this word of the record, inside text the row shows. */
  | { after: string; second?: readonly [string, string] }
  /** The hash goes at the end of every line. */
  | { line: true };

export const TEXT_FEEDS: Readonly<Record<string, Feed>> = {
  // The importer folds two rows of one rule itself, so the second finding is another rule.
  hayabusa: { after: "Suspicious", second: ["Service Installed", "Task Registered"] },
  plaso: { after: "from" },
  auditd: { after: "curl" },
  snort: { after: "WEB_SERVER" },
  fortigate: { after: "detected" },
  syslog: { line: true },
  bashhistory: { line: true },
  panos: { line: true },
  rclone: { line: true },
  yara: { line: true },
  kape: { after: "evil.exe" },
  pstranscript: { after: "http" },
  wer: { after: "APPCRASH" },
  linuxpersist: { after: "root" },
  macospersist: { after: "Library" },
  bulkextractorurl: { after: "path" },
  flossresult: { after: "http" },
  caparesult: { after: "communication" },
  mobsfpermission: { after: "Camera." },
  macspotlightusage: { after: "payload.exe" },
  leapp: { after: "from" },
  sandbox: { after: "TestFamily" },
};

/** Formats no file hash can be given to, each with why. */
export const NO_FILE_HASH: Readonly<Record<string, string>> = {
  evtxxml: "the row is a process with a PID, which the same-file rule leaves alone",
  awsflowlog: "a flow line holds fixed numeric columns and no text the row shows",
  combinedlog: "the row shows parsed request fields; text added to the line does not reach it",
  asa: "the row shows parsed connection fields only",
  cloudsnapshot: "the row is built from the mailbox rule's own fields; no free text reaches it",
  diskimagelog: "one acquisition row per log, built from its verification fields",
  sqliterowstate: "the row is a summary of database row states",
  bulkextractorcarved: "each carved record has the MD5 of its own bytes, so no two share a file",
  email: "a file is one message, so one import never holds two findings to join",
  macfsevent: "the row shows a path and flags; text added to a column does not reach it",
};

/** The file's text with the hash where the row will show it, the record at `SECOND_ADDR` made another finding. */
export function withHash(sample: ImportSample, feed: Feed, rows: readonly Row[]): string {
  let text = sample.render(rows);
  const other = "second" in feed ? feed.second : undefined;
  if (other)
    text = text
      .split("\n")
      .map((line) => (line.includes(SECOND_ADDR) ? line.replace(...other) : line))
      .join("\n");
  if ("after" in feed) return text.replaceAll(feed.after, `${feed.after} ${FILE_HASH}`);
  return (
    text
      .trimEnd()
      .split("\n")
      .map((line) => (line.startsWith("#") ? line : `${line} sha256=${FILE_HASH}`))
      .join("\n") + "\n"
  );
}
