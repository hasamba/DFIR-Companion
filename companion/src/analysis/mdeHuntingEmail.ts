import type { Severity } from "./stateTypes.js";
import { addIoc, type MappedEvent, type SiemIoc } from "./siemImport.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { field, MDE_HUNTING_SOURCE, shown } from "./mdeHuntingFields.js";
import { normalizeTimeOrEmpty } from "./undatedTime.js";

// Defender XDR advanced-hunting email tables (#3688): EmailEvents (one row per message per
// recipient), EmailUrlInfo (the URLs in a message) and EmailAttachmentInfo (its attachments, per
// recipient). The three are joined on NetworkMessageId.
//
// An export usually ships each table as its own file, so the child rows stand on their own by
// default and every description names the NetworkMessageId — searching it finds the message, its
// URLs and its attachments together. When the parent EmailEvents row is in the same upload, the
// URLs and attachments are folded into it instead of becoming rows of their own: URLs into every
// recipient's row of the message, an attachment into the row of its own recipient.
//
// Grading: a Phish or Malware verdict — on the message, or on an attachment folded into it — is High
// when the message was delivered (or junked) and Medium when it was blocked or replaced (T1566).
// Inbound mail without a verdict is Low — phishing that evaded detection looks exactly like this.
// Outbound and intra-org mail without a verdict is Info. URL rows without their parent message are Info; their URLs are still case IOCs.

type Row = Record<string, unknown>;

export type EmailTableRow = { row: Row; index: number };

const DESCRIPTION_MAX = 600;
const SUBJECT_MAX = 120;
const ADDRESS_MAX = 120;
const URL_MAX = 200;
const LIST_SHOWN = 3;
const THREAT_RE = /phish|malware/i;
const DELIVERED_RE = /^(delivered|junked|delivered to junk)/i;
const NOT_INBOUND_RE = /^(outbound|intra-?org)/i;

function timeOf(row: Row): string {
  return normalizeTimeOrEmpty(field(row, "Timestamp") || field(row, "TimeGenerated"));
}

function list(values: readonly string[]): string {
  const head = values.slice(0, LIST_SHOWN).join(", ");
  return values.length > LIST_SHOWN ? `${head} (+${values.length - LIST_SHOWN} more)` : head;
}

const messageKey = (row: Row): string => field(row, "NetworkMessageId").toLowerCase();
const recipientKey = (row: Row): string => field(row, "RecipientEmailAddress").toLowerCase();

function threatOf(row: Row): string {
  return shown(field(row, "ThreatTypes"), 80);
}

// A message's grade, raised by the verdict of any attachment folded into it: a malicious attachment
// must not lose its verdict because its message row was uploaded beside it.
function gradeEmail(row: Row, attachments: readonly Row[]): { severity: Severity; mitre: string[] } {
  const reached = DELIVERED_RE.test(field(row, "LatestDeliveryAction") || field(row, "DeliveryAction"));
  const flaggedAttachment = attachments.some((a) => THREAT_RE.test(field(a, "ThreatTypes")));
  const flaggedMessage = THREAT_RE.test(field(row, "ThreatTypes"));
  if (flaggedMessage || flaggedAttachment) {
    const mitre = [...(flaggedMessage ? ["T1566"] : []), ...(flaggedAttachment ? ["T1566.001"] : [])];
    return { severity: reached ? "High" : "Medium", mitre };
  }
  if (NOT_INBOUND_RE.test(field(row, "EmailDirection"))) return { severity: "Info", mitre: [] };
  return { severity: "Low", mitre: [] };
}

function attachmentText(row: Row): string {
  const name = shown(field(row, "FileName"), 120) || "(unnamed)";
  const hash = field(row, "SHA256").toLowerCase();
  const threats = threatOf(row);
  return `${name}${/^[0-9a-f]{64}$/.test(hash) ? ` sha256 ${hash}` : ""}${threats ? ` (threats: ${threats})` : ""}`;
}

function addChildIocs(rows: readonly Row[], sink: Map<string, SiemIoc>): void {
  for (const r of rows) {
    const url = field(r, "Url");
    if (url) addIoc(sink, "url", url);
    const hash = field(r, "SHA256").toLowerCase();
    if (/^[0-9a-f]{64}$/.test(hash)) addIoc(sink, "hash", hash);
  }
}

function mapMessage(row: Row, urls: readonly Row[], attachments: readonly Row[]): MappedEvent {
  const action = shown(field(row, "DeliveryAction"), 40) || "?";
  const latest = shown(field(row, "LatestDeliveryAction"), 40);
  const direction = shown(field(row, "EmailDirection"), 20);
  const sender = shown(field(row, "SenderFromAddress"), ADDRESS_MAX) || "?";
  const recipient = shown(field(row, "RecipientEmailAddress"), ADDRESS_MAX) || "?";
  const subject = shown(field(row, "Subject"), SUBJECT_MAX);
  const location = shown(field(row, "DeliveryLocation"), 60);
  const threats = threatOf(row);
  const methods = shown(field(row, "DetectionMethods"), 120);
  const nmid = field(row, "NetworkMessageId");
  const parts = [
    `Email ${action}${direction ? ` (${direction})` : ""}: ${sender} → ${recipient}${subject ? ` "${subject}"` : ""}`,
    location ? `[location: ${location}]` : "",
    latest && latest.toLowerCase() !== action.toLowerCase() ? `[latest: ${latest}]` : "",
    threats ? `[threats: ${threats}]` : "",
    methods ? `[detection: ${methods}]` : "",
    attachments.length ? `[attachments: ${list(attachments.map(attachmentText))}]` : "",
    urls.length ? `[urls: ${list(urls.map((u) => shown(field(u, "Url"), URL_MAX)))}]` : "",
    `[message: ${shown(nmid, 80)}]`,
  ];
  const { severity, mitre } = gradeEmail(row, attachments);
  const sha = attachments.length === 1 ? field(attachments[0], "SHA256").toLowerCase() : "";
  return {
    timestamp: timeOf(row),
    description: boundedTextTo(parts.filter(Boolean).join(" "), DESCRIPTION_MAX),
    severity,
    mitre,
    ...(/^[0-9a-f]{64}$/.test(sha) ? { sha256: sha } : {}),
    aggKey: boundedAggKey(
      `mde-email|${nmid}|${recipientKey(row)}|${action}|${location}|${latest}|${threats}`.toLowerCase(),
    ),
    sources: [MDE_HUNTING_SOURCE],
  };
}

function mapAttachment(row: Row): MappedEvent {
  const threats = field(row, "ThreatTypes");
  const hash = field(row, "SHA256").toLowerCase();
  const nmid = field(row, "NetworkMessageId");
  const sender = shown(field(row, "SenderFromAddress"), ADDRESS_MAX);
  const recipient = shown(field(row, "RecipientEmailAddress"), ADDRESS_MAX);
  const type = shown(field(row, "FileType"), 40);
  let d = `Email attachment ${attachmentText(row)}${type ? ` [type: ${type}]` : ""}`;
  if (sender) d += ` from ${sender}`;
  if (recipient) d += ` to ${recipient}`;
  d += ` [message: ${shown(nmid, 80)}]`;
  const flagged = THREAT_RE.test(threats);
  return {
    timestamp: timeOf(row),
    description: boundedTextTo(d, DESCRIPTION_MAX),
    severity: flagged ? "Medium" : "Low",
    mitre: flagged ? ["T1566.001"] : [],
    ...(/^[0-9a-f]{64}$/.test(hash) ? { sha256: hash } : {}),
    aggKey: boundedAggKey(
      `mde-emailattachment|${nmid}|${recipientKey(row)}|${hash}|${field(row, "FileName")}`.toLowerCase(),
    ),
    sources: [MDE_HUNTING_SOURCE],
  };
}

function mapUrlGroup(nmid: string, rows: readonly Row[]): MappedEvent {
  const urls = [...new Set(rows.map((r) => shown(field(r, "Url"), URL_MAX)).filter(Boolean))];
  const first = rows.map(timeOf).filter(Boolean).sort()[0] ?? ""; // an undated row never undates the group (#3806)
  return {
    timestamp: first,
    description: boundedTextTo(`Email URLs in message ${shown(nmid, 80)}: ${list(urls)}`, DESCRIPTION_MAX),
    severity: "Info",
    mitre: [],
    aggKey: boundedAggKey(`mde-emailurl|${nmid}|${urls.join(" ")}`.toLowerCase()),
    sources: [MDE_HUNTING_SOURCE],
  };
}

function groupBy(rows: readonly EmailTableRow[], key: (row: Row) => string): Map<string, Row[]> {
  const out = new Map<string, Row[]>();
  for (const { row } of rows) {
    const k = key(row);
    const bucket = out.get(k);
    if (bucket) bucket.push(row);
    else out.set(k, [row]);
  }
  return out;
}

/** Map one upload's email-table rows, folding URL and attachment rows into a parent message present here. */
export function mapEmailTables(
  messages: readonly EmailTableRow[],
  urls: readonly EmailTableRow[],
  attachments: readonly EmailTableRow[],
  sink: Map<string, SiemIoc>,
): MappedEvent[] {
  addChildIocs(
    [...urls, ...attachments].map((r) => r.row),
    sink,
  );
  const parents = new Set(messages.map((m) => messageKey(m.row)));
  const parentRecipients = new Set(messages.map((m) => `${messageKey(m.row)}|${recipientKey(m.row)}`));
  const urlsByMessage = groupBy(urls, messageKey);
  const attachmentsByMessage = groupBy(attachments, messageKey);
  // An attachment row with no recipient folds into every recipient's row of its message.
  const attachmentsFor = (row: Row): Row[] =>
    (attachmentsByMessage.get(messageKey(row)) ?? []).filter(
      (a) => !recipientKey(a) || recipientKey(a) === recipientKey(row),
    );
  const out: MappedEvent[] = messages.map(({ row }) =>
    mapMessage(row, urlsByMessage.get(messageKey(row)) ?? [], attachmentsFor(row)),
  );
  for (const { row } of attachments) {
    const folded = recipientKey(row)
      ? parentRecipients.has(`${messageKey(row)}|${recipientKey(row)}`)
      : parents.has(messageKey(row));
    if (!folded) out.push(mapAttachment(row));
  }
  for (const [nmid, rows] of urlsByMessage) {
    if (!parents.has(nmid)) out.push(mapUrlGroup(field(rows[0], "NetworkMessageId"), rows));
  }
  return out;
}
