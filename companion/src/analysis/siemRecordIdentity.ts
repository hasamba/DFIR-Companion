// Record identities for the SIEM and host-log importers gated by the record ledger in #3361 (part
// B2): Wazuh, Security Onion, journald, auditd, Hayabusa and Chainsaw. Shaped like a cloud record's
// (cloudRecordIdentity.ts) so the case's record ledger is reused unchanged.
//
// Each record's own id is used where the export carries one:
//   wazuh            key  log:wazuh|<manager.name>|<id>                 (the alert id, per manager)
//   security-onion   key  log:security-onion|<_index>|<_id>             (the document id)
//   journald         key  log:journald|<__CURSOR>                       (globally unique per entry;
//                                                                       payload: its own fields only)
//   auditd           key  log:auditd|<node>|<epoch ms>:<serial>          (serials restart at boot)
//   hayabusa         key  log:hayabusa|<Computer>|<evtx id>|<rule title> (one row per rule × record)
//   chainsaw         key  log:chainsaw|<Computer>|<evtx id>|<rule name>
// where <evtx id> is the cross-parser Windows record identity (evtxRecordId.ts: channel + record
// number). The raw Computer is used, never the resolved asset: that changes as the case's rename
// ledger grows between two imports of one file.
//
// `payloadHash` covers the record's content, never its export envelope (the UAL lesson of #2548):
// top-level keys starting with "_" (`_id`, `_index`, `_Source`, Velociraptor's `_Flow…`) and the
// Wazuh API wrapper are not part of it, so the same alert in alerts.json and in an API export, or
// the same document pushed twice, is a duplicate and not a conflict.
//
// A record with no usable id falls back to the line identity of logRecordIdentity.ts over its exact
// line (auditd's aureport rows, CSV rows) or its canonical JSON form, plus its occurrence — so two
// genuinely identical records in one file stay two. The occurrence is counted per minute of the
// record's time, and that minute is not in the key: the hashed form must carry the record's own time
// and host itself (journald keeps its "_" trusted fields, a Hayabusa row gets its Computer). Pure.

import { createHash } from "node:crypto";
import { canonicalJson, type CloudRecordIdentity } from "./cloudRecordIdentity.js";
import { evtxRecordIdentity } from "./evtxRecordId.js";
import type { LineIdentifier } from "./logRecordIdentity.js";
import { getCI, getPath, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
const text = (rec: Row, key: string): string =>
  str(key.includes(".") ? getPath(rec, key) : getCI(rec, key)).trim();

/** The record without its top-level export metadata (keys starting with "_"). */
export function recordContent(rec: Row): Row {
  return Object.fromEntries(Object.entries(rec).filter(([k]) => !k.startsWith("_")));
}

const contentHash = (rec: Row): string => sha256(canonicalJson(recordContent(rec)));

const idIdentity = (key: string, payload: string): CloudRecordIdentity => ({
  key,
  payloadHash: payload,
  hashIdentified: false,
});

/** The fallback: the record's canonical content (or exact line) and its occurrence in this import. */
export const hashedIdentity = (identify: LineIdentifier, rec: Row, timestamp: string): CloudRecordIdentity =>
  identify(canonicalJson(recordContent(rec)), timestamp);

/** Wazuh: the alert `id` (an epoch.offset id unique per manager), qualified by the manager. */
export function wazuhRecordIdentity(
  rec: Row,
  timestamp: string,
  identify: LineIdentifier,
): CloudRecordIdentity {
  const id = text(rec, "id");
  if (!id) return hashedIdentity(identify, rec, timestamp);
  return idIdentity(`log:wazuh|${text(rec, "manager.name")}|${id}`, contentHash(rec));
}

/** Security Onion: the document `_id` the console forwards, qualified by its `_index`. */
export function securityOnionRecordIdentity(
  rec: Row,
  timestamp: string,
  identify: LineIdentifier,
): CloudRecordIdentity {
  const id = str(rec["_id"]).trim();
  if (!id) return hashedIdentity(identify, rec, timestamp);
  return idIdentity(`log:security-onion|${str(rec["_index"]).trim()}|${id}`, contentHash(rec));
}

// journald field names are one case (systemd.journal-fields(7) writes them upper case; some
// shippers lower-case them, and the mapper reads either): trusted fields start with "_" (_HOSTNAME,
// _BOOT_ID, _PID), address fields with "__" (__REALTIME_TIMESTAMP). A mixed-case "_" key
// (Velociraptor's `_Source`, `_FlowId`, `_ClientId`) is an exporter's wrapper, not the entry.
const isWrapperKey = (k: string): boolean =>
  k.startsWith("_") && k !== k.toUpperCase() && k !== k.toLowerCase();

/** A journal entry's own fields: its exporter's wrapper keys and its `__CURSOR` left out. */
export function journaldContent(rec: Row): Row {
  return Object.fromEntries(
    Object.entries(rec).filter(([k]) => k.toUpperCase() !== "__CURSOR" && !isWrapperKey(k)),
  );
}

/**
 * journald: the entry's `__CURSOR`, which names one entry of one journal. A cursorless entry falls
 * back to its own fields — host, boot, process and both timestamps included, so the same message on
 * another host or at another time is never taken for it.
 */
export function journaldRecordIdentity(
  rec: Row,
  timestamp: string,
  identify: LineIdentifier,
): CloudRecordIdentity {
  const content = canonicalJson(journaldContent(rec));
  const cursor = text(rec, "__CURSOR");
  if (!cursor) return identify(content, timestamp);
  return idIdentity(`log:journald|${cursor}`, sha256(content));
}

/** auditd: one logical event's `msg=audit(<time>:<serial>)` stamp on its host, and its lines. */
export function auditdEventIdentity(
  node: string,
  tsMs: number,
  serial: string,
  lines: readonly string[],
): CloudRecordIdentity {
  return idIdentity(`log:auditd|${node}|${tsMs}:${serial}`, sha256(lines.join("\n")));
}

/** The Windows record a Hayabusa or Chainsaw row fired on, as one key segment, or "". */
function evtxSegment(computer: string, channel: string, recordId: unknown): string {
  const evtx = evtxRecordIdentity(channel, recordId);
  return evtx ? `${computer.toLowerCase()}|${evtx}` : "";
}

/**
 * Hayabusa / Chainsaw: the rule that fired and the Windows record it fired on (several rules can
 * fire on one record, each its own row). `payload` is the row's content without the envelope.
 * Without a record number the row falls back to its content hash.
 */
export function evtxDetectionIdentity(
  importer: "hayabusa" | "chainsaw",
  parts: { computer: string; channel: string; recordId: unknown; rule: string },
  payload: Row,
  timestamp: string,
  identify: LineIdentifier,
): CloudRecordIdentity {
  const segment = evtxSegment(parts.computer, parts.channel, parts.recordId);
  // The payload need not name the host (Hayabusa's does not): the fallback adds it and the channel.
  if (!segment) {
    const where = { computer: parts.computer.toLowerCase(), channel: parts.channel };
    return hashedIdentity(identify, { ...where, payload }, timestamp);
  }
  return idIdentity(`log:${importer}|${segment}|${parts.rule.toLowerCase()}`, contentHash(payload));
}

/** A row's Computer: the flat column, or an embedded event's System.Computer. */
export function computerOf(rec: Row): string {
  const sys = getCI(rec, "System");
  return text(rec, "Computer") || (isObject(sys) ? text(sys, "Computer") : "");
}
