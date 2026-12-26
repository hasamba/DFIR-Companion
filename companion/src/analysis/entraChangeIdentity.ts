// One identity for one Entra directory change, whichever log exported it (#4166).
//
// Entra writes a directory change to its own audit log and to the Microsoft 365 unified audit log.
// Both records name the same request (`correlationId` / `InterSystemsId`), operation, first target
// and outcome, so a hash of the four is the row's `sourceRecordId`, and correlation merges the two
// readings as it does for two parsers of one Windows event record (correlate.ts step 0b, #688). The
// tenant is not part of it: the Graph record does not carry one. A record that does not state all
// four gets no id, and an id that is not one-to-one is taken off again: an unclear pair stays two rows.

import { createHash } from "node:crypto";
import { isGuid, type EntraAuditRecord } from "./entraAuditRecord.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";

const PREFIX = "entra-change:";
const EMPTY_GUID = "00000000-0000-0000-0000-000000000000";
const HASH_LENGTH = 32;
// The decoders' keys open with kind | tenant | operation | outcome | initiator; what changed follows.
const KEY_HEAD_FIELDS = 5;

const changeId = (text: string): string =>
  `${PREFIX}${createHash("sha256").update(text).digest("hex").slice(0, HASH_LENGTH)}`;
const isRealGuid = (s: string): boolean => isGuid(s) && s !== EMPTY_GUID;

/**
 * The id of one row of `r`; undefined when the record does not prove which change it is. `rowKey` is
 * the row's own whole key, given only when the record makes several rows. Its tenant and initiator are
 * left out, because the two logs do not state them alike.
 */
export function entraChangeId(r: EntraAuditRecord, rowKey = ""): string | undefined {
  const request = r.correlationId.trim().toLowerCase();
  const target = (r.targets[0]?.id ?? "").trim().toLowerCase();
  if (!isRealGuid(request) || !isRealGuid(target) || r.outcome === "unknown") return undefined;
  const part = rowKey.split("|").slice(KEY_HEAD_FIELDS).join("|");
  return changeId([request, r.operation.toLowerCase(), target, r.outcome, part].join("|"));
}

/** Take the id off every row whose id another group of the same log carries too: no one-to-one pair. */
export function dropSharedChangeIds(rows: readonly MappedEvent[]): MappedEvent[] {
  const groupOf = new Map<string, string>(); // log + id → the group that carries it
  const shared = new Set<string>();
  for (const m of rows) {
    const id = m.sourceRecordId;
    if (!id?.startsWith(PREFIX)) continue;
    const inLog = `${m.sources?.join() ?? ""} ${id}`;
    const group = groupOf.get(inLog);
    if (group === undefined) groupOf.set(inLog, m.aggKey);
    else if (group !== m.aggKey) shared.add(id);
  }
  return rows.map((m) => {
    if (!m.sourceRecordId || !shared.has(m.sourceRecordId)) return m;
    const { sourceRecordId: _unclear, ...rest } = m;
    return rest;
  });
}

/**
 * A counted row stands for a set of changes, so it is the same row as the other log's counted row
 * for exactly the same set. `rows` are the rows `events` was counted from; a counted row that holds a
 * change with no id, or lost one to the severity floor, gets no id.
 */
export function stampCountedChanges(events: readonly SiemEvent[], rows: readonly MappedEvent[]): SiemEvent[] {
  const members = new Map<string, string[]>();
  for (const m of rows) {
    const ids = members.get(m.aggKey) ?? [];
    ids.push(m.sourceRecordId ?? "");
    members.set(m.aggKey, ids);
  }
  return events.map((e) => {
    if ((e.count ?? 1) < 2) return e;
    const ids = members.get(e.aggKey ?? "") ?? [];
    if (ids.length !== e.count || !ids.every((id) => id.startsWith(PREFIX))) return e;
    return { ...e, sourceRecordId: changeId([...ids].sort().join("|")) };
  });
}
