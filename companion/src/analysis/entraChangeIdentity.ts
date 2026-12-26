// One identity for one Entra directory change, whichever log exported it (#4166).
//
// Entra writes a directory change to its own audit log and to the Microsoft 365 unified audit log.
// Both records name the same request (`correlationId` / `InterSystemsId`), operation, first target
// and outcome, so a hash of the four is the row's `sourceRecordId`, and correlation merges the two
// readings as it does for two parsers of one Windows event record (correlate.ts step 0b, #688). The
// tenant is not part of it: the Graph record does not carry one. A record that does not state all
// four gets no id, and an id that is not one-to-one is taken off again: an unclear pair stays two rows.

import { createHash } from "node:crypto";
import { isGuid, readEntraAuditRecord, type EntraAuditRecord } from "./entraAuditRecord.js";
import { getCI, normalizeTime, str, type MappedEvent, type SiemEvent } from "./siemImport.js";

type Row = Record<string, unknown>;

const PREFIX = "entra-change:";
const PATH_PREFIX = "entra-path:";
const EMPTY_GUID = "00000000-0000-0000-0000-000000000000";
const HASH_LENGTH = 32;
// The decoders' keys open with kind | tenant | operation | outcome | initiator; what changed follows.
const KEY_HEAD_FIELDS = 5;
/** Two readings of one change are at most this far apart: the window correlation merges rows in. */
const PAIR_WINDOW_MS = 2_000;

const digest = (text: string): string =>
  createHash("sha256").update(text).digest("hex").slice(0, HASH_LENGTH);
const changeId = (text: string): string => `${PREFIX}${digest(text)}`;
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

/**
 * The id of an application's privilege-path row (#4180): its app id and the changes ABOUT it, one id
 * per step. Sign-ins and the application's own actions are not in it, because the unified log lacks
 * the first and often cannot link the second. Undefined when a change has no id of its own.
 */
export function entraPathId(appId: string, changeIds: readonly string[]): string | undefined {
  if (!changeIds.length || changeIds.some((id) => !id)) return undefined;
  return `${PATH_PREFIX}${digest([appId, ...[...changeIds].sort()].join("|"))}`;
}

interface Reading {
  shape: EntraAuditRecord["shape"];
  id: string | undefined;
  time: number;
  tenant: string;
}

const isTenantlessSpSignIn = (rec: Row): boolean =>
  !!str(getCI(rec, "servicePrincipalId")).trim() &&
  !str(getCI(rec, "resourceTenantId")).trim() &&
  !str(getCI(rec, "homeTenantId")).trim();

/** The index of each id that exactly one record of one log carries. */
function uniqueIds(readings: readonly (Reading | null)[], shape: Reading["shape"]): Map<string, number> {
  const at = new Map<string, number>();
  const shared = new Set<string>();
  readings.forEach((r, i) => {
    if (r?.shape !== shape || !r.id) return;
    if (at.has(r.id)) shared.add(r.id);
    else at.set(r.id, i);
  });
  return new Map([...at].filter(([id]) => !shared.has(id)));
}

/**
 * The records of one export with each change read once (#4180): when both logs hold it, the unified
 * record becomes `{}` in place, so every `record:<index>` locator still holds, and the Entra record,
 * which has the milliseconds the step order needs, stays. An id two records of one log share pairs
 * with nothing. Graph records name no tenant; when every paired unified record names the same one,
 * that is the tenant of the export's Entra logs (a sign-in that names none keeps joining its changes).
 */
export function singleReadings(records: readonly Row[]): Row[] {
  const readings = records.map((rec): Reading | null => {
    const r = readEntraAuditRecord(rec);
    if (!r) return null;
    const time = Date.parse(normalizeTime(r.time));
    return { shape: r.shape, id: entraChangeId(r), time, tenant: r.tenant.trim().toLowerCase() };
  });
  const entra = uniqueIds(readings, "graph");
  const copies = new Set<number>();
  const tenants = new Set<string>();
  for (const [id, at] of uniqueIds(readings, "ual")) {
    const twin = entra.get(id);
    if (twin === undefined) continue;
    // An unreadable time gives NaN, which is never inside the window.
    if (!(Math.abs(readings[at]!.time - readings[twin]!.time) <= PAIR_WINDOW_MS)) continue;
    copies.add(at);
    tenants.add(readings[at]!.tenant);
  }
  const tenant = tenants.size === 1 ? [...tenants][0] : "";
  return records.map((rec, i) => {
    if (copies.has(i)) return {};
    if (!tenant) return rec;
    const r = readings[i];
    if (r) return r.shape === "graph" && !r.tenant ? { ...rec, tenantId: tenant } : rec;
    return isTenantlessSpSignIn(rec) ? { ...rec, resourceTenantId: tenant } : rec;
  });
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
export function stampCountedChanges(
  events: readonly SiemEvent[],
  rows: readonly Pick<MappedEvent, "aggKey" | "sourceRecordId">[],
): SiemEvent[] {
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

/** The changes a streamed import counted, by the group each one went to (#4180). */
export interface CountedChanges {
  note(group: string, id: string | undefined): void;
  stamp(events: readonly SiemEvent[]): SiemEvent[];
}

/**
 * `stampCountedChanges` for a file read in batches. A row with no change id is not noted, and nothing
 * is past `max`: such a group then holds fewer ids than its count, so its row gets no id.
 */
export function createCountedChanges(max: number): CountedChanges {
  const noted: { aggKey: string; sourceRecordId: string }[] = [];
  return {
    note(group, id) {
      if (id?.startsWith(PREFIX) && noted.length < max) noted.push({ aggKey: group, sourceRecordId: id });
    },
    stamp: (events) => stampCountedChanges(events, noted),
  };
}
