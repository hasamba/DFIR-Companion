// Conditional Access named-location changes in the Entra audit log (#4011): "Add / Update / Delete
// named location", either export shape. The record's old and new values hold the ranges and the
// trusted flag; this reads them into the case ledger (namedLocations.ts) and grades the change —
// adding or widening a TRUSTED location changes who is asked for MFA (Medium, T1556.009), any other
// named-location change is Low. Values are read from the raw record under a larger cap than the
// shared audit reader's, because a location with many ranges is long. Pure.

import type { EntraAuditRecord } from "./entraAuditRecord.js";
import {
  cleanLocationName,
  parseCidr,
  widens,
  NAMED_LOCATION_CIDRS_MAX,
  type NamedLocationDef,
  type NamedLocationRecord,
} from "./namedLocations.js";
import type { Severity } from "./stateTypes.js";

type Row = Record<string, unknown>;

const OPERATION = /^(add|update|delete) named location$/i;
const VALUE_MAX = 64_000;
const RANGES_SHOWN_MAX = 5;

const isObject = (v: unknown): v is Row => typeof v === "object" && v !== null && !Array.isArray(v);
const get = (row: Row, key: string): unknown => {
  const found = Object.keys(row).find((k) => k.toLowerCase() === key.toLowerCase());
  return found === undefined ? undefined : row[found];
};

/** A value that may be JSON text, possibly encoded twice. */
function decode(v: unknown): unknown {
  let out = v;
  for (let i = 0; i < 2 && typeof out === "string" && out.length <= VALUE_MAX; i++) {
    const t = out.trim();
    if (!/^[{["]/.test(t)) break;
    try {
      out = JSON.parse(t);
    } catch {
      break;
    }
  }
  return out;
}

function definition(v: unknown, fallbackName: string): NamedLocationDef | null {
  if (!isObject(v)) return null;
  const ranges = get(v, "ipRanges");
  if (!Array.isArray(ranges)) return null; // a country location holds no address
  const cidrs = ranges
    .map((r) => (isObject(r) ? get(r, "cidrAddress") : r))
    .filter((c): c is string => typeof c === "string" && parseCidr(c) !== null)
    .slice(0, NAMED_LOCATION_CIDRS_MAX);
  const name = get(v, "displayName");
  return {
    name: cleanLocationName(typeof name === "string" && name ? name : fallbackName),
    trusted: get(v, "isTrusted") === true || String(get(v, "isTrusted")).toLowerCase() === "true",
    cidrs,
  };
}

function modifiedProperties(rec: Row): Row[] {
  const graph = get(rec, "targetResources");
  const lists = Array.isArray(graph)
    ? graph.filter(isObject).map((t) => get(t, "modifiedProperties"))
    : [get(rec, "ModifiedProperties")];
  return lists.flatMap((l) => (Array.isArray(l) ? l.filter(isObject) : []));
}

// One side of the change: null when the record states nothing was there, undefined when unreadable.
function side(props: Row[], key: "oldValue" | "newValue", name: string): NamedLocationDef | null | undefined {
  let stated = false;
  for (const p of props) {
    const raw = get(p, key);
    if (raw === undefined || raw === null || raw === "" || raw === "[]") continue;
    stated = true;
    const def = definition(decode(raw), name);
    if (def) return def;
  }
  return stated ? undefined : null;
}

export interface NamedLocationChange {
  record: NamedLocationRecord;
  verb: "add" | "update" | "delete";
  /** True when the change adds or widens a trusted location. */
  loosens: boolean;
  id: string;
}

// The ledger orders changes by time; a time that does not parse stays as recorded.
const isoTime = (t: string): string =>
  Number.isFinite(Date.parse(t)) ? new Date(Date.parse(t)).toISOString() : t;

/** The named-location change one audit record states, or null. */
export function namedLocationChange(r: EntraAuditRecord, rec: Row): NamedLocationChange | null {
  const verb = OPERATION.exec(r.operation)?.[1].toLowerCase() as NamedLocationChange["verb"] | undefined;
  if (!verb) return null;
  const target = r.targets[0];
  const targetName = target?.name || target?.id || "";
  const props = modifiedProperties(rec);
  const before = verb === "add" ? null : side(props, "oldValue", targetName) || undefined;
  const after = verb === "delete" ? null : side(props, "newValue", targetName) || undefined;
  if (!before && !after) return null;
  const name = (after ?? before)!.name;
  const loosens =
    !!after?.trusted && (verb === "add" || !before?.trusted || widens(before.cidrs, after.cidrs));
  return {
    record: {
      key: (target?.id || name).toLowerCase(),
      at: isoTime(r.time),
      ...(before !== undefined ? { before } : {}),
      ...(after !== undefined ? { after } : {}),
    },
    verb,
    loosens,
    id: target?.id ?? "",
  };
}

const rangesText = (def: NamedLocationDef): string =>
  def.cidrs.slice(0, RANGES_SHOWN_MAX).join(", ") +
  (def.cidrs.length > RANGES_SHOWN_MAX ? ` +${def.cidrs.length - RANGES_SHOWN_MAX} more` : "");

export interface NamedLocationGrade {
  change: NamedLocationChange;
  posture: string;
  infinitive: string;
  object: string;
  words: string;
  severity: Severity;
  mitre: string[];
}

export function gradeNamedLocationChange(change: NamedLocationChange): NamedLocationGrade {
  const { verb, loosens, record } = change;
  const def = (record.after ?? record.before)!;
  const kind = def.trusted ? "a trusted named location" : "a named location";
  const [posture, infinitive] = loosens
    ? verb === "add"
      ? [`adds ${kind}`, `add ${kind}`]
      : ["trusts or widens a named location", "trust or widen a named location"]
    : [`${verb}s ${kind}`, `${verb} ${kind}`];
  return {
    change,
    posture,
    infinitive,
    object: `"${def.name}"`,
    words: `${def.trusted ? "trusted; " : "not trusted; "}${rangesText(def)}`,
    severity: loosens ? "Medium" : "Low",
    mitre: loosens ? ["T1556.009"] : [],
  };
}

/** The ledger records a batch of audit records states: successful changes only. */
export function namedLocationRecordOf(r: EntraAuditRecord, rec: Row): NamedLocationRecord | null {
  return r.outcome === "success" ? (namedLocationChange(r, rec)?.record ?? null) : null;
}
