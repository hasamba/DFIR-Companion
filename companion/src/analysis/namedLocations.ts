// The case's Conditional Access named-location ledger (#4011): what each named location covered,
// and whether it was trusted, at each change the Entra audit log records. Modelled on the
// principal-name ledger (#2490): a small fact table on the state, unioned on every merge, read by
// the address labels (namedLocationCarry.ts) and the MFA-skip pass (namedLocationMfaSkip.ts).
// Shared layer: stateTypes names the type and stateMerge unions it, so nothing here imports ingest.

import { BlockList, isIP } from "node:net";

export interface NamedLocationDef {
  name: string;
  trusted: boolean;
  cidrs: string[];
}

export interface NamedLocationRecord {
  /** The location's object id, else its lower-cased name. */
  key: string;
  /** When the change was recorded (ISO). */
  at: string;
  /** The definition before the change: null = did not exist; absent = the record does not say. */
  before?: NamedLocationDef | null;
  /** The definition after it: null = deleted; absent = the record does not say. */
  after?: NamedLocationDef | null;
}

export type NamedLocationLedger = { namedLocations?: NamedLocationRecord[] };

export interface NamedLocationHit {
  name: string;
  trusted: boolean;
  key: string;
}

export const NAMED_LOCATION_RECORDS_MAX = 2_000;
export const NAMED_LOCATION_CIDRS_MAX = 500;
const NAME_MAX = 64;
// Controls, format characters, and the characters the row label is built from.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff[\]()"]/g;

/** The name as a row shows it: adversary-controlled, so one line, bounded, no label syntax. */
export function cleanLocationName(raw: string): string {
  const t = raw.replace(UNSAFE, " ").replace(/\s+/g, " ").trim();
  return t.length > NAME_MAX ? `${t.slice(0, NAME_MAX - 1)}…` : t;
}

export interface Cidr {
  address: string;
  prefix: number;
  family: "ipv4" | "ipv6";
}

export function parseCidr(text: string): Cidr | null {
  const [address, bits, extra] = text.trim().split("/");
  const version = isIP(address ?? "");
  if (!version || extra !== undefined) return null;
  const max = version === 4 ? 32 : 128;
  const prefix = bits === undefined ? max : Number(bits);
  if (bits === "" || !Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  return { address, prefix, family: version === 4 ? "ipv4" : "ipv6" };
}

function blockListOf(cidrs: readonly string[]): BlockList {
  const list = new BlockList();
  for (const c of cidrs.map(parseCidr)) if (c) list.addSubnet(c.address, c.prefix, c.family);
  return list;
}

/** True when `after` covers an address range `before` did not. */
export function widens(before: readonly string[], after: readonly string[]): boolean {
  const had = before.map(parseCidr).filter((c): c is Cidr => c !== null);
  return after.some((text) => {
    const c = parseCidr(text);
    return (
      !!c &&
      !had.some(
        (b) =>
          b.family === c.family &&
          b.prefix <= c.prefix &&
          blockListOf([`${b.address}/${b.prefix}`]).check(c.address, c.family),
      )
    );
  });
}

const defOf = (v: NamedLocationDef | null | undefined): NamedLocationDef | null | undefined =>
  v
    ? {
        name: cleanLocationName(String(v.name ?? "")),
        trusted: v.trusted === true,
        cidrs: (Array.isArray(v.cidrs) ? v.cidrs : [])
          .filter((c) => typeof c === "string" && parseCidr(c))
          .slice(0, NAMED_LOCATION_CIDRS_MAX),
      }
    : v;

/** Union two ledgers, one record per distinct change. */
export function mergeNamedLocations(
  a: readonly NamedLocationRecord[] = [],
  b: readonly NamedLocationRecord[] = [],
): NamedLocationRecord[] {
  const out = new Map<string, NamedLocationRecord>();
  for (const r of [...a, ...b]) {
    if (typeof r?.key !== "string" || !r.key || typeof r.at !== "string") continue;
    const before = defOf(r.before);
    const after = defOf(r.after);
    const record: NamedLocationRecord = {
      key: r.key.toLowerCase(),
      at: r.at,
      ...(before !== undefined ? { before } : {}),
      ...(after !== undefined ? { after } : {}),
    };
    const id = JSON.stringify(record);
    if (!out.has(id) && out.size < NAMED_LOCATION_RECORDS_MAX) out.set(id, record);
  }
  return [...out.values()];
}

/** True when the ledger says something different. Content, not identity. */
export function namedLocationLedgerChanged(before: NamedLocationLedger, after: NamedLocationLedger): boolean {
  return JSON.stringify(before.namedLocations ?? []) !== JSON.stringify(after.namedLocations ?? []);
}

// The definition in force at `at`: the latest change at or before it, else what the first later
// change says it replaced. An undated reader gets the latest definition.
function inForce(history: readonly NamedLocationRecord[], at: number): NamedLocationDef | null {
  if (!Number.isFinite(at)) return history[history.length - 1]?.after ?? null;
  let latest: NamedLocationRecord | undefined;
  for (const r of history) if (Date.parse(r.at) <= at) latest = r;
  if (latest) return latest.after ?? null;
  return history[0]?.before ?? null;
}

/** The named locations an address fell in at a given time; trusted ones first. */
export function namedLocationLookup(
  ledger: readonly NamedLocationRecord[] = [],
): (address: string, at: string) => NamedLocationHit[] {
  const byKey = new Map<string, NamedLocationRecord[]>();
  for (const r of ledger) byKey.set(r.key, [...(byKey.get(r.key) ?? []), r]);
  for (const history of byKey.values()) history.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  const lists = new Map<NamedLocationDef, BlockList>();
  return (address, at) => {
    const version = isIP(address);
    if (!version) return [];
    const hits: NamedLocationHit[] = [];
    for (const [key, history] of byKey) {
      const def = inForce(history, Date.parse(at));
      if (!def) continue;
      const list = lists.get(def) ?? blockListOf(def.cidrs);
      lists.set(def, list);
      if (list.check(address, version === 4 ? "ipv4" : "ipv6"))
        hits.push({ key, name: def.name, trusted: def.trusted });
    }
    return hits.sort((a, b) => Number(b.trusted) - Number(a.trusted) || a.name.localeCompare(b.name));
  };
}

/** `203.0.113.20 (trusted named location "branch egress")`. */
export function namedLocationLabel(address: string, hit: Pick<NamedLocationHit, "name" | "trusted">): string {
  return `${address} (${hit.trusted ? "trusted " : ""}named location "${hit.name}")`;
}
