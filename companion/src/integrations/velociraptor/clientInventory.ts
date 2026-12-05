// The enrolled-client INVENTORY primitives (issue #70): the client-id shape, the normalized record
// the Companion persists per endpoint, and the host → record matcher the collect paths resolve
// against. Pure — no config, subprocess, or API-client dependency.

import { shortHostKey } from "../../analysis/hostShortKey.js";

export const CLIENT_RE = /^C\.[A-Za-z0-9]+$/; // valid Velociraptor client id
export const HUNT_RE = /^H\.[A-Za-z0-9]+$/; // valid hunt id
export const FLOW_RE = /^F\.[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$/; // flow id; hunt-launched flows carry a ".H" suffix (F.<base>.H)

// One enrolled endpoint as the Companion records it in the persisted client INVENTORY (issue #70).
export interface VeloClientRecord {
  clientId: string;
  hostname: string;
  fqdn: string;
  lastSeen?: string;
  /**
   * The Velociraptor labels on this client, if it carries any.
   *
   * OMITTED WHEN EMPTY, like lastSeen. The inventory is a snapshot of up to 100,000 clients that
   * is written to disk, and most of a fleet carries no label at all; an always-present `[]` would
   * put 100,000 empty arrays in the file to say nothing. Read it as `record.labels ?? []`.
   */
  labels?: string[];
}

// Normalize one `clients()` row → a record (or null if it has no usable client id). Casing-tolerant:
// `client_id`/`ClientId`, and `os_info.hostname`/`os_info.Hostname` (+ `fqdn`/`Fqdn`) differ across
// Velociraptor versions and depending on whether the VQL aliases the columns.
export function normalizeClientRow(row: unknown): VeloClientRecord | null {
  const r = (row ?? {}) as {
    client_id?: unknown;
    ClientId?: unknown;
    os_info?: Record<string, unknown>;
    OsInfo?: Record<string, unknown>;
    last_seen_at?: unknown;
    LastSeen?: unknown;
    labels?: unknown;
    Labels?: unknown;
  };
  const clientId = String(r.client_id ?? r.ClientId ?? "");
  if (!CLIENT_RE.test(clientId)) return null;
  const os = r.os_info ?? r.OsInfo ?? {};
  const hostname = String(os.hostname ?? os.Hostname ?? "").trim();
  const fqdn = String(os.fqdn ?? os.Fqdn ?? "").trim();
  const last = r.last_seen_at ?? r.LastSeen;
  const labels = normalizeLabels(r.labels ?? r.Labels);
  return {
    clientId,
    hostname,
    fqdn,
    ...(last != null && last !== "" ? { lastSeen: String(last) } : {}),
    ...(labels.length ? { labels } : {}),
  };
}

// A clients() `labels` cell → the trimmed, deduped, non-empty label names on that client. Anything
// that is not an array (an older server omits the column entirely) reads as no labels.
function normalizeLabels(cell: unknown): string[] {
  if (!Array.isArray(cell)) return [];
  const out: string[] = [];
  for (const raw of cell) {
    const label = String(raw ?? "").trim();
    if (label && !out.includes(label)) out.push(label);
  }
  return out;
}

// Pure: every distinct client id a host name could mean — exact hostname/FQDN matches, else every
// short-host-key match (the same two passes as matchClient). More than one id means the name is ambiguous.
// An address is its own key (hostShortKey.ts), so an IP target never meets another address (#3331).
export function hostClientIds(records: readonly VeloClientRecord[], host: string): string[] {
  const target = String(host || "")
    .trim()
    .toLowerCase();
  if (!target) return [];
  const valid = (records ?? []).filter((r) => r && CLIENT_RE.test(r.clientId));
  const lc = (s: string) => String(s ?? "").toLowerCase();
  const exact = valid.filter((r) => lc(r.hostname) === target || lc(r.fqdn) === target);
  const hits = exact.length ? exact : valid.filter((r) => sameShortHost(r, shortHostKey(target)));
  return [...new Set(hits.map((r) => r.clientId))];
}

// Pure: the best client record for a target host, from the inventory. Robust to the two real-world
// mismatches that make a naive `clients(search='host:<fqdn>')` miss: the client enrolled with its
// SHORT name while the case asset is an FQDN (or vice-versa). Exact full match (hostname or FQDN) wins
// over a short-host-key match; case-insensitive. An address is never cut at its first dot, so an IP
// target only ever matches that exact address (#3331). Returns undefined when nothing matches.
export function matchClient(
  records: readonly VeloClientRecord[],
  host: string,
): VeloClientRecord | undefined {
  const target = String(host || "")
    .trim()
    .toLowerCase();
  if (!target) return undefined;
  const valid = (records ?? []).filter((r) => r && CLIENT_RE.test(r.clientId));
  // Pass 1: exact full match on hostname or FQDN (the safest disambiguation).
  for (const r of valid) if (r.hostname.toLowerCase() === target || r.fqdn.toLowerCase() === target) return r;
  // Pass 2: first-label match either way ("WIN11" ↔ "WIN11.windomain.local").
  // The label comes from shortHostKey, which keeps an address whole (#3331).
  const targetShort = shortHostKey(target);
  return valid.find((r) => sameShortHost(r, targetShort));
}

/** Whether a record's hostname or FQDN has the given (non-empty) short host key. */
function sameShortHost(r: VeloClientRecord, short: string): boolean {
  if (!short) return false;
  return shortHostKey(r.hostname) === short || shortHostKey(r.fqdn) === short;
}
