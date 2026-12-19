import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import type { ServedLocation } from "./servedLocation.js";
import { hostKey, keyOf, mapRequestPath, servedExposure } from "./servedExposure.js";
import { isLabProduced } from "./labIntel.js";

// Which successful fetches a served-location declaration brings up from the super-timeline (#3921).
// The rules only; servedFetchPromote.ts does the reads and the write.
//
// A combined access log grades a 2xx request Info, so it lives only in the super-timeline and the
// Web Data Exposure panel, which reads the forensic timeline, never sees a fetch. The user's decision
// (option A, limited): when a location is declared, or an access log is imported for a host that has
// one, promote that host's successful fetches of the panel's LISTED resources — paths with file
// evidence under the declared root — at Low. Never ordinary site traffic: a row counts only when the
// panel's own path contract maps it to a listed resource, so a root prefix (`/`) promotes nothing
// else. A directory request is not promoted (its index-file resolution is a guess about which page
// was served, and an index page is ordinary site traffic).

/** Rows promoted per action (one declaration, or one import), across every location it covers. */
export const SERVED_PROMOTE_MAX = 200;
/** Resource names searched per action. */
export const SERVED_KEYS_MAX = 100;
/** Super-timeline rows read per resource name at most. */
export const SERVED_SCAN_ROWS = 5_000;

/** The provenance marker on a promoted row: which declaration brought it up. */
export const servedFetchMarker = (l: Pick<ServedLocation, "host" | "urlPrefix">): string =>
  `[served location: ${l.host} ${l.urlPrefix || "/"}]`;

export interface ListedResources {
  /** Resource keys (folded by the location's case policy) the panel lists. */
  keys: ReadonlySet<string>;
  /** Search terms for the store's text query: each resource's file name, plain and URL-encoded. */
  terms: string[];
}

/** The panel's listed resources for a location, and the terms that find requests for them. */
export function listedResources(state: InvestigationState, location: ServedLocation): ListedResources {
  const [exposure] = servedExposure(state, [location]).locations;
  const sensitive = new Set(location.sensitive.map((p) => keyOf(location, p)));
  const resources = [...exposure.resources].sort(
    (a, b) =>
      Number(sensitive.has(keyOf(location, b.relativePath))) -
        Number(sensitive.has(keyOf(location, a.relativePath))) ||
      a.relativePath.localeCompare(b.relativePath),
  );
  const terms: string[] = [];
  for (const r of resources) {
    const name = r.relativePath.split("/").pop() ?? "";
    if (!name) continue;
    for (const t of [name, encodeURIComponent(name)]) {
      const lower = t.toLowerCase();
      if (!terms.includes(lower)) terms.push(lower);
    }
  }
  return { keys: new Set(resources.map((r) => keyOf(location, r.relativePath))), terms };
}

/** The listed resource a raw row is a successful fetch of, or null. Every clause is structural. */
export function fetchedResource(
  location: ServedLocation,
  keys: ReadonlySet<string>,
  row: ForensicEvent,
): string | null {
  const web = row.canonical?.web;
  if (!web || row.severity !== "Info" || isLabProduced(row)) return null;
  if (hostKey(row.asset ?? "") !== hostKey(location.host)) return null;
  const status = web.statusCode;
  if (status === undefined || status < 200 || status > 299) return null;
  if (!Number.isFinite(Date.parse(row.timestamp))) return null;
  const mapped = mapRequestPath(location, web.target ?? "", web.host);
  if (!mapped.ok || mapped.directory) return null;
  const k = keyOf(location, mapped.relative);
  return keys.has(k) ? k : null;
}

export interface ServedPromotionPlan {
  /** The rows to promote, graded Low. */
  rows: ForensicEvent[];
  /** Every qualifying row the case does not hold yet (the "of M" in the disclosure). */
  eligible: number;
}

/**
 * Round-robin across resources, earliest first within each, so a cap still brings up a fetch of
 * every resource before a second fetch of any.
 */
export function planServedPromotion(
  byResource: ReadonlyMap<string, readonly ForensicEvent[]>,
  cap: number,
): ServedPromotionPlan {
  const queues = [...byResource.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, rows]) =>
      [...rows].sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.id.localeCompare(b.id)),
    );
  const eligible = queues.reduce((n, q) => n + q.length, 0);
  const rows: ForensicEvent[] = [];
  const limit = Math.max(0, cap);
  for (let i = 0; rows.length < limit && queues.some((q) => i < q.length); i += 1)
    for (const q of queues) {
      if (rows.length >= limit) break;
      if (i < q.length) rows.push({ ...q[i], severity: "Low" });
    }
  return { rows, eligible };
}
