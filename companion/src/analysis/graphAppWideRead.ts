// An application that signs in to Microsoft Graph as itself (no user) and reads several people's
// mailboxes, drives and sites within an hour: one summary row per application.
//
// graphBulkRead.ts needs 50 single messages or downloads from one reader, so an app that only goes
// from mailbox to mailbox and from site to site, listing what is there, stayed Info. What is counted
// here is the number of different PLACES, not of requests.
//
// Mail services, backup and e-discovery products do this for a living, so one kind alone (mail only,
// or files only) is Low, and only mail and files together are Medium. entraAppCredentialRead.ts makes
// it High when the app was given a new secret or certificate shortly before. The bar comes from one
// simulated intrusion; how often a product of this kind crosses it in a large tenant is not known.
//
// Counted in half-hour buckets, two neighbours at a time, so records may come in any order. Bounded:
// PLACES_MAX places of one kind per bucket (the row then shows "100+") and HELD_MAX over the import;
// past the second a row says so. An app is kept only with a place, so HELD_MAX bounds the apps too. Counts inside one import, as graphBulkRead.ts does. Pure.

import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { GRAPH_ACTIVITY_SOURCE, statusClass, type GraphRequest } from "./graphActivityRecord.js";
import { cleanIp, normalizeTime, oneLine, type SiemEvent } from "./siemImport.js";

/** Different mailboxes, drives and sites within an hour. */
export const APP_WIDE_READ_MIN = 5;
const BUCKET_MS = 30 * 60_000;
const PLACES_MAX = 100;
const HELD_MAX = 500_000;
const IPS_MAX = 5;

const KINDS = ["mailbox", "personal drive", "drive", "site"] as const;
type PlaceKind = (typeof KINDS)[number];
const PLURAL: Record<PlaceKind, string> = {
  mailbox: "mailboxes",
  "personal drive": "personal drives",
  drive: "drives",
  site: "sites",
};

// The API version is optional: one table keeps it in the path, the other may not.
const PLACES: ReadonlyArray<{ kind: PlaceKind; re: RegExp }> = [
  {
    kind: "mailbox",
    re: /^(?:\/(?:v1\.0|beta))?\/users(?:\/|\(')([^/')]+)(?:'\))?\/(?:messages|mailfolders)\b/i,
  },
  { kind: "personal drive", re: /^(?:\/(?:v1\.0|beta))?\/users(?:\/|\(')([^/')]+)(?:'\))?\/drives?\b/i },
  { kind: "drive", re: /^(?:\/(?:v1\.0|beta))?\/drives\/([^/]+)\/(?:root|items|list)\b/i },
  { kind: "site", re: /^(?:\/(?:v1\.0|beta))?\/sites\/([^/]+)\/(?:drives?|lists|pages|onenote)\b/i },
];

interface Bucket {
  places: Map<string, PlaceKind>; // by kind and id
  perKind: Partial<Record<PlaceKind, number>>;
  first: number;
  last: number;
}

interface App {
  tenantId: string;
  appId: string;
  servicePrincipalId: string;
  ips: Set<string>;
  buckets: Map<number, Bucket>;
}

export interface AppWideReadCounter {
  note(request: GraphRequest): void;
  finish(): SiemEvent[];
}

function placeOf(path: string): { kind: PlaceKind; id: string } | null {
  for (const { kind, re } of PLACES) {
    const id = re.exec(path)?.[1];
    if (id) return { kind, id: id.toLowerCase() };
  }
  return null;
}

/** The buckets that belong to an hour in which the app reached the bar. */
function busyBuckets(app: App): Bucket[] {
  const busy = new Set<number>();
  for (const [slot, bucket] of app.buckets) {
    const next = app.buckets.get(slot + 1);
    const both = new Set([...bucket.places.keys(), ...(next?.places.keys() ?? [])]);
    if (both.size < APP_WIDE_READ_MIN) continue;
    busy.add(slot);
    if (next && bucket.places.size < APP_WIDE_READ_MIN) busy.add(slot + 1);
  }
  return [...busy].sort((a, b) => a - b).map((slot) => app.buckets.get(slot)!);
}

const iso = (ms: number): string => new Date(ms).toISOString();

function countWords(places: ReadonlyMap<string, PlaceKind>, buckets: readonly Bucket[]): string {
  const parts = KINDS.flatMap((kind) => {
    const n = [...places.values()].filter((k) => k === kind).length;
    const capped = buckets.some((b) => (b.perKind[kind] ?? 0) >= PLACES_MAX);
    return n ? [`${n}${capped ? "+" : ""} ${n === 1 ? kind : PLURAL[kind]}`] : [];
  });
  return parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : (parts[0] ?? "");
}

function summaryRow(app: App, buckets: readonly Bucket[]): SiemEvent {
  const places = new Map(buckets.flatMap((b) => [...b.places]));
  const kinds = new Set(places.values());
  const mail = kinds.has("mailbox");
  const files = kinds.size > (mail ? 1 : 0);
  // The buckets are in time order: the first holds the earliest read, the last one the latest.
  const first = iso(buckets[0].first);
  const last = iso(buckets[buckets.length - 1].last);
  const id = app.appId || app.servicePrincipalId;
  const key = boundedAggKey(`graph-app-wide|${app.tenantId}|${id}|${first}`.toLowerCase());
  const from = app.ips.size ? ` from ${[...app.ips].sort().join(", ")}` : "";
  return {
    timestamp: first,
    ...(last !== first ? { endTimestamp: last } : {}),
    description: boundedTextTo(
      oneLine(`Graph API app ${id} read ${countWords(places, buckets)} on its own, without a user${from}`),
      600,
    ),
    severity: mail && files ? "Medium" : "Low",
    mitreTechniques: [
      ...(mail ? ["T1114.002"] : []),
      ...(kinds.has("site") ? ["T1213.002"] : []),
      ...(kinds.has("drive") || kinds.has("personal drive") ? ["T1530"] : []),
    ],
    id: key,
    aggKey: key,
    count: 1,
    message: boundedTextTo(
      oneLine(
        `App ${id}${app.servicePrincipalId ? `, service principal ${app.servicePrincipalId}` : ""}; ` +
          `${APP_WIDE_READ_MIN} or more different places within an hour, first ${first}, last ${last}; ` +
          `one drive can be counted twice, by its owner and by its own id. ` +
          `A mail, backup or e-discovery service reads this way too: check what the app is for, its address, ` +
          `and whether it was given a new secret. Places: ${[...places.keys()].sort().join(", ")}`,
      ),
      2000,
    ),
    sources: [GRAPH_ACTIVITY_SOURCE],
    canonical: createCanonicalEvent({
      event: { category: "cloud", type: "graph-app-wide-read", outcome: "success" },
      time: { observed: first, normalized: first },
      entraAppRead: { spId: app.servicePrincipalId, appId: app.appId },
      evidence: { rawRecords: [{ source: "graph-activity", locator: `app:${id}` }] },
      producer: {
        importer: "graph-activity",
        parserVersion: "1",
        mappingVersion: "graph-app-wide-read-v1",
        ruleVersions: ["graph-app-wide-read-v1"],
      },
    }),
  };
}

function uncheckedRow(count: number): SiemEvent {
  return {
    timestamp: "",
    description: `Graph API app check: ${count} request(s) were not checked for apps that read many mailboxes and sites, because this import holds too many`,
    severity: "Low",
    mitreTechniques: [],
    id: "graph-app-wide|unchecked",
    aggKey: "graph-app-wide|unchecked",
    count: 1,
    sources: [GRAPH_ACTIVITY_SOURCE],
  };
}

/** A bounded accumulator: requests in any order, from one file or from a stream batch by batch. */
export function createAppWideReadCounter(heldMax: number = HELD_MAX): AppWideReadCounter {
  const apps = new Map<string, App>();
  let held = 0;
  let unchecked = 0;
  return {
    note(r) {
      const id = (r.appId || r.servicePrincipalId).toLowerCase();
      if (!id || r.userId || r.method !== "GET" || statusClass(r.status) !== "ok") return;
      const place = placeOf(r.path);
      const time = place ? Date.parse(normalizeTime(r.time)) : Number.NaN;
      if (!place || !Number.isFinite(time)) return;
      const appKey = `${r.tenantId.toLowerCase()}|${id}`;
      const app: App = apps.get(appKey) ?? {
        tenantId: r.tenantId,
        appId: r.appId,
        servicePrincipalId: r.servicePrincipalId,
        ips: new Set(),
        buckets: new Map(),
      };
      const slot = Math.floor(time / BUCKET_MS);
      const bucket: Bucket = app.buckets.get(slot) ?? {
        places: new Map(),
        perKind: {},
        first: time,
        last: time,
      };
      const key = `${place.kind} ${place.id}`;
      if (!bucket.places.has(key)) {
        if (held >= heldMax) {
          unchecked += 1;
          return;
        }
        const same = bucket.perKind[place.kind] ?? 0;
        if (same < PLACES_MAX) {
          bucket.places.set(key, place.kind);
          bucket.perKind[place.kind] = same + 1;
          held += 1;
        }
      }
      // Only now, with a place held: an app refused by the limit leaves nothing behind (#4127).
      apps.set(appKey, app);
      app.buckets.set(slot, {
        ...bucket,
        first: Math.min(bucket.first, time),
        last: Math.max(bucket.last, time),
      });
      const ip = cleanIp(r.ip);
      if (ip && app.ips.size < IPS_MAX) app.ips.add(ip);
    },
    finish() {
      const rows = [...apps.values()].flatMap((app) => {
        const busy = busyBuckets(app);
        return busy.length ? [summaryRow(app, busy)] : [];
      });
      return [
        ...rows.sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.id.localeCompare(b.id)),
        ...(unchecked ? [uncheckedRow(unchecked)] : []),
      ];
    },
  };
}
