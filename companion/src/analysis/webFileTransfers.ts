// Many DIFFERENT server files named in requests to one web page, by one client, within minutes. The
// upload or download page of a web shell looks like this: `up.aspx?p=C:\Data\payroll.xlsx`, again and
// again. Each request alone is an ordinary 200, and the importers fold requests that differ only in
// their query into one row, so neither the pattern nor the file names showed.
//
// What counts is a query value that is a full path ON THE SERVER: a drive path, a network share, or a
// path under a Linux system folder. Sites pass pages, ids and links in their queries, not those, so ten
// different ones in ten minutes is rare. A web file manager or a server admin panel can do it too,
// which is why the row is Medium and says only what the log shows: which files were NAMED in GET or
// POST requests, never that their content was sent.
//
// It reads the mapped rows (`canonical.web`), so every web log importer can feed it, and it runs before
// the row limit. Its rows are added AFTER the limit under their own bound, as the command bursts are.

import { aggregateEvents } from "./eventAggregate.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { breakHashRuns, showToken } from "./recordIdentity.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";
import type { Severity } from "./stateTypes.js";

export const TRANSFER_FILES = 10;
export const TRANSFER_WINDOW_MS = 10 * 60_000;
/** Runs closer together than this are one session, reported once. */
export const TRANSFER_JOIN_MS = 30 * 60_000;
export const TRANSFER_ROWS_MAX = 64;
/** Files listed in one row's details; the row says how many more there were. */
export const TRANSFER_FILES_LISTED = 1000;
/** Characters of one row's file list. A path can be long, so the count alone is no bound. */
export const TRANSFER_LIST_MAX = 60_000;
/** Files held for one import; past it a row says so. */
export const TRANSFER_HELD_MAX = 100_000;
// One file asked for again within this is held as its first and last request. A window is longer than
// this, so a window that holds any request between those two holds one of them as well.
const REPEAT_MS = TRANSFER_WINDOW_MS / 2;
const TARGET_KEPT = 2048;
const LOCATORS_MAX = 50;
const DESCRIPTION_MAX = 600;
const NAMES_SHOWN = 8;
const NAME_SHOWN_MAX = 60;
const PAGE_SHOWN_MAX = 160;
const HOST_SHOWN_MAX = 120;
const PATH_LISTED_MAX = 260;

const SERVER_PATH_RE =
  /^(?:[a-z]:[\\/][^\\/]|\\\\[^\\/]+[\\/][^\\/]+[\\/][^\\/]|\/(?:etc|var|tmp|root|opt|usr|proc|srv|mnt)\/[^/]|\/home\/[^/]+\/[^/]+\/[^/])/i;
// Names shown first, and listed whatever the length: password stores and keys, then settings, backups
// and the files browsers keep passwords in.
const RANKS: readonly RegExp[] = [
  /lsass|ntds|\.dmp\b|\.kdbx?\b|\.kirbi\b|\bid_(?:rsa|dsa|ecdsa|ed25519)|\bshadow$|(?:^|[\\/_])(?:sam|security|system)(?:\.(?:hive?|sav|save|bak))?$/i,
  /login data|credential|\.(?:pfx|p12|pem|key|sql|bak)\b|web\.config|appsettings|kubeconfig|\.env\b/i,
];
const METHODS: ReadonlySet<string> = new Set(["GET", "POST", "PUT"]);

interface Transfer {
  time: number;
  file: string;
  key: string;
  record: { source: string; locator: string };
}

interface Repeats {
  first: Transfer;
  last: Transfer;
}

interface Page {
  method: string;
  page: string;
  client: string;
  host: string;
  asset: string;
  files: Map<string, Repeats>;
}

export interface WebFileTransfersMeta {
  source?: string; // stamped on the row's `sources`; unset, the import names its own
  importer: string; // canonical.producer.importer
  heldMax?: number;
}

export interface WebFileTransfers {
  note(row: MappedEvent): void;
  /** The summary rows, earliest first, bounded by TRANSFER_ROWS_MAX plus two notes. */
  rows(): MappedEvent[];
}

const decode = (v: string): string => {
  try {
    return decodeURIComponent(v);
  } catch {
    return v;
  }
};

/** The query values that are full paths on the server. */
function serverFilesOf(target: string): string[] {
  const parts = target.split("#")[0].split("?").slice(1).join("?").split("&");
  // The importers keep this much of an address: the end of the last value may be missing.
  if (target.length >= TARGET_KEPT) parts.pop();
  return parts
    .map((part) => {
      const once = decode(part.slice(part.indexOf("=") + 1).replace(/\+/g, " ")).trim();
      // Decoded again only when that is what makes it a path: a file name can hold a real `%20`.
      return SERVER_PATH_RE.test(once) ? once : decode(once).trim();
    })
    .filter((value) => SERVER_PATH_RE.test(value));
}

const isWindowsPath = (file: string): boolean => !file.startsWith("/");
const shown = (text: string): string => breakHashRuns(showToken(text)).replace(/\s+/g, " ").trim();
const tail = (text: string, max: number): string =>
  text.length <= max ? text : `…${text.slice(text.length - max + 1)}`;
const iso = (time: number): string => new Date(time).toISOString();

/** The members of every window that qualifies, joined into sessions. `all` is in time order. */
function sessions(all: readonly Transfer[]): Transfer[][] {
  const held = new Map<string, number>();
  const spans: Array<{ from: number; to: number }> = [];
  let from = 0;
  all.forEach((t, to) => {
    held.set(t.key, (held.get(t.key) ?? 0) + 1);
    for (; t.time - all[from].time > TRANSFER_WINDOW_MS; from += 1) {
      const n = (held.get(all[from].key) ?? 1) - 1;
      if (n) held.set(all[from].key, n);
      else held.delete(all[from].key);
    }
    if (held.size < TRANSFER_FILES) return;
    const last = spans.at(-1);
    if (last && all[from].time - all[last.to].time <= TRANSFER_JOIN_MS) last.to = to;
    else spans.push({ from, to });
  });
  return spans.map((s) => all.slice(s.from, s.to + 1));
}

/** Each file once, at its first request. */
function distinctFiles(members: readonly Transfer[]): Transfer[] {
  const first = new Map<string, Transfer>();
  for (const m of members) if (!first.has(m.key)) first.set(m.key, m);
  return [...first.values()];
}

const rankOf = (f: Transfer): number => {
  const at = RANKS.findIndex((re) => re.test(f.file));
  return at < 0 ? RANKS.length : at;
};

/** The most telling files first, each group in time order. */
const byRank = (files: readonly Transfer[]): Transfer[] =>
  files
    .map((f) => ({ f, rank: rankOf(f) }))
    .sort((a, b) => a.rank - b.rank)
    .map((x) => x.f);

function namesShown(files: readonly Transfer[], room: number): string {
  const names = byRank(files)
    .slice(0, NAMES_SHOWN)
    .map((f) => tail(shown(f.file.split(/[\\/]/).filter(Boolean).pop() ?? ""), NAME_SHOWN_MAX));
  const list = (n: number): string => {
    const more = files.length - n;
    return [...names.slice(0, n), ...(more > 0 ? [`${more} more`] : [])].join(", ");
  };
  let n = names.length;
  while (n > 0 && list(n).length > room) n -= 1;
  return list(n);
}

const LIST_HEAD = "Files named in the requests, each with the time of its first request (UTC):";
const LIST_ROOM = TRANSFER_LIST_MAX - LIST_HEAD.length - 40; // 40: the "N more files not listed" line

/** The files with their times, in time order. What does not fit is the least telling, and is counted. */
function fileList(files: readonly Transfer[]): string {
  const lineOf = (f: Transfer): string =>
    `${iso(f.time).slice(0, 19).replace("T", " ")} ${tail(shown(f.file), PATH_LISTED_MAX)}`;
  const kept = new Map<Transfer, string>();
  let used = 0;
  for (const f of byRank(files).slice(0, TRANSFER_FILES_LISTED)) {
    const line = lineOf(f);
    if (used + line.length + 1 > LIST_ROOM) break;
    used += line.length + 1;
    kept.set(f, line);
  }
  const more = files.length - kept.size;
  return [
    LIST_HEAD,
    ...files.flatMap((f) => kept.get(f) ?? []),
    ...(more > 0 ? [`${more} more file${more === 1 ? "" : "s"} not listed`] : []),
  ].join("\n");
}

function transferRow(p: Page, members: readonly Transfer[], meta: WebFileTransfersMeta): MappedEvent {
  const files = distinctFiles(members);
  const start = iso(members[0].time);
  const end = iso(members[members.length - 1].time);
  const host = p.host ? ` (host ${boundedTextTo(shown(p.host), HOST_SHOWN_MAX)})` : "";
  const from = p.client
    ? ` from ${p.client}`
    : " from one or more clients (this log gives no client address)";
  const lead =
    `Web file transfer: ${files.length} different server files named in ${p.method} requests to ` +
    `${boundedTextTo(shown(p.page), PAGE_SHOWN_MAX)}${from}${host} ` +
    `between ${start} and ${end} `;
  const names = namesShown(files, DESCRIPTION_MAX - lead.length - "[files: ]".length);
  return {
    timestamp: start,
    description: boundedTextTo(`${lead}[files: ${names}]`, DESCRIPTION_MAX),
    severity: "Medium",
    // A page that takes server paths works as a web shell; then what the requests look like: files read
    // from the server, or tools and loot written to it.
    mitre: ["T1505.003", p.method === "GET" ? "T1005" : "T1105"],
    message: fileList(files),
    ...(p.client ? { srcIp: p.client } : {}),
    ...(p.asset ? { asset: p.asset } : {}),
    aggKey: boundedAggKey(
      `web-file-transfer|${p.method}|${p.client}|${start}|${p.asset}|${p.host}|${p.page}`,
    ),
    ...(meta.source ? { sources: [meta.source] } : {}),
    canonical: createCanonicalEvent({
      event: { category: "network", type: "web-file-transfer", outcome: "pattern" },
      ...(p.client ? { network: { source: { address: p.client, provenance: "edge-observed" } } } : {}),
      time: { observed: start, normalized: start },
      evidence: {
        rawRecords: files.slice(0, LOCATORS_MAX).map((f) => f.record),
      },
      producer: {
        importer: meta.importer,
        parserVersion: "1",
        mappingVersion: "web-file-transfer-v1",
        ruleVersions: ["web-file-transfer-v1"],
      },
    }),
  };
}

function noteRow(kind: string, severity: Severity, description: string, source?: string): MappedEvent {
  return {
    timestamp: "",
    description,
    severity,
    mitre: [],
    aggKey: `web-file-transfer|${kind}|${description}`,
    ...(source ? { sources: [source] } : {}),
  };
}

export function createWebFileTransfers(meta: WebFileTransfersMeta): WebFileTransfers {
  const pages = new Map<string, Page>();
  const heldMax = meta.heldMax ?? TRANSFER_HELD_MAX;
  let held = 0;
  let unchecked = 0;
  return {
    note(row) {
      const web = row.canonical?.web;
      const status = web?.statusCode ?? 0;
      if (!web?.target?.includes("?") || status < 200 || status > 299) return;
      const method = web.method.toUpperCase();
      const time = Date.parse(row.timestamp);
      if (!METHODS.has(method) || !Number.isFinite(time)) return;
      const files = serverFilesOf(web.target);
      if (!files.length) return;
      const page = web.target.split("?")[0];
      const client = row.srcIp ?? "";
      const host = web.host ?? "";
      const asset = row.asset ?? "";
      const pageKey = JSON.stringify([method, client, host.toLowerCase(), asset.toLowerCase(), page]);
      const p = pages.get(pageKey) ?? { method, page, client, host, asset, files: new Map() };
      const raw = row.canonical?.evidence.rawRecords[0];
      const record = { source: raw?.source ?? meta.importer, locator: raw?.locator ?? "" };
      let full = false;
      for (const file of files) {
        const key = isWindowsPath(file) ? file.toLowerCase().replace(/\//g, "\\") : file;
        const slot = `${Math.floor(time / REPEAT_MS)}|${key}`;
        const same = p.files.get(slot);
        const now: Transfer = { time, file, key, record };
        if (same) {
          if (time < same.first.time) p.files.set(slot, { ...same, first: now });
          else if (time > same.last.time) p.files.set(slot, { ...same, last: now });
        } else if (held >= heldMax) {
          full = true;
        } else {
          held += 1;
          p.files.set(slot, { first: now, last: now });
        }
      }
      if (full) unchecked += 1;
      if (p.files.size) pages.set(pageKey, p);
    },
    rows() {
      const found = [...pages.entries()]
        .flatMap(([key, page]) => {
          const sorted = [...page.files.values()]
            .flatMap((r) => (r.first === r.last ? [r.first] : [r.first, r.last]))
            .sort((a, b) => a.time - b.time || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
          return sessions(sorted).map((members) => ({ key, page, members }));
        })
        .sort((a, b) => a.members[0].time - b.members[0].time || (a.key < b.key ? -1 : 1));
      const more = found.length - TRANSFER_ROWS_MAX;
      return [
        ...found.slice(0, TRANSFER_ROWS_MAX).map((f) => transferRow(f.page, f.members, meta)),
        ...(more > 0
          ? [
              noteRow(
                "omitted",
                "Medium",
                `Web file transfer: ${more} further session${more === 1 ? "" : "s"} in this import beyond the ${TRANSFER_ROWS_MAX} reported, not shown`,
                meta.source,
              ),
            ]
          : []),
        ...(unchecked
          ? [
              noteRow(
                "unchecked",
                "Low",
                `Web file transfer check: ${unchecked} request${unchecked === 1 ? " was" : "s were"} not checked, because this import names too many different server files`,
                meta.source,
              ),
            ]
          : []),
      ];
    },
  };
}

/** The finished summary events, under their own bound: appended after the importer's own row limit. */
export function transferEvents(
  transfers: WebFileTransfers,
  opts: { aggregate?: boolean; minSeverity?: Severity },
): SiemEvent[] {
  const rows = transfers.rows();
  if (!rows.length) return [];
  return aggregateEvents(rows, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: TRANSFER_ROWS_MAX + 2,
  }).events;
}
