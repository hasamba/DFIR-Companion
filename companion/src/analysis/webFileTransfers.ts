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
// One later download from such a page is no burst, and alone it reads like any other request. So once a
// page has a row here, each later request to it that names a server file is a follow-up row, whoever
// sends it. A page is known inside one import only, and only from its first reported session on.
//
// It reads the mapped rows (`canonical.web`), so every web log importer can feed it, and it runs before
// the row limit. Its rows are added AFTER the limit under their own bound, as the command bursts are.

import { aggregateEvents } from "./eventAggregate.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { breakHashRuns, showToken } from "./recordIdentity.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";
import type { Severity } from "./stateTypes.js";
import type { WebTransferJoinBlock } from "./canonicalWebTransferJoin.js";
import type { WebRequestRef } from "./webRequestRef.js";
import {
  createRequestIds,
  requestsByKept,
  webTransferJoinBlock,
  type HeldRequest,
} from "./webTransferRequests.js";

export const TRANSFER_FILES = 10;
export const TRANSFER_WINDOW_MS = 10 * 60_000;
/** Runs closer together than this are one session, reported once. */
export const TRANSFER_JOIN_MS = 30 * 60_000;
export const TRANSFER_ROWS_MAX = 64;
/** Follow-up rows for one page; past them one row counts the rest. */
export const TRANSFER_FOLLOWUPS_MAX = 10;
// Every row this check can make: the sessions, each page's follow-ups with their count, two notes.
const TRANSFER_EVENTS_MAX = TRANSFER_ROWS_MAX * (1 + TRANSFER_FOLLOWUPS_MAX + 1) + 2;
/** Files listed in one row's details; the row says how many more there were. */
export const TRANSFER_FILES_LISTED = 1000;
/** Characters of one row's file list. A path can be long, so the count alone is no bound. */
export const TRANSFER_LIST_MAX = 60_000;
/** Files held for one import; past it a row says so. */
export const TRANSFER_HELD_MAX = 100_000;
// One file asked for again within this is held as its first, last and largest request. A window is longer than
// this, so a window that holds any request between those two holds one of them as well.
const REPEAT_MS = TRANSFER_WINDOW_MS / 2;
const TARGET_KEPT = 2048;
const LOCATORS_MAX = 50;
const DESCRIPTION_MAX = 600;
const NAMES_SHOWN = 8;
const NAME_SHOWN_MAX = 60;
const PAGE_SHOWN_MAX = 160;
const FOLLOWUP_PAGE_SHOWN_MAX = 100; // its text is longer, and the file name must still fit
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
  seq: number; // its place in the log
  file: string;
  key: string;
  record: { source: string; locator: string };
  size?: AnswerSize;
}

/** The size the log gives for an answer. IIS counts the headers in it. */
export interface AnswerSize {
  bytes: number;
  withHeaders?: boolean;
}

interface Repeats {
  first: Transfer;
  last: Transfer;
  largest: Transfer;
  /** Requests past the number one import holds: counted here, never listed (#4172). */
  uncounted?: number;
}

interface Page {
  method: string;
  page: string;
  client: string;
  host: string;
  asset: string;
  files: Map<string, Repeats>;
  /** Every request, for the join with the other log (#4172); none when the import has no side in it. */
  requests: HeldRequest[];
}

/** Requests to one page by one method and client, in time order. */
interface Run {
  key: string;
  page: Page;
  members: Transfer[];
  join?: WebTransferJoinBlock;
}

export interface WebFileTransfersMeta {
  source?: string; // stamped on the row's `sources`; unset, the import names its own
  importer: string; // canonical.producer.importer
  heldMax?: number;
  /** Which log of a gateway and the server behind it this is (#4172); unset, no row takes part. */
  joinSide?: WebTransferJoinBlock["side"];
}

export interface WebFileTransfers {
  /** `size`: the answer's size, when the row's own `web.responseBodyLen` does not hold it. */
  note(row: MappedEvent, size?: AnswerSize, request?: WebRequestRef): void;
  /** Every request of the log, once, whether or not `note` gets it: an ID two of them carry is not used. */
  seeId(request: WebRequestRef | undefined): void;
  /** The summary rows, earliest first, then the follow-ups and notes; at most TRANSFER_EVENTS_MAX. */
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

/** The members of every window that qualifies, joined into sessions, and the requests in none. `all` is in time order. */
function sessions(all: readonly Transfer[]): { found: Transfer[][]; rest: Transfer[] } {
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
  const gaps = [...spans, { from: all.length, to: all.length }];
  return {
    found: spans.map((s) => all.slice(s.from, s.to + 1)),
    rest: gaps.flatMap((s, i) => all.slice(i ? gaps[i - 1].to + 1 : 0, s.from)),
  };
}

/** Split where nothing was asked for longer than TRANSFER_JOIN_MS. `all` is in time order. */
function splitAtGaps(all: readonly Transfer[]): Transfer[][] {
  const starts = all.flatMap((t, i) => (i && t.time - all[i - 1].time <= TRANSFER_JOIN_MS ? [] : [i]));
  return starts.map((from, i) => all.slice(from, starts[i + 1]));
}

/** The request with the larger answer; of two equal ones the earlier. */
function larger(a: Transfer, b: Transfer): Transfer {
  const more = (b.size?.bytes ?? -1) - (a.size?.bytes ?? -1);
  return more > 0 || (more === 0 && b.time < a.time) ? b : a;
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

const FOLLOWUP_LEAD = "Request for a server file through a page already reported for web file transfer:";

/** The start of a row's text, up to its file names. */
function leadOf(p: Page, members: readonly Transfer[], files: number, followUp: boolean): string {
  const start = iso(members[0].time);
  const end = iso(members[members.length - 1].time);
  const host = p.host ? ` (host ${boundedTextTo(shown(p.host), HOST_SHOWN_MAX)})` : "";
  const from = p.client
    ? ` from ${p.client}`
    : " from one or more clients (this log gives no client address)";
  const to = (max: number): string =>
    `named in ${p.method} requests to ${boundedTextTo(shown(p.page), max)}${from}${host}`;
  if (!followUp)
    return `Web file transfer: ${files} different server files ${to(PAGE_SHOWN_MAX)} between ${start} and ${end} `;
  const { size } = members.reduce(larger);
  return (
    `${FOLLOWUP_LEAD} ${files} server file${files === 1 ? "" : "s"} ${to(FOLLOWUP_PAGE_SHOWN_MAX)} ` +
    `${start === end ? `at ${start}` : `between ${start} and ${end}`} ` +
    (size ? `[largest answer ${size.bytes} bytes${size.withHeaders ? " with headers" : ""}] ` : "")
  );
}

/** One session's row, or, with the request that opened the page's first session, a follow-up's. */
function transferRow(
  { page: p, members, join }: Run,
  meta: WebFileTransfersMeta,
  opened?: Transfer,
): MappedEvent {
  const files = distinctFiles(members);
  const start = iso(members[0].time);
  const kind = opened ? "web-file-transfer-followup" : "web-file-transfer";
  const lead = leadOf(p, members, files.length, opened !== undefined);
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
    aggKey: boundedAggKey(`${kind}|${p.method}|${p.client}|${start}|${p.asset}|${p.host}|${p.page}`),
    ...(meta.source ? { sources: [meta.source] } : {}),
    canonical: {
      ...createCanonicalEvent({
        event: { category: "network", type: kind, outcome: "pattern" },
        ...(p.client ? { network: { source: { address: p.client, provenance: "edge-observed" } } } : {}),
        time: { observed: start, normalized: start },
        evidence: {
          // A follow-up also points to the burst it rests on. With its own request alone it would carry
          // the same record as that request's row, and the Sigma re-grade pairs rows by record.
          rawRecords: [
            ...files.slice(0, LOCATORS_MAX - (opened ? 1 : 0)).map((f) => f.record),
            ...(opened ? [opened.record] : []),
          ],
        },
        producer: {
          importer: meta.importer,
          parserVersion: "1",
          mappingVersion: `${kind}-v1`,
          ruleVersions: [`${kind}-v1`],
        },
      }),
      ...(join ? { webTransferJoin: join } : {}),
    },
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

const inOrder = (runs: readonly Run[]): Run[] =>
  [...runs].sort((a, b) => a.members[0].time - b.members[0].time || (a.key < b.key ? -1 : 1));

/** One page of one server, whoever asks for it and how. */
const pageId = (p: Page): string => JSON.stringify([p.host.toLowerCase(), p.asset.toLowerCase(), p.page]);

function followUpsLeft(p: Page, left: number, source?: string): MappedEvent {
  const at = [p.host, p.asset].filter(Boolean).join(", ");
  const row = noteRow(
    "followup-omitted",
    "Medium",
    `${FOLLOWUP_LEAD} ${left} further session${left === 1 ? "" : "s"} of requests to ` +
      `${boundedTextTo(shown(p.page), FOLLOWUP_PAGE_SHOWN_MAX)}` +
      `${at ? ` (${boundedTextTo(shown(at), HOST_SHOWN_MAX)})` : ""} ` +
      `beyond the ${TRANSFER_FOLLOWUPS_MAX} reported, not shown`,
    source,
  );
  // The page is cut in the text, so the key names it whole: two long addresses stay two rows.
  return { ...row, aggKey: boundedAggKey(`web-file-transfer|followup-omitted|${pageId(p)}`) };
}

/** The later requests to the pages `reported` holds, from `rest`: the requests that are in no session. */
function followUpRows(
  reported: readonly Run[],
  rest: readonly Run[],
  source: string | undefined,
  rowOf: (run: Run, opened?: Transfer) => MappedEvent,
): MappedEvent[] {
  const opened = new Map<string, Transfer>();
  for (const { page, members } of reported) {
    const id = pageId(page);
    if (!opened.has(id)) opened.set(id, members[0]);
  }
  const byPage = new Map<string, Run[]>();
  for (const run of rest) {
    const id = pageId(run.page);
    const since = opened.get(id)?.time ?? Infinity;
    const later = splitAtGaps(run.members.filter((m) => m.time > since));
    if (!later.length) continue;
    const runs = byPage.get(id) ?? [];
    for (const members of later) runs.push({ ...run, members });
    byPage.set(id, runs);
  }
  return [...byPage].flatMap(([id, runs]) => {
    const left = runs.length - TRANSFER_FOLLOWUPS_MAX;
    return [
      ...inOrder(runs)
        .slice(0, TRANSFER_FOLLOWUPS_MAX)
        .map((run) => rowOf(run, opened.get(id))),
      ...(left > 0 ? [followUpsLeft(runs[0].page, left, source)] : []),
    ];
  });
}

export function createWebFileTransfers(meta: WebFileTransfersMeta): WebFileTransfers {
  const pages = new Map<string, Page>();
  const heldMax = meta.heldMax ?? TRANSFER_HELD_MAX;
  let held = 0;
  let unchecked = 0;
  const ids = createRequestIds();
  let seq = 0;
  let requestsHeld = 0;
  let whole = true;
  /** The run with its join block: every request that belongs to one of its members. */
  const joined = (run: Run, owned: ReadonlyMap<Transfer, HeldRequest[]> | undefined): Run => {
    if (!meta.joinSide || !owned) return run;
    const members = new Set(run.members);
    const uncounted = whole
      ? 0
      : [...run.page.files.values()].reduce((n, r) => n + (members.has(r.first) ? (r.uncounted ?? 0) : 0), 0);
    const join = webTransferJoinBlock({
      side: meta.joinSide,
      method: run.page.method,
      requests: run.members.flatMap((m) => owned.get(m) ?? []),
      uncounted,
      whole,
      ids,
    });
    return join ? { ...run, join } : run;
  };
  return {
    seeId: (request) => ids.see(request),
    note(row, size, request) {
      const web = row.canonical?.web;
      seq += 1;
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
      const p: Page = pages.get(pageKey) ?? {
        method,
        page,
        client,
        host,
        asset,
        files: new Map(),
        requests: [],
      };
      const raw = row.canonical?.evidence.rawRecords[0];
      const record = { source: raw?.source ?? meta.importer, locator: raw?.locator ?? "" };
      const answer = size ?? (web.responseBodyLen !== undefined ? { bytes: web.responseBodyLen } : undefined);
      let full = false;
      const taken: Array<{ slot: string; key: string }> = [];
      for (const file of files) {
        const key = isWindowsPath(file) ? file.toLowerCase().replace(/\//g, "\\") : file;
        const slot = `${Math.floor(time / REPEAT_MS)}|${key}`;
        const same = p.files.get(slot);
        const now: Transfer = { time, seq, file, key, record, ...(answer ? { size: answer } : {}) };
        if (same || held < heldMax) taken.push({ slot, key });
        if (same) {
          p.files.set(slot, {
            ...same,
            first: time < same.first.time ? now : same.first,
            last: time > same.last.time ? now : same.last,
            largest: larger(same.largest, now),
          });
        } else if (held >= heldMax) {
          full = true;
        } else {
          held += 1;
          p.files.set(slot, { first: now, last: now, largest: now });
        }
      }
      if (full) unchecked += 1;
      const [one] = taken;
      if (meta.joinSide && one) {
        if (requestsHeld < heldMax) {
          requestsHeld += 1;
          const files = [...new Set(taken.map((t) => t.key))];
          p.requests.push({ time, seq, files, ...(request ? { ref: request } : {}) });
        } else {
          whole = false;
          const slot = p.files.get(one.slot)!;
          p.files.set(one.slot, { ...slot, uncounted: (slot.uncounted ?? 0) + 1 });
        }
      }
      if (p.files.size) pages.set(pageKey, p);
    },
    rows() {
      const read = [...pages.entries()].map(([key, page]) => {
        const sorted = [...page.files.values()]
          .flatMap((r) => [...new Set([r.first, r.largest, r.last])])
          .sort((a, b) => a.time - b.time || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
        return { key, page, ...sessions(sorted), owned: requestsByKept(page.requests, sorted) };
      });
      const ownedBy = new Map(read.map(({ page, owned }) => [page, owned]));
      const rowOf = (run: Run, opened?: Transfer): MappedEvent =>
        transferRow(joined(run, ownedBy.get(run.page)), meta, opened);
      const found = inOrder(
        read.flatMap(({ key, page, found: runs }) => runs.map((members) => ({ key, page, members }))),
      );
      const reported = found.slice(0, TRANSFER_ROWS_MAX);
      const rest = read.map(({ key, page, rest: members }) => ({ key, page, members }));
      const more = found.length - TRANSFER_ROWS_MAX;
      return [
        ...reported.map((run) => rowOf(run)),
        ...followUpRows(reported, rest, meta.source, rowOf),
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
    maxEvents: TRANSFER_EVENTS_MAX,
  }).events;
}
