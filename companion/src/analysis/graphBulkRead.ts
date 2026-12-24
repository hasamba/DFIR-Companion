// Bulk mailbox and drive reads through Microsoft Graph (#3689): one summary row per token that read
// many distinct mail messages or downloaded many distinct drive items.
//
// Every read stays an Info row in the super-timeline; this adds ONE Medium row per reader that
// crossed the bar, with its counts, its time span and a few sample paths — the same "one summary,
// not ten thousand rows" rule cloudBulkRead.ts follows for object storage. It is counted here rather
// than by that pass because Graph reads are aggregated before they are merged: the merged rows no
// longer carry one object per row.
//
// Counting is over DISTINCT concrete targets (the request path, ids kept), so a retried request, the
// same request in both tables, or a record imported twice adds nothing. A reader is the token
// (UniqueTokenId / UniqueTokenIdentifier — one token lives about an hour); a request without one is
// grouped by user or service principal + app + UTC hour, and the row says so. A drive `/content`
// request answered 302 is a download redirect issued (Graph hands out a pre-authenticated URL);
// whether the bytes were then fetched is not in this log. Bounded: at most GROUPS_MAX readers and
// TARGETS_MAX targets per reader are tracked. Pure.

import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createAppWideReadCounter } from "./graphAppWideRead.js";
import { cleanIp, normalizeTime, oneLine, type SiemEvent } from "./siemImport.js";
import { earliestTime, latestTime } from "./timeOrder.js";
import {
  GRAPH_ACTIVITY_SOURCE,
  graphActor,
  graphPathTemplate,
  isGraphActivityRecord,
  readGraphRequest,
  statusClass,
  type GraphRequest,
} from "./graphActivityRecord.js";

type Row = Record<string, unknown>;

/** Distinct objects one reader must read before the pattern is reported (cloudBulkRead.ts MIN_OBJECTS). */
export const GRAPH_BULK_MIN = 50;
const GROUPS_MAX = 10_000;
const TARGETS_MAX = 2_000;
const SAMPLES = 5;

type Kind = "mail" | "drive";

const USERISH = "(?:/me|/users/\\{id\\}|/users\\(\\{id\\}\\))";
// A single message (or its attachment / raw MIME) — not a list call.
const MAIL_ITEM = new RegExp(
  `^${USERISH}(?:/mailfolders/[^/]+(?:/childfolders/[^/]+)*)?/messages/\\{id\\}(?:/attachments(?:/\\{id\\})?|/\\$value|/attachments/\\{id\\}/\\$value)?$`,
);
// A drive item's content: /content, /$value, or a root:/path: form, on any drive.
const DRIVE_CONTENT =
  /^(?:\/me|\/users\/\{id\}|\/users\(\{id\}\)|\/drives\/\{id\}|\/groups\/\{id\}|\/sites\/[^/]+)(?:\/drive)?(?:\/(?:items\/\{id\}|root|items\/\{id\}:\{path\}:|root:\{path\}:))\/(?:content|\$value)$/;

function kindOf(r: GraphRequest, template: string): Kind | null {
  if (r.method !== "GET") return null;
  const cls = statusClass(r.status);
  if (MAIL_ITEM.test(template)) return cls === "ok" ? "mail" : null;
  if (DRIVE_CONTENT.test(template)) return cls === "ok" || r.status === 302 ? "drive" : null;
  return null;
}

interface Group {
  kind: Kind;
  label: string;
  actor: string;
  appId: string;
  tokenId: string;
  ips: Set<string>;
  targets: Set<string>;
  capped: boolean;
  redirects: number;
  first: string;
  last: string;
}

function readerKey(r: GraphRequest, kind: Kind): { key: string; label: string } {
  const actor = graphActor(r).id;
  if (r.tokenId) return { key: `${kind}|token|${r.tokenId}`, label: `token ${r.tokenId}` };
  const hour = normalizeTime(r.time).slice(0, 13);
  return {
    key: `${kind}|actor|${actor}|${r.appId}|${hour}`.toLowerCase(),
    label: `no token id recorded — grouped by caller and app within the hour ${hour}:00Z`,
  };
}

export interface GraphBulkReadCounter {
  add(records: readonly Row[]): void;
  finish(): SiemEvent[];
}

/** A bounded accumulator: feed records in any order (one file, or a stream batch by batch). */
export function createGraphBulkReadCounter(): GraphBulkReadCounter {
  const groups = new Map<string, Group>();
  const wide = createAppWideReadCounter(); // one counter for both, so every import path has it
  return {
    add(records) {
      for (const rec of records) {
        if (!isGraphActivityRecord(rec)) continue;
        const r = readGraphRequest(rec);
        wide.note(r);
        const template = graphPathTemplate(r.path);
        const kind = kindOf(r, template);
        if (!kind) continue;
        const { key, label } = readerKey(r, kind);
        let g = groups.get(key);
        if (!g) {
          if (groups.size >= GROUPS_MAX) continue;
          g = {
            kind,
            label,
            actor: graphActor(r).id,
            appId: r.appId,
            tokenId: r.tokenId,
            ips: new Set(),
            targets: new Set(),
            capped: false,
            redirects: 0,
            first: "",
            last: "",
          };
          groups.set(key, g);
        }
        const target = r.path.toLowerCase();
        if (g.targets.has(target)) continue;
        if (g.targets.size >= TARGETS_MAX) {
          g.capped = true;
          continue;
        }
        g.targets.add(target);
        if (r.status === 302) g.redirects++;
        const ip = cleanIp(r.ip);
        if (ip && g.ips.size < 5) g.ips.add(ip);
        const t = normalizeTime(r.time);
        g.first = earliestTime([g.first, t]) ?? "";
        g.last = latestTime([g.last, t]) ?? "";
      }
    },
    finish() {
      const bulk = [...groups.values()].filter((g) => g.targets.size >= GRAPH_BULK_MIN).map(summaryRow);
      return [...bulk, ...wide.finish()];
    },
  };
}

function summaryRow(g: Group): SiemEvent {
  const n = `${g.targets.size}${g.capped ? "+" : ""}`;
  const what =
    g.kind === "mail"
      ? `read ${n} distinct mail message(s) or attachment(s)`
      : `requested ${n} distinct drive item download(s)`;
  const who = g.actor ? ` by ${g.actor}` : "";
  const app = g.appId ? ` via app ${g.appId}` : "";
  const from = g.ips.size ? ` from ${[...g.ips].join(", ")}` : "";
  const description = boundedTextTo(
    oneLine(`Graph API bulk ${g.kind === "mail" ? "mailbox" : "drive"} read: ${what}${who}${app}${from}`),
    600,
  );
  const message = boundedTextTo(
    oneLine(
      [
        `Reader: ${g.label}`,
        `first ${g.first || "unknown"}, last ${g.last || "unknown"}`,
        g.kind === "drive" && g.redirects
          ? `${g.redirects} answered 302 (a download URL was issued; whether it was fetched is not in this log)`
          : "",
        g.capped ? `counting stopped at ${g.targets.size} distinct targets` : "",
        `sample: ${[...g.targets].slice(0, SAMPLES).join(", ")}`,
        "A mail client, backup or e-discovery tool reads this way too; check the app and the address.",
      ]
        .filter(Boolean)
        .join("; "),
    ),
    2000,
  );
  const key = boundedAggKey(`graph-bulk|${g.kind}|${g.label}|${g.actor}|${g.appId}`.toLowerCase());
  return {
    timestamp: g.first,
    description,
    severity: "Medium",
    mitreTechniques: g.kind === "mail" ? ["T1114.002"] : ["T1530"],
    id: key,
    aggKey: key,
    count: 1,
    ...(g.last && g.last !== g.first ? { endTimestamp: g.last } : {}),
    message,
    sources: [GRAPH_ACTIVITY_SOURCE],
  };
}

/** The summary rows over a whole set of records. */
export function graphBulkReadSummaries(records: readonly Row[]): SiemEvent[] {
  const c = createGraphBulkReadCounter();
  c.add(records);
  return c.finish();
}
