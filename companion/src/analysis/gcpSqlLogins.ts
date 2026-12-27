// Repeated failed logins to a Cloud SQL or AlloyDB database (#4305). One wrong password is an Info line; five
// within an hour, for one user or from one address that tried several users, is password guessing (T1110). A
// line says only that one login failed, so the count is made here, over the whole file. Pure.

import { boundedAggKey } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { aggregateEvents } from "./eventAggregate.js";
import { gcpLogMessage, gcpLogType, GCP_LOG_SOURCE } from "./gcpLogEntry.js";
import { gcpResourceType, isGcpLogEntry } from "./gcpLogShape.js";
import { show } from "./gcpIdentity.js";
import { cleanIp, getCI, getPath, str, type MappedEvent, type SiemEvent } from "./siemImport.js";

type Row = Record<string, unknown>;

const FAILURES_MIN = 5;
const WINDOW_MS = 60 * 60 * 1000;
const TRACKED_MAX = 200_000;
const LOCATORS_SHOWN = 20;
const NAMES_SHOWN = 5;
const NAME_SHOWN = 60;
/** Summary rows one import may add; one more row says how many are not shown. */
export const SQL_BURSTS_MAX = 50;

const DATABASE = /^(?:cloudsql|alloydb)/i;
const ADDRESS_FIELD = /\b(?:host|client)=([0-9a-f.:]+)/i;
/** A logged SQL statement can quote any words, a failure line included: it is never one itself. */
const STATEMENT = /\b(?:statement|query|audit|execute [^:]{0,80}):/i;

interface Engine {
  /** The engine's own server log: a query log holds statements. */
  log: RegExp;
  /** `[user, address]` of a failed login, or null. */
  read(line: string): [string, string] | null;
}

const ENGINES: readonly Engine[] = [
  {
    log: /^postgres\.log$/i,
    read(line) {
      const user = /\bFATAL:\s+password authentication failed for user "([^"]+)"/.exec(line);
      if (user) return [user[1], ADDRESS_FIELD.exec(line)?.[1] ?? ""];
      const host = /\bFATAL:\s+no pg_hba\.conf entry for host "([^"]+)", user "([^"]+)"/.exec(line);
      return host && [host[2], host[1]];
    },
  },
  {
    log: /^mysql\.err$/i,
    read(line) {
      const m = /\bAccess denied for user '([^']*)'@'([^']*)'/.exec(line);
      return m && [m[1], m[2]];
    },
  },
  {
    log: /^sqlserver\.err$/i,
    read(line) {
      const m = /\bLogin failed for user '([^']*)'/.exec(line);
      return m && [m[1], /\[CLIENT: ([^\]]+)\]/.exec(line)?.[1] ?? ""];
    },
  },
];

interface Failure {
  at: number;
  database: string;
  user: string;
  ip: string;
  locator: string;
}

export interface SqlLogins {
  add(records: readonly Row[], base?: number): void;
  rows(): MappedEvent[];
}

function failureOf(rec: Row, index: number): Failure | null {
  if (!DATABASE.test(gcpResourceType(rec)) || !isGcpLogEntry(rec)) return null;
  const line = gcpLogMessage(rec);
  const engine = ENGINES.find((e) => e.log.test(gcpLogType(rec)));
  const found = engine && !STATEMENT.test(line) ? engine.read(line) : null;
  const at = Date.parse(str(getCI(rec, "timestamp")) || str(getCI(rec, "receiveTimestamp")));
  if (!found || !Number.isFinite(at)) return null; // no time, no rate
  const label = (key: string): string => str(getPath(rec, `resource.labels.${key}`));
  const database =
    label("database_id") || [label("cluster_id"), label("instance_id")].filter(Boolean).join("/");
  return { at, database, user: found[0], ip: cleanIp(found[1]) ?? "", locator: `record:${index}` };
}

/** The failures that lie in some hour holding at least FAILURES_MIN of them, oldest first. */
function repeated(failures: readonly Failure[]): Failure[] {
  const sorted = [...failures].sort((a, b) => a.at - b.at);
  const inBurst = new Set<Failure>();
  let start = 0;
  let marked = 0;
  sorted.forEach((f, end) => {
    while (f.at - sorted[start].at > WINDOW_MS) start++;
    if (end - start + 1 < FAILURES_MIN) return;
    for (let i = Math.max(start, marked); i <= end; i++) inBurst.add(sorted[i]);
    marked = end + 1;
  });
  return sorted.filter((f) => inBurst.has(f));
}

function groupBy(failures: readonly Failure[], key: (f: Failure) => string): Failure[][] {
  const groups = new Map<string, Failure[]>();
  for (const f of failures) {
    const k = key(f);
    const group = groups.get(k);
    if (group) group.push(f);
    else groups.set(k, [f]);
  }
  return [...groups.values()].map(repeated).filter((g) => g.length > 0);
}

const names = (values: readonly string[]): string => {
  const all = [...new Set(values.filter(Boolean))];
  const more = all.length > NAMES_SHOWN ? ` +${all.length - NAMES_SHOWN} more` : "";
  return (
    all
      .slice(0, NAMES_SHOWN)
      .map((v) => show(v, NAME_SHOWN))
      .join(", ") + more
  );
};

function burstRow(failures: readonly Failure[], by: "user" | "address"): MappedEvent {
  const [first] = failures;
  const last = failures[failures.length - 1];
  const from = names(failures.map((f) => f.ip));
  const subject =
    by === "user" ? `user ${names([first.user])}` : `users ${names(failures.map((f) => f.user))}`;
  const time = new Date(first.at).toISOString();
  const end = new Date(last.at).toISOString();
  return {
    timestamp: time,
    description: `Repeated failed database logins: ${failures.length} on ${show(first.database, NAME_SHOWN)} for ${subject}${from ? ` from ${from}` : ", address not logged"}, ${time} to ${end}`,
    severity: "Medium",
    mitre: ["T1110"],
    aggKey: boundedAggKey(
      `gcp-sql-logins|${by}|${first.database}|${by === "user" ? first.user : first.ip}|${time}`,
    ),
    sources: [GCP_LOG_SOURCE],
    asset: show(first.database, NAME_SHOWN),
    ...(by === "address" ? { srcIp: first.ip } : {}),
    canonical: createCanonicalEvent({
      event: {
        category: "authentication",
        type: "database-login-burst",
        action: "login",
        outcome: "failure",
      },
      cloud: { provider: "gcp", resource: first.database || "unknown database" },
      time: { observed: time, normalized: time },
      evidence: {
        rawRecords: failures.slice(0, LOCATORS_SHOWN).map((f) => ({ source: "gcp-log", locator: f.locator })),
      },
      producer: { importer: "gcp-log", parserVersion: "1", mappingVersion: "gcp-sql-logins-v1" },
    }),
  };
}

const noteRow = (what: string): MappedEvent => ({
  timestamp: "",
  description: `Repeated failed database logins: ${what}`,
  severity: "Medium",
  mitre: ["T1110"],
  aggKey: boundedAggKey(`gcp-sql-logins|note|${what}`),
  sources: [GCP_LOG_SOURCE],
});

/** Collects the failed logins of a file, batch by batch. Order does not matter: the rate is by event time. */
export function createSqlLogins(): SqlLogins {
  const failures: Failure[] = [];
  let beyond = 0;
  return {
    add(records, base = 0) {
      records.forEach((rec, i) => {
        const f = failureOf(rec, base + i);
        if (!f) return;
        if (failures.length < TRACKED_MAX) failures.push(f);
        else beyond++;
      });
    },
    rows() {
      // An address that tried several users is one row; its users then get none of their own.
      const sprays = groupBy(
        failures.filter((f) => f.ip),
        (f) => `${f.database}\n${f.ip}`,
      ).filter((g) => new Set(g.map((f) => f.user)).size > 1);
      const told = new Set(sprays.flat());
      const users = groupBy(
        failures.filter((f) => f.user && !told.has(f)),
        (f) => `${f.database}\n${f.user}`,
      );
      const all = [...sprays.map((g) => burstRow(g, "address")), ...users.map((g) => burstRow(g, "user"))];
      const hidden = all.length - SQL_BURSTS_MAX;
      return [
        ...all.slice(0, SQL_BURSTS_MAX),
        ...(hidden > 0 ? [noteRow(`${hidden} further user(s) or address(es) not shown`)] : []),
        ...(beyond && all.length ? [noteRow(`${beyond} further failed login(s) not counted`)] : []),
      ];
    },
  };
}

/** The rows of one whole file; none when the streamed import counts over its batches itself. */
export function sqlLoginBursts(records: readonly Row[], opts: { sqlLogins?: false }): MappedEvent[] {
  if (opts.sqlLogins === false) return [];
  const logins = createSqlLogins();
  logins.add(records);
  return logins.rows();
}

/** The streamed import's rows, over every batch it read. */
export function sqlLoginEvents(logins: SqlLogins | undefined): SiemEvent[] {
  return logins ? aggregateEvents(logins.rows(), { maxEvents: SQL_BURSTS_MAX + 2 }).events : [];
}
