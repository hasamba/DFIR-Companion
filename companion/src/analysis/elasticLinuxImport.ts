// Linux audit records and proxy lines shipped through Elastic (#4164). They arrive inside a SIEM
// export, one document per record, and the generic mapper read neither: an audit document has no
// message, so every command on a host was one row "execve @ host"; and proxy lines folded by their text
// with the numbers ignored, so many clients and servers became one row.
//
// This reader sits in front of the SIEM builders. It takes the documents it knows and leaves every
// other record to them, so an upload without such documents gives the result it gave before.
//
//   - Audit documents (filebeat / Elastic Agent auditd layout): the documents of one audit event are
//     joined on machine, time and sequence number and mapped by the raw auditd importer's own mapper,
//     so grades and wording are the same whichever way a record came. The field names come from
//     Elastic's published auditd field list.
//   - Proxy and firewall documents: a record with `source.ip` and `destination.ip` that is neither a
//     Windows event nor an upload record. It keeps the generic text and grade, and gains the client,
//     the destination, the port and the name asked for, as fields and in the fold key.
//
// The text route and the streamed file route both use it, one record at a time.

import { isIP } from "node:net";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { CONTEXT_TYPES, mapAuditEvent, type AuditEvent } from "./auditdImport.js";
import { decodeAuditHex } from "./auditCommandRules.js";
import { hasSplitAddress, splitByCallerAddress } from "./auditCallerRows.js";
import { auditCall, eventPaths, type AuditPath } from "./auditPaths.js";
import { foldPortTests, isPortTestRow } from "./auditPortTests.js";
import { azureEventTableRow } from "./azureEventTableRow.js";
import { createCanonicalEvent, stampSourceArtifactHash } from "./canonicalEvent.js";
import { capSourceEvents, createEventAggregator } from "./eventAggregate.js";
import { showToken } from "./recordIdentity.js";
import {
  buildSiemResult,
  extractRecords,
  firstStr,
  getPath,
  isObject,
  mapGeneric,
  mapWindows,
  maxEventsDefault,
  mergeRowIocs,
  normalizeTime,
  pickHost,
  siemRecordUndated,
  str,
  type MappedEvent,
  type SiemImportOptions,
  type SiemIoc,
  type SiemParseResult,
} from "./siemImport.js";
import { recordAggregation } from "./siemImportDebug.js";
import { SEVERITY_RANK } from "./stateTypes.js";
import { uploadRecord } from "./uploadProbeBurst.js";
import { hostSummary, joinHosts } from "./importHosts.js";

type Row = Record<string, unknown>;
type Fields = Record<string, string>;

/** Audit events held open for further documents; the oldest closes first. One event's documents are close together. */
export const OPEN_EVENTS_MAX = 5_000;
/**
 * Port tests and rows with a caller or connection address held for the two folds, which must see them
 * together. Past it the held ones are folded and a new set starts.
 */
const HELD_ROWS_MAX = 50_000;
const DESCRIPTION_MAX = 600;
const NAME_MAX = 253; // the longest DNS name
const TRUNCATED_ARGS = "[... "; // first argument of a document that holds only the last arguments
const DEFAULT_MAX_IOCS = 5_000;

// ───────────────────────────── audit documents ─────────────────────────────

interface OpenEvent {
  ev: AuditEvent;
  paths: AuditPath[];
  index: number; // the first document's position in the source
}

const textList = (value: unknown): string[] =>
  (Array.isArray(value) ? value : [value]).map(str).filter((v) => v !== "");

/** `key: value` for a value that is there, else nothing. */
const given = (key: string, value: string): Fields => (value ? { [key]: value } : {});

/** The audit result as the raw record words it: `success=yes|no` of a system call, else `res=`. */
function resultFields(rec: Row, log: Row): Fields {
  const success = str(log["success"]).toLowerCase();
  if (success) return { success: /^(?:true|yes|1)$/.test(success) ? "yes" : "no" };
  if (isObject(log["avc"])) return {}; // the outcome there is the policy's answer, not the action's
  const outcome = firstStr(rec, ["event.outcome"]).toLowerCase();
  if (outcome === "failure") return { res: "failed" };
  return outcome === "success" ? { res: "success" } : {};
}

/** The account as the raw record names it: the user a system call ran as, else the record's own `acct`. */
function accountFields(rec: Row, type: string): Fields {
  const at = (path: string): string => firstStr(rec, [path]);
  if (type === "SYSCALL") return { ...given("acct", at("user.name")), ...given("uid", at("user.id")) };
  const named = at("user.target.name") || at("user.effective.name");
  const id = at("user.effective.id");
  // Only a number for the account: `user.name` is then the service that wrote the record.
  return { ...given("acct", named || (id ? "" : at("user.name"))), ...given("uid", id || at("user.id")) };
}

/** One document's values under the names the raw record uses. */
function documentFields(rec: Row, log: Row, type: string): Fields {
  const at = (path: string): string => firstStr(rec, [path]);
  const own = Object.entries(log)
    .filter(([k, v]) => !/^(?:a\d+|record_type|sequence)$/.test(k) && !isObject(v) && !Array.isArray(v))
    .map(([k, v]): [string, string] => [k, str(v)])
    .filter(([, v]) => v !== "");
  const command = textList(getPath(rec, "process.args")).join(" ");
  const source = getPath(rec, "source");
  return {
    ...Object.fromEntries(own),
    ...given("exe", at("process.executable")),
    ...given("comm", at("process.name")),
    ...given("pid", at("process.pid")),
    ...given("auid", str(log["AUID"]) || at("user.audit.id")),
    ...given("terminal", at("user.terminal")),
    ...(type === "SYSCALL" ? {} : given("addr", isObject(source) ? firstStr(source, ["address", "ip"]) : "")),
    ...(type === "SYSCALL" ? {} : given("cmd", command)),
    ...accountFields(rec, type),
    ...resultFields(rec, log),
  };
}

/** Add one document to its event. Its place in the event does not matter: the export may sort them. */
function addDocument(open: OpenEvent, type: string, rec: Row, log: Row): void {
  const { ev } = open;
  if (!ev.types.includes(type)) ev.types.push(type);
  if (type === "EXECVE") {
    const args = textList(getPath(rec, "process.args"));
    const isWhole = !args[0]?.startsWith(TRUNCATED_ARGS);
    if (args.length && (!ev.argv.length || (isWhole && ev.argv[0].startsWith(TRUNCATED_ARGS))))
      ev.argv = args.map(decodeAuditHex);
  } else if (type === "PATH") {
    const name = decodeAuditHex(str(log["name"]));
    const nametype = str(log["nametype"]) || str(log["objtype"]);
    if (name) open.paths.push({ name, item: str(log["item"]), nametype });
  } else if (type === "CWD") {
    const cwd = firstStr(rec, ["process.working_directory"]) || str(log["cwd"]);
    if (cwd) ev.cwd ??= decodeAuditHex(cwd);
  } else if (type === "PROCTITLE") {
    // Elastic writes the byte between two arguments as `^@`.
    const title = str(log["proctitle"]) || firstStr(rec, ["process.title"]);
    if (title) ev.fields = { proctitle: title.replaceAll("^@", " "), ...ev.fields };
  } else if (type === "SOCKADDR") ev.saddr ??= str(log["saddr"]) || undefined;
  else if (type === "SYSCALL") {
    ev.fields = { ...ev.fields, ...documentFields(rec, log, type) };
    ev.call ??= auditCall(Object.fromEntries(Object.entries(log).map(([k, v]) => [k, str(v)])));
  } else if (!CONTEXT_TYPES.has(type)) ev.fields = { ...documentFields(rec, log, type), ...ev.fields };
}

// ───────────────────────────── proxy documents ─────────────────────────────

interface Connection {
  client: string;
  destination: string;
  port: number | undefined;
  name: string;
  answer: string;
}

/** What the record's standard fields say about the answer; "" when they say nothing. */
function answerOf(rec: Row): string {
  const types = textList(getPath(rec, "event.type")).map((t) => t.toLowerCase());
  const said = ["denied", "allowed"].filter((t) => types.includes(t));
  if (said.length) return said.length === 1 ? said[0] : "";
  const outcome = firstStr(rec, ["event.outcome"]).toLowerCase();
  return outcome === "success" || outcome === "failure" ? outcome : "";
}

/** The connection a proxy or firewall record reports, or null for a record another reader owns. */
function connectionOf(rec: Row): Connection | null {
  const client = firstStr(rec, ["source.ip"]);
  const destination = client ? firstStr(rec, ["destination.ip"]) : "";
  if (!isIP(client) || !isIP(destination)) return null;
  const windows = azureEventTableRow(rec);
  if (mapWindows(windows, pickHost(windows), new Map()) || uploadRecord(rec)) return null;
  const port = Number(firstStr(rec, ["destination.port"]));
  const name = firstStr(rec, ["tls.client.server_name", "url.domain", "destination.domain"]);
  return {
    client,
    destination,
    port: Number.isInteger(port) && port > 0 && port <= 65_535 ? port : undefined,
    name: name === destination ? "" : boundedTextTo(showToken(name), NAME_MAX),
    answer: answerOf(rec),
  };
}

/** True when `text` holds `value` as a whole word: 192.0.2.1 is not in 192.0.2.10. */
function says(text: string, value: string): boolean {
  const [hay, needle] = [text.toLowerCase(), value.toLowerCase()];
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    const after = hay.slice(i + needle.length, i + needle.length + 2);
    if (!/[\w.-]$/.test(hay.slice(Math.max(0, i - 1), i)) && !/^(?:\w|[.-]\w)/.test(after)) return true;
  }
  return false;
}

function mapConnection(rec: Row, c: Connection, index: number, sink: Map<string, SiemIoc>): MappedEvent {
  const base = mapGeneric(rec, pickHost(rec), sink);
  const text = base.description;
  const address = isIP(c.destination) === 6 && c.port ? `[${c.destination}]` : c.destination;
  const hasDestination = says(text, c.destination) && (!c.port || says(text, String(c.port)));
  const added = [
    ...(says(text, c.client) ? [] : [`client=${c.client}`]),
    ...(hasDestination ? [] : [`destination=${address}${c.port ? `:${c.port}` : ""}`]),
    ...(!c.name || says(text, c.name) ? [] : [`name=${c.name}`]),
  ].map((part) => ` | ${part}`);
  const tail = `${added.join("")}${c.answer ? ` [answer: ${c.answer}]` : ""}`;
  // Short values first, the text last: the bound on a key must not cut what tells two rows apart.
  const key = [c.client, c.destination, c.port ?? "", c.name.toLowerCase(), c.answer, base.aggKey];
  return {
    ...base,
    description: `${boundedTextTo(text, DESCRIPTION_MAX - tail.length)}${tail}`,
    aggKey: boundedAggKey(`conn|${key.join("|")}`),
    srcIp: c.client,
    dstIp: c.destination,
    ...(c.port ? { port: c.port } : {}),
    // Only for an answer the log states: the attacker-address raise looks for a refusal here (#4029).
    ...(c.answer === "denied" || c.answer === "allowed"
      ? { canonical: connectionEnvelope(base, c, c.answer, index) }
      : {}),
  };
}

function connectionEnvelope(
  row: MappedEvent,
  c: Connection,
  action: string,
  index: number,
): MappedEvent["canonical"] {
  return createCanonicalEvent({
    event: { category: "network", type: "connection", action },
    network: {
      source: { address: c.client },
      destination: {
        address: c.destination,
        ...(c.port ? { port: c.port } : {}),
        ...(c.name ? { hostname: c.name } : {}),
      },
    },
    ...(row.asset ? { target: { kind: "host", name: row.asset } } : {}),
    time: { observed: row.timestamp, normalized: row.timestamp },
    evidence: { rawRecords: [{ source: "elastic-connection", locator: `record:${index}` }] },
    producer: {
      importer: "siem",
      parserVersion: "1",
      mappingVersion: "elastic-connection-v1",
      ruleVersions: ["elastic-connection-v1"],
    },
    rawFieldMap: {
      "event.action": ["event.type"],
      "network.source.address": ["source.ip"],
      "network.destination.address": ["destination.ip"],
      ...(c.port ? { "network.destination.port": ["destination.port"] } : {}),
    },
  });
}

// ───────────────────────────── the reader ─────────────────────────────

/** What the reader took from an upload, ready to join the rest. */
export interface ElasticLinuxPart {
  events: SiemParseResult["events"];
  iocs: SiemIoc[];
  groups: number;
  records: number; // documents taken
  units: number; // what they stand for: audit events and connections
  hostname: string;
  hosts?: string[]; // every host name read, when more than one (#4374)
  undatedTimes: number;
}

export interface ElasticLinuxReader {
  /** Offer one record; `index` is its position in the source. False: the record belongs to another reader. */
  take(record: Row, index: number): boolean;
  /** The rows of everything taken, or null when nothing was. */
  finish(): ElasticLinuxPart | null;
}

export function createElasticLinuxReader(
  opts: SiemImportOptions = {},
  heldRowsMax = HELD_ROWS_MAX,
): ElasticLinuxReader {
  const aggregator = createEventAggregator({
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
  });
  const floor = opts.minSeverity ? SEVERITY_RANK[opts.minSeverity] : Infinity;
  const iocSink = new Map<string, SiemIoc>();
  const hosts = new Map<string, number>();
  const open = new Map<string, OpenEvent>();
  let heldRows: { row: MappedEvent; index: number }[] = [];
  let batch = 0;
  let [auditDocs, connections, auditEvents, undatedTimes, seen, belowFloor] = [0, 0, 0, 0, 0, 0];

  const add = (row: MappedEvent, index: number): void => {
    aggregator.add(row, index);
    seen += 1;
    if (SEVERITY_RANK[row.severity] > floor) belowFloor += 1;
  };
  const foldHeld = (): void => {
    const held = heldRows;
    heldRows = [];
    const folded = splitByCallerAddress(foldPortTests(held.map((h) => h.row)), batch);
    batch += 1;
    folded.forEach((row, i) => add(row, held[i].index));
  };
  const close = (key: string, event: OpenEvent): void => {
    open.delete(key);
    const named = eventPaths(event.paths, event.ev.cwd, event.ev.call);
    const row = mapAuditEvent({ ...event.ev, ...named }, iocSink);
    const isHeld = isPortTestRow(row) || hasSplitAddress(row);
    if (opts.aggregate === false || !isHeld) return add(row, event.index);
    heldRows.push({ row, index: event.index });
    if (heldRows.length >= heldRowsMax) foldHeld();
  };
  const tallyHost = (host: string): void => {
    if (host) hosts.set(host, (hosts.get(host) ?? 0) + 1);
  };

  const takeAudit = (rec: Row, log: Row, index: number): boolean => {
    const type = str(log["record_type"]).trim().toUpperCase();
    const serial = str(log["sequence"]).trim();
    if (!type || !serial) return false;
    // A forwarded log names its own machine; `host.name` is then the server that shipped it.
    const node = str(log["node"]).trim() || firstStr(rec, ["host.name"]) || pickHost(rec);
    const time = firstStr(rec, ["@timestamp"]);
    const key = JSON.stringify([node.toLowerCase(), time, serial]);
    let event = open.get(key);
    if (!event) {
      const tsMs = Date.parse(normalizeTime(time));
      if (time && !Number.isFinite(tsMs)) undatedTimes += 1;
      const fields = given("node", node);
      const ev = { serial, tsMs: tsMs || 0, types: [], fields, argv: [], pathNames: [] };
      event = { ev, paths: [], index };
      open.set(key, event);
      auditEvents += 1;
    }
    addDocument(event, type, rec, log);
    auditDocs += 1;
    tallyHost(node);
    const oldest = open.size > OPEN_EVENTS_MAX ? open.entries().next().value : undefined;
    if (oldest) close(...oldest);
    return true;
  };

  return {
    take(rec, index) {
      const log = getPath(rec, "auditd.log");
      if (isObject(log) && takeAudit(rec, log, index)) return true;
      const connection = connectionOf(rec);
      if (!connection) return false;
      const rowSink = new Map<string, SiemIoc>();
      const row = mapConnection(rec, connection, index, rowSink);
      mergeRowIocs(iocSink, rowSink, row.aggKey);
      if (siemRecordUndated(rec, row)) undatedTimes += 1;
      connections += 1;
      tallyHost(row.asset ?? "");
      add(row, index);
      return true;
    },
    finish() {
      if (!auditDocs && !connections) return null;
      for (const [key, event] of [...open]) close(key, event);
      foldHeld();
      const { events, groups } = aggregator.finish();
      opts.debug?.fallback("elastic_audit_documents", auditDocs);
      opts.debug?.fallback("elastic_connections", connections);
      recordAggregation(opts.debug, { seen, belowFloor, groups, kept: events.length });
      return {
        events,
        iocs: [...iocSink.values()],
        groups,
        records: auditDocs + connections,
        units: auditEvents + connections,
        ...hostSummary(hosts),
        undatedTimes,
      };
    },
  };
}

// ───────────────────────────── joining the two parts ─────────────────────────────

function mergeIocs(lists: readonly (readonly SiemIoc[])[]): SiemIoc[] {
  const merged = new Map<string, SiemIoc>();
  for (const ioc of lists.flat()) {
    const key = `${ioc.type}:${ioc.value.toLowerCase()}`;
    const known = merged.get(key);
    const { provenance, ...plain } = known ?? ioc;
    const links = [...new Set([...(known?.sourceAggKeys ?? []), ...(ioc.sourceAggKeys ?? [])])];
    merged.set(key, {
      ...plain,
      ...(provenance && ioc.provenance ? { provenance } : {}), // seen as a plain value once, it is one
      ...(links.length ? { sourceAggKeys: links } : {}),
    });
  }
  return [...merged.values()];
}

/** The other readers' result with the reader's part: one row limit, one count, one host. */
export function joinElasticLinux(
  rest: SiemParseResult,
  part: ElasticLinuxPart | null,
  opts: SiemImportOptions = {},
): SiemParseResult {
  if (!part) return rest;
  const max = opts.maxEvents ?? maxEventsDefault();
  // The burst summaries come after the limit and outside it, so they never push out a row.
  const summaries = new Set(rest.events.slice(rest.kept));
  const offered = [...rest.events, ...part.events];
  const events = capSourceEvents(offered, max + summaries.size);
  opts.debug?.omitted("over_event_cap", offered.length - events.length);
  const rows = events.filter((e) => !summaries.has(e));
  const total = rest.total + part.records;
  const represented = rows.reduce((n, e) => n + (e.count ?? 1), 0);
  const dropped = Math.max(0, rest.total + part.units - represented);
  const undatedTimes = (rest.undatedTimes ?? 0) + part.undatedTimes;
  opts.debug?.counts({ total, kept: rows.length, dropped });
  return {
    ...rest,
    events,
    iocs: mergeIocs([rest.iocs, part.iocs]).slice(0, opts.maxIocs ?? DEFAULT_MAX_IOCS),
    total,
    kept: rows.length,
    dropped,
    groups: rest.groups + part.groups,
    hostname: part.records >= rest.total ? part.hostname || rest.hostname : rest.hostname || part.hostname,
    ...joinHosts(rest, part),
    ...(undatedTimes ? { undatedTimes } : {}),
  };
}

const LOCATOR_RE = /^(row|record):(\d+)$/;

/** An event built from the remaining records, with each record named by its position in the upload. */
function atUploadPositions(
  event: SiemParseResult["events"][number],
  positions: readonly number[],
): SiemParseResult["events"][number] {
  if (!event.canonical) return event;
  const moved = (locator: unknown): unknown =>
    typeof locator === "string"
      ? locator.replace(LOCATOR_RE, (all, kind: string, n: string) =>
          positions[Number(n)] === undefined ? all : `${kind}:${positions[Number(n)]}`,
        )
      : locator;
  const canonical = JSON.parse(JSON.stringify(event.canonical), (key, value: unknown) => {
    if (key === "locator") return moved(value);
    return key === "recordLocators" && Array.isArray(value) ? value.map(moved) : value;
  }) as NonNullable<typeof event.canonical>;
  return { ...event, canonical };
}

/**
 * A SIEM / EDR export held as text: parseSiemExport, with the Linux audit and proxy documents read by
 * this module. The streamed twin is parseSiemJsonLinesFile (siemJsonLinesFile.ts).
 */
export function parseSiemUpload(text: string, opts: SiemImportOptions = {}): SiemParseResult {
  const { records, format } = extractRecords(text);
  const reader = createElasticLinuxReader(opts);
  const rest = [...records.entries()].filter(([index, record]) => !reader.take(record, index));
  if (rest.length === records.length)
    return buildSiemResult(records.map(azureEventTableRow), format, opts, text);
  const others = buildSiemResult(
    rest.map(([, record]) => azureEventTableRow(record)),
    format,
    opts,
  );
  const positions = rest.map(([index]) => index);
  const events = others.events.map((e) => atUploadPositions(e, positions));
  const parsed = joinElasticLinux({ ...others, events }, reader.finish(), opts);
  return { ...parsed, events: stampSourceArtifactHash(parsed.events, text) };
}
