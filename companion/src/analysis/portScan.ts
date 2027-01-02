// Port scans: one account on one host that tests many DIFFERENT ports of one address within a few
// minutes. Each connection row alone looks ordinary, and a scan leaves thousands of them; this adds one
// row that names the source, the addresses and the ports (#4156).
//
// It counts across rows, so it cannot be a tags.yaml rule, and it reads them before the row limit, which
// may cut the very rows it counts. Its own rows come AFTER the limit and under their own bound, so they
// never push out a source row (as the command burst does, serverCommandBurst.ts).
//
// Two kinds of evidence, counted apart and never added up, because one connection is often in both:
//   - outgoing connection records, which can miss probes: the row says "at least";
//   - command lines of started programs that hold a literal IPv4 address and port.
//
// What keeps ordinary traffic quiet:
//   - every port from 32768 up counts as one: a service that answers on changing high ports is no scan;
//   - loopback, link-local, multicast, broadcast and cloud metadata / platform addresses are left out.
// An approved vulnerability scanner looks the same: the row says what happened, not who allowed it.

import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { aggregateEvents } from "./eventAggregate.js";
import { isMetadataOrLinkLocalHost } from "./metadataTarget.js";
import { breakHashRuns, showToken } from "./recordIdentity.js";
import { cleanIp, type MappedEvent, type SiemEvent } from "./siemImport.js";
import type { Severity } from "./stateTypes.js";

export const SCAN_PORTS = 15;
export const SCAN_WINDOW_MS = 5 * 60_000;
/** Tests less than this apart are one scan, reported once. */
export const SCAN_JOIN_MS = 10 * 60_000;
export const SCAN_ROWS_MAX = 64;
/** Port tests held for the whole import: one port of one address counts once a minute. Past it a row says so. */
export const SCAN_HELD_MAX = 200_000;

const MINUTE_MS = 60_000;
const PORT_MAX = 65_535;
const HIGH_PORT = 32_768; // the first port systems hand out themselves; from here up all count as one
const HIGH_PORT_TEXT = `${HIGH_PORT} and above`;
const PROGRAMS_PER_SLOT = 4;
const PROGRAMS_SHOWN = 8;
const PLAIN_PROGRAM_RE = /^[a-z0-9_][a-z0-9_.-]{0,39}$/;
const DESCRIPTION_MAX = 600;
// The AI reads the first ~197 and the last 40 characters of a longer text (ai/promptDescription.ts), so
// the source, the addresses and the ports have to fit in front.
const LEAD_MAX = 195;
const HOST_SHOWN_MAX = 64;
const ACCOUNT_SHOWN_MAX = 40;
const PORT_ROOM_MIN = 20;
const ADDRESSES_IN_TEXT = 8;
const ADDRESSES_IN_DETAILS = 50;
const DETAIL_LINE_MAX = 2000;
const LOCATORS_MAX = 50;

type EvidenceKind = "connections" | "commands";
const EVIDENCE_TEXT: Readonly<Record<EvidenceKind, string>> = {
  connections: "outgoing connection records",
  commands: "command lines",
};

/** One port of one address in one minute: its first and last test there, which is all a window needs. */
interface Slot {
  port: number;
  first: number;
  last: number;
  programs: readonly string[];
  index: number; // the record of the first test
}

interface Target {
  origin: string;
  kind: EvidenceKind;
  host: string;
  account: string;
  address: string;
  slots: Map<number, Slot>;
}

/** A stretch of time in which one address qualifies. */
interface Span {
  target: Target;
  start: number;
  end: number;
  slots: readonly Slot[];
}

interface Scan {
  start: number;
  end: number;
  spans: readonly Span[];
}

export interface PortScanMeta {
  source?: string; // stamped on the row's `sources`; unset, the import names its own
  importer: string; // canonical.producer.importer
  heldMax?: number;
  rowsMax?: number;
}

export interface PortScanCounter {
  /** One outgoing connection row, its port on it; `index` is its record's position in the source. */
  noteConnection(row: MappedEvent, to: { account: string; address: string }, index: number): void;
  /** One row about a program that was started, with that program's own command line. */
  noteCommand(row: MappedEvent, account: string, index: number): void;
  /** The scan rows, earliest first, bounded by SCAN_ROWS_MAX, plus at most two notes. */
  rows(): MappedEvent[];
}

// ───────────────────────────── targets ─────────────────────────────

const OUTGOING_RE = /^connection(?:request|success|failed)$/i;

/** A whole port number, or undefined. */
function portNumber(text: string): number | undefined {
  const port = /^\d{1,5}$/.test(text) ? Number(text) : 0;
  return port >= 1 && port <= PORT_MAX ? port : undefined;
}

/** The remote port of a Defender row about an outgoing connection; undefined for every other row. */
export function outgoingPort(action: string, remotePort: string): number | undefined {
  return OUTGOING_RE.test(action) ? portNumber(remotePort) : undefined;
}

const AZURE_PLATFORM_ADDRESS = "168.63.129.16"; // DNS, DHCP and health probes of every Azure machine

/** The address as it is counted, or "" for one that nobody scans. */
function scannable(raw: string): string {
  const address = cleanIp(raw).toLowerCase();
  if (!address || address === AZURE_PLATFORM_ADDRESS) return "";
  // Multicast, reserved and broadcast: 224.0.0.0 up, ff00::/8.
  if (address.includes(":") ? /^ff[0-9a-f]{2}:/.test(address) : Number(address.split(".")[0]) >= 224)
    return "";
  return isMetadataOrLinkLocalHost(address) ? "" : address;
}

const COMMAND_READ = 2000; // characters of a command line that are read
const IPV4 = String.raw`(?:\d{1,3}\.){3}\d{1,3}`;
const ADDRESS = String.raw`(?<![\w.-])(${IPV4})`; // not the tail of a name or a version, `tool-192.0.2.4`
const PORT_END = String.raw`(?![\w:,-]|\.\d)`; // not a range, a list, a published port or part of a number
// `10.0.0.5:80`, `10.0.0.5 80` (not `10.0.0.5 2>file`) and `/dev/tcp/10.0.0.5/80`.
const PAIR_RES = [
  new RegExp(`${ADDRESS}:(\\d{1,5})${PORT_END}`, "g"),
  new RegExp(`${ADDRESS}["']?[ \\t]+["']?(\\d{1,5})(?![<>/])${PORT_END}`, "g"),
  new RegExp(`/dev/(?:tcp|udp)/(${IPV4})/(\\d{1,5})${PORT_END}`, "g"),
];
// A port option counts for an address in the same command. `-p` in lower case only: `xargs -P 64` is a
// number of processes. An address with `/N` behind it is a network, not an address.
const OPTION_RES = [
  new RegExp(`(?:^|\\s)-p\\s+["']?(\\d{1,5})${PORT_END}`, "g"),
  new RegExp(`(?:^|\\s)(?:--port|-(?:Remote)?Port)(?:\\s+|=)["']?(\\d{1,5})${PORT_END}`, "gi"),
];
// Several ports in one option: `-p 22,80,443`, also `-p22,80` (a lone `-p80` can be a password). A list
// after `-RemotePort` is a firewall rule, so that option is not here.
const PORT_LIST = String.raw`["']?(\d{1,5}(?:-\d{1,5})?(?:, ?\d{1,5}(?:-\d{1,5})?)+)(?![\w:./,-])`;
const OPTION_LIST_RES = [
  new RegExp(`(?:^|\\s)-p\\s*${PORT_LIST}`, "g"),
  new RegExp(`(?:^|\\s)(?:--ports?|-Ports?)(?:\\s+|=)${PORT_LIST}`, "gi"),
];
// `nc -zv 10.0.0.5 21 22 80`: every whole number behind the address.
const PORTS_AFTER_RE = new RegExp(`${ADDRESS}["']?((?:[ \\t]+\\d{1,5}(?![\\w:.,/<>-])){2,})`, "g");
// `TcpClient('10.0.0.5',80)`, `TcpClient -ArgumentList '10.0.0.5',80`, `.Connect("10.0.0.5", 80)` and
// Python's `.connect_ex(('10.0.0.5',80))`. The call has to be named: `values('10.0.0.5',80)` in a query is
// no port test.
const CLIENT_CALL =
  String.raw`(?:\bTcpClient(?:\]::new|["']?\s+-Arg(?:s|umentList)?\b)?|\.(?:Begin)?Connect(?:Async|_ex)?)["']?` +
  String.raw`[\s(@]*(?:\\?["'])?` +
  String.raw`${ADDRESS}(?:\\?["'])?\s*,\s*`;
const CLIENT_RE = new RegExp(`${CLIENT_CALL}(\\d{1,5})(?![\\w.:-])`, "gi");
// The same call, or Test-NetConnection, with a variable as its port: a loop over ports. Only then is a
// bare list of numbers in that command line read as ports.
const CLIENT_LOOP_RE = new RegExp(`${CLIENT_CALL}\\$\\w`, "gi");
// The same loop in Python, `.connect_ex(('10.0.0.5',p))`. The double bracket has to be there: with one, it
// is a database call, `connect('10.0.0.5',user)`.
const PYTHON_LOOP_RE = new RegExp(
  String.raw`\.connect(?:_ex)?\(\s*\(\s*\\?["']${ADDRESS}\\?["']\s*,\s*[a-z_]\w*\s*\)`,
  "gi",
);
const NET_TEST_RE = /\b(?:Test-NetConnection|tnc)\b/i;
const VARIABLE_PORT_RE = /\s-(?:Remote)?Port\s+\$\w/i;
// The numbers of Python's `range(20,1000,2)` are its ends and its step, not ports.
// The digit is asked for first: the look back over spaces then runs once per number, not per space.
export const LOOP_LIST_RE =
  /(?=\d)(?<![\w.,$-]|\brange\(\s*)(\d{1,5}(?:\s*,\s*\d{1,5}){2,})(?!\s*[,.]|[\w-])/g;
const BARE_ADDRESS_RE = new RegExp(`${ADDRESS}(?!\\w|\\.\\d|:\\d|/\\d)`, "g");
const COMMAND_SPLIT_RE = /[;&|\n]+/;

/** The part of a command line that is read, never ending inside a number. */
const readPart = (line: string): string =>
  line.length <= COMMAND_READ ? line : line.slice(0, COMMAND_READ).replace(/\S+$/, "");

const firstGroups = (re: RegExp, text: string): string[] => [...text.matchAll(re)].map((m) => m[1]);

/** The entries of a port list; one that is a range is dropped later, as no whole port number. */
const listEntries = (list: string): string[] => list.trim().split(/\s*,\s*|\s+/);

const eachWithEach = (addresses: readonly string[], ports: readonly string[]): string[][] =>
  [...new Set(addresses)].flatMap((address) => [...new Set(ports)].map((port) => [address, port]));

/** Each address of one command with each port option of it. */
function optionPairs(part: string): string[][] {
  const ports = [
    ...OPTION_RES.flatMap((re) => firstGroups(re, part)),
    ...OPTION_LIST_RES.flatMap((re) => firstGroups(re, part)).flatMap(listEntries),
  ];
  return ports.length ? eachWithEach(firstGroups(BARE_ADDRESS_RE, part), ports) : [];
}

/** The addresses that a PowerShell or Python loop tests, with each port of the lists in the same line. */
function loopPairs(line: string, parts: readonly string[]): string[][] {
  const addresses = [
    ...firstGroups(CLIENT_LOOP_RE, line),
    ...firstGroups(PYTHON_LOOP_RE, line),
    ...parts
      .filter((part) => NET_TEST_RE.test(part) && VARIABLE_PORT_RE.test(part))
      .flatMap((part) => firstGroups(BARE_ADDRESS_RE, part)),
  ];
  return addresses.length
    ? eachWithEach(addresses, firstGroups(LOOP_LIST_RE, line).flatMap(listEntries))
    : [];
}

/** The literal IPv4 addresses and ports one command line names, each pair once. */
export function testedTargets(commandLine: string): Array<{ address: string; port: number }> {
  const line = readPart(commandLine);
  const parts = line.split(COMMAND_SPLIT_RE);
  const pairs = [
    ...[...PAIR_RES, CLIENT_RE].flatMap((re) => [...line.matchAll(re)].map((m) => [m[1], m[2]])),
    ...parts.flatMap(optionPairs),
    ...[...line.matchAll(PORTS_AFTER_RE)].flatMap((m) => eachWithEach([m[1]], listEntries(m[2]))),
    ...loopPairs(line, parts),
  ];
  const counted = new Map([...new Set(pairs.map(([raw]) => raw))].map((raw) => [raw, scannable(raw)]));
  const found = new Map<string, { address: string; port: number }>();
  for (const [rawAddress, rawPort] of pairs) {
    const address = counted.get(rawAddress);
    const port = portNumber(rawPort);
    if (address && port) found.set(`${address} ${port}`, { address, port });
  }
  return [...found.values()];
}

// ───────────────────────────── counting ─────────────────────────────

const programName = (path: string): string =>
  (path.split(/[\\/]/).pop() ?? "").toLowerCase().replace(/\.exe$/, "");

function withTest(slot: Slot, time: number, program: string, index: number): Slot {
  const known = !program || slot.programs.includes(program) || slot.programs.length >= PROGRAMS_PER_SLOT;
  return {
    port: slot.port,
    first: Math.min(slot.first, time),
    last: Math.max(slot.last, time),
    programs: known ? slot.programs : [...slot.programs, program],
    index: time < slot.first ? index : slot.index,
  };
}

/** The stretches in which this address had SCAN_PORTS different ports tested inside one window. */
function spansOf(target: Target): Span[] {
  if (target.slots.size < SCAN_PORTS) return [];
  const tests = [...target.slots.values()]
    .flatMap((slot) => [...new Set([slot.first, slot.last])].map((time) => ({ time, slot })))
    .sort((a, b) => a.time - b.time || a.slot.port - b.slot.port);
  const inWindow = new Map<number, number>(); // port → its tests in the window
  const found: Array<{ from: number; to: number }> = [];
  let from = 0;
  tests.forEach(({ time, slot }, to) => {
    inWindow.set(slot.port, (inWindow.get(slot.port) ?? 0) + 1);
    for (; time - tests[from].time > SCAN_WINDOW_MS; from += 1) {
      const { port } = tests[from].slot;
      const left = (inWindow.get(port) ?? 0) - 1;
      if (left > 0) inWindow.set(port, left);
      else inWindow.delete(port);
    }
    if (inWindow.size < SCAN_PORTS) return;
    const last = found.at(-1);
    if (last && tests[from].time - tests[last.to].time < SCAN_JOIN_MS) last.to = to;
    else found.push({ from, to });
  });
  return found.map((s) => ({
    target,
    start: tests[s.from].time,
    end: tests[s.to].time,
    slots: [...new Set(tests.slice(s.from, s.to + 1).map((t) => t.slot))],
  }));
}

/** The spans of one source, joined into scans. */
function scansOf(spans: readonly Span[]): Scan[] {
  const inOrder = [...spans].sort(
    (a, b) => a.start - b.start || a.target.address.localeCompare(b.target.address),
  );
  const groups: Array<{ end: number; spans: Span[] }> = [];
  for (const span of inOrder) {
    const last = groups.at(-1);
    if (!last || span.start - last.end >= SCAN_JOIN_MS) {
      groups.push({ end: span.end, spans: [span] });
      continue;
    }
    last.spans.push(span);
    last.end = Math.max(last.end, span.end);
  }
  return groups.map((g) => ({ start: g.spans[0].start, end: g.end, spans: g.spans }));
}

function allScans(targets: Iterable<Target>): Scan[] {
  const byOrigin = new Map<string, Span[]>();
  for (const target of targets) {
    const spans = spansOf(target);
    if (!spans.length) continue;
    const known = byOrigin.get(target.origin);
    if (known) known.push(...spans);
    else byOrigin.set(target.origin, spans);
  }
  return [...byOrigin.entries()]
    .flatMap(([origin, spans]) => scansOf(spans).map((scan) => ({ origin, scan })))
    .sort((a, b) => a.scan.start - b.scan.start || a.origin.localeCompare(b.origin))
    .map(({ scan }) => scan);
}

// ───────────────────────────── the row ─────────────────────────────

/** As many whole items as fit in `room` characters; `left` says how much the rest stands for. */
function packed(items: readonly string[], room: number, left: (shown: number) => string): string {
  let shown = items.length;
  const text = (): string =>
    [...items.slice(0, shown), ...(shown < items.length ? [left(shown)] : [])].join(", ");
  // Whole items are dropped from an estimate first: a wide scan holds thousands of them.
  for (let length = 0, i = 0; i < items.length; i += 1) {
    length += items[i].length + 2;
    if (length > room + 2) {
      shown = i;
      break;
    }
  }
  while (shown > 0 && text().length > room) shown -= 1;
  return text();
}

/** Ports in order, neighbours as a range, whole numbers only: `22, 80, 100-119, 5 more`. */
function portList(ports: readonly number[], room: number): string {
  const ranges = ports.reduce<Array<[number, number]>>((all, port) => {
    const last = all.at(-1);
    if (last && port === last[1] + 1 && port !== HIGH_PORT) last[1] = port;
    else all.push([port, port]);
    return all;
  }, []);
  const items = ranges.map(([a, b]) => (a === HIGH_PORT ? HIGH_PORT_TEXT : a === b ? `${a}` : `${a}-${b}`));
  const size = (shown: number): number => ranges.slice(shown).reduce((n, [a, b]) => n + b - a + 1, 0);
  return packed(items, room, (shown) => `${size(shown)} more`);
}

/** The ports tested on each address of the scan, the address with the most ports first. */
function portsByAddress(scan: Scan): Array<{ address: string; ports: number[] }> {
  const byAddress = new Map<string, Set<number>>();
  for (const { target, slots } of scan.spans) {
    const ports = byAddress.get(target.address) ?? new Set<number>();
    for (const slot of slots) ports.add(slot.port);
    byAddress.set(target.address, ports);
  }
  return [...byAddress]
    .map(([address, ports]) => ({ address, ports: [...ports].sort((a, b) => a - b) }))
    .sort((a, b) => b.ports.length - a.ports.length || a.address.localeCompare(b.address));
}

type AddressPorts = ReturnType<typeof portsByAddress>;

function targetText(targets: AddressPorts, room: number): string {
  if (targets.length === 1) {
    const [{ address, ports }] = targets;
    return `${address}: ${portList(ports, Math.max(PORT_ROOM_MIN, room - address.length - 2))}`;
  }
  const text = (shown: number): string => {
    const more = targets.length - shown;
    const rest = more ? `, ${more} more` : "";
    const share = Math.floor((room - rest.length - 2 * (shown - 1)) / shown);
    const list = targets.slice(0, shown).map(({ address, ports }) => {
      return `${address} (${portList(ports, Math.max(PORT_ROOM_MIN, share - address.length - 3))})`;
    });
    return `${list.join(", ")}${rest}`;
  };
  let shown = Math.min(targets.length, ADDRESSES_IN_TEXT);
  while (shown > 1 && text(shown).length > room) shown -= 1;
  return text(shown);
}

/** The programs that made the tests, most used first. A name is log text, so only a plain one is shown. */
function programText(slots: readonly Slot[]): string {
  const counts = new Map<string, number>();
  for (const name of slots.flatMap((s) => s.programs)) counts.set(name, (counts.get(name) ?? 0) + 1);
  const names = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([name]) => name);
  const plain = names.filter((n) => PLAIN_PROGRAM_RE.test(n)).slice(0, PROGRAMS_SHOWN);
  const more = names.length - plain.length;
  const list = [...plain, ...(more ? [`${more} more`] : [])].join(", ");
  return list ? ` [programs: ${list}]` : "";
}

function detailsOf(targets: AddressPorts): string {
  const lines = targets
    .slice(0, ADDRESSES_IN_DETAILS)
    .map(({ address, ports }) => `${address}: ${portList(ports, DETAIL_LINE_MAX)}`);
  const more = targets.length - lines.length;
  return [
    "Ports tested on each address, as far as the log shows:",
    ...lines,
    ...(more ? [`${more} more addresses, not listed`] : []),
    `Every port from ${HIGH_PORT} up counts as one. An approved vulnerability scanner looks the same.`,
  ].join("\n");
}

/** A log field on one short line, without tag brackets. */
const shownName = (name: string, max: number): string => boundedTextTo(breakHashRuns(showToken(name)), max);

function scanRow(scan: Scan, meta: PortScanMeta): MappedEvent {
  const { kind, host, account } = scan.spans[0].target;
  const start = new Date(scan.start).toISOString();
  const end = new Date(scan.end).toISOString();
  const targets = portsByAddress(scan);
  const slots = scan.spans.flatMap((s) => s.slots);
  const distinct = new Set(slots.map((s) => s.port)).size;
  const who = account ? ` (${shownName(account, ACCOUNT_SHOWN_MAX)})` : "";
  const lead =
    `Port scan by ${shownName(host, HOST_SHOWN_MAX) || "an unnamed host"}${who}: at least ${distinct} ports on ` +
    (targets.length > 1 ? `${targets.length} addresses: ` : "");
  const description =
    `${lead}${targetText(targets, LEAD_MAX - lead.length)}. ` +
    `Counted from ${EVIDENCE_TEXT[kind]} between ${start} and ${end}${programText(slots)}`;
  const records = [...new Set(slots.map((s) => s.index))].sort((a, b) => a - b).slice(0, LOCATORS_MAX);
  return {
    timestamp: start,
    description: boundedTextTo(description, DESCRIPTION_MAX),
    severity: "Medium",
    mitre: ["T1046"],
    // No address, port or process field: this row is a count over many of them, and the code that reads
    // those fields (beacons, exfiltration, the address graph) already reads the connections themselves.
    ...(host ? { asset: host } : {}),
    message: detailsOf(targets),
    aggKey: boundedAggKey(`port-scan|${kind}|${start}|${host}|${account}`.toLowerCase()),
    ...(meta.source ? { sources: [meta.source] } : {}),
    canonical: createCanonicalEvent({
      event: { category: "network", type: "port-scan", outcome: "pattern" },
      time: { observed: start, normalized: start },
      evidence: {
        rawRecords: records.map((index) => ({ source: meta.importer, locator: `record:${index}` })),
      },
      producer: {
        importer: meta.importer,
        parserVersion: "1",
        mappingVersion: "port-scan-v1",
        ruleVersions: ["port-scan-v1"],
      },
    }),
  };
}

function noteRow(text: string, severity: Severity, key: string, meta: PortScanMeta): MappedEvent {
  return {
    timestamp: "",
    description: text,
    severity,
    mitre: [],
    aggKey: `port-scan|${key}`,
    ...(meta.source ? { sources: [meta.source] } : {}),
  };
}

/** What the bounds left out is said, never silent. */
function limitNotes(hidden: number, shown: number, unchecked: number, meta: PortScanMeta): MappedEvent[] {
  const more = `Port scan: ${hidden} further scan${hidden === 1 ? "" : "s"} in this import beyond the ${shown} reported, not shown`;
  const flood =
    `Port scan check: ${unchecked} connection records or command lines were not checked for port scans, ` +
    `because this import holds too many different targets`;
  return [
    ...(hidden ? [noteRow(more, "Medium", `omitted|${hidden}`, meta)] : []),
    ...(unchecked ? [noteRow(flood, "Low", `unchecked|${unchecked}`, meta)] : []),
  ];
}

export function createPortScan(meta: PortScanMeta): PortScanCounter {
  const targets = new Map<string, Target>();
  const heldMax = meta.heldMax ?? SCAN_HELD_MAX;
  let held = 0;
  let unchecked = 0;
  /** Counts one test; false when there was no room left to hold it. */
  const note = (
    kind: EvidenceKind,
    row: MappedEvent,
    test: { account: string; address: string; port: number },
    index: number,
  ): boolean => {
    const time = Date.parse(row.timestamp);
    if (!Number.isFinite(time)) return true;
    const host = row.asset ?? "";
    const origin = JSON.stringify([kind, host.toLowerCase(), test.account.toLowerCase()]);
    const key = `${origin}${test.address}`;
    const known = targets.get(key);
    const port = Math.min(test.port, HIGH_PORT);
    const slotKey = Math.floor(time / MINUTE_MS) * (PORT_MAX + 1) + port;
    const slot = known?.slots.get(slotKey);
    if (!slot && held >= heldMax) return false;
    const program = programName(row.processName ?? "");
    const target = known ?? {
      origin,
      kind,
      host,
      account: test.account,
      address: test.address,
      slots: new Map<number, Slot>(),
    };
    if (!known) targets.set(key, target);
    if (!slot) held += 1;
    const base = slot ?? { port, first: time, last: time, programs: [], index };
    target.slots.set(slotKey, withTest(base, time, program, index));
    return true;
  };
  return {
    noteConnection(row, to, index) {
      const address = scannable(to.address);
      if (!address || !row.port) return;
      const test = { account: to.account, address, port: row.port };
      if (!note("connections", row, test, index)) unchecked += 1;
    },
    noteCommand(row, account, index) {
      if (!row.commandLine) return;
      const results = testedTargets(row.commandLine).map((t) =>
        note("commands", row, { account, ...t }, index),
      );
      if (results.includes(false)) unchecked += 1;
    },
    rows() {
      const scans = allScans(targets.values());
      const shown = scans.slice(0, meta.rowsMax ?? SCAN_ROWS_MAX);
      return [
        ...shown.map((scan) => scanRow(scan, meta)),
        ...limitNotes(scans.length - shown.length, shown.length, unchecked, meta),
      ];
    },
  };
}

/** The import's events with their port scan rows last, under their own bound. */
export function withPortScans(
  events: readonly SiemEvent[],
  counter: PortScanCounter,
  opts: { aggregate?: boolean; minSeverity?: Severity },
): SiemEvent[] {
  const rows = counter.rows();
  if (!rows.length) return [...events];
  const summary = aggregateEvents(rows, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: SCAN_ROWS_MAX + 2,
  }).events;
  return [...events, ...summary];
}
