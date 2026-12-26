// Port tests in Linux audit records (#4164): a loop that opens `/dev/tcp/<host>/<port>` or runs
// `nc -z` writes one or two exec records for every port, each Medium on its own, and more than a
// thousand of them push the attacker's other commands out of the import. Three or more plain tests by
// one account on one machine, with gaps under ten minutes, become one Medium row that replaces them.
//
// The fold rewrites each test row to the same summary text and key and leaves its own time and record
// references, so the shared aggregator does the rest: the first and last time, the count and the record
// ledger's provenance. It must run before the aggregation, and so before the row limit.
//
// Only a whole command that does nothing else counts. A reverse shell, a socket the script then reads,
// a loop and anything with a second command keep their own rows and grades. So does a script that checks
// a few services at a steady pace (#4184); that is read over the whole import, not over one session.

import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { showToken } from "./recordIdentity.js";
import type { MappedEvent } from "./siemImport.js";

export const PORT_TESTS_MIN = 3;
export const PORT_TEST_GAP_MS = 10 * 60_000;

// A service check (#4184): a few targets, each tried again and again at a steady pace.
const CHECK_TARGETS_MAX = 5; // more is a sweep that repeats
const CHECK_ROUNDS_MIN = 10;
const CHECK_SPAN_MIN_MS = 30 * 60_000;
const CHECK_ROUND_MS = 1000; // `timeout` and the shell it starts each write a record for one test
const CHECK_STEADY_SHARE = 0.9; // of the pauses, so that a restart or a few late rounds are allowed
const CHECK_PAUSE_TOLERANCE = 0.2; // of the middle pause
const CHECK_PAUSE_TOLERANCE_MIN_MS = 1000;

const DESCRIPTION_MAX = 600;
const NAME_SHOWN_MAX = 80;
const PORTS_ROOM = 120;
const DETAILS_MAX = 20_000;
const LOCATORS_MAX = 50;
const COMMAND_MAX = 600; // a plain test is short; a longer command is not looked at

const TIMEOUT_RE = /^(?:\/\S*\/)?timeout (?:(?:-[ks] \S+|--?[a-z][a-z-]*(?:=\S+)?) )*\d+(?:\.\d+)?[smhd]? /;
const SHELL_RE = /^(?:\/\S*\/)?(?:ba|da|z|k)?sh -c /;
const QUOTED_RE = /^(["'])([^"']*)\1$/; // the Azure collector keeps the quotes around a script
const HOST = "[\\w.:%-]{1,253}|\\[[\\w.:%]{1,64}\\]";
const SOCKET_RE = new RegExp(`^(?:(?:echo|:) ?)?[<>] ?/dev/(?:tcp|udp)/(${HOST})/(\\d{1,5})$`);
const NETCAT_RE = new RegExp(
  `^(?:/\\S*/)?(?:nc|ncat|netcat)((?: -[zvnur46]*(?:w ?\\d+)?)+) (${HOST}) (\\d{1,5})$`,
);

interface Target {
  host: string;
  port: number;
}

/** The one address and port a plain port test tries, or null when the command does anything else. */
function portTestTarget(commandLine: string): Target | null {
  if (commandLine.length > COMMAND_MAX) return null;
  const run = commandLine.trim().replace(/\s+/g, " ").replace(TIMEOUT_RE, "");
  const test = run.replace(SHELL_RE, "").replace(QUOTED_RE, "$2");
  const socket = SOCKET_RE.exec(test);
  const netcat = socket ? null : NETCAT_RE.exec(test);
  if (netcat && !netcat[1].includes("z")) return null;
  const [host, port] = socket ? [socket[1], socket[2]] : netcat ? [netcat[2], netcat[3]] : ["", ""];
  const n = Number(port);
  return host && n >= 1 && n <= 65_535 ? { host, port: n } : null;
}

export const isPlainPortTest = (commandLine: string): boolean => portTestTarget(commandLine) !== null;

/** The test an audit row records, or null. A command that did not start tested nothing. */
function rowTarget(row: MappedEvent): Target | null {
  const command = row.canonical?.process?.commandLine;
  if (!command || row.canonical?.event.outcome === "failed" || !Number.isFinite(Date.parse(row.timestamp)))
    return null;
  return portTestTarget(command);
}

export const isPortTestRow = (row: MappedEvent): boolean => rowTarget(row) !== null;

interface Test extends Target {
  index: number;
  time: number;
  row: MappedEvent;
}

const accountOf = (row: MappedEvent): string => row.canonical?.account?.id ?? "";
const plural = (n: number, word: string): string =>
  `${n} ${word}${n === 1 ? "" : word.endsWith("s") ? "es" : "s"}`;
const named = (text: string): string => boundedTextTo(showToken(text), NAME_SHOWN_MAX);

/** Whole values that fit in `room` characters, and the number of the rest. */
function listed(values: readonly string[], room: number, separator = ", "): string {
  let used = 0;
  let shown = 0;
  while (shown < values.length && used + values[shown].length + separator.length <= room) {
    used += values[shown].length + separator.length;
    shown += 1;
  }
  const more = values.length - shown;
  return [...values.slice(0, shown), ...(more > 0 ? [`and ${more} more`] : [])].join(separator);
}

/** The mark of a time read from a local clock (#4237), which the summary's own time has too. */
function localClock(row: MappedEvent): { timezone?: string; clockConfidence?: "inferred" } {
  const time = row.canonical?.time;
  return time?.clockConfidence === "inferred" ? { timezone: time.timezone, clockConfidence: "inferred" } : {};
}

type Summary = Pick<
  MappedEvent,
  "description" | "message" | "severity" | "mitre" | "aggKey" | "asset" | "sources" | "canonical"
>;

function summaryOf(tests: readonly Test[]): Summary {
  const { row } = tests[0];
  const start = new Date(tests[0].time).toISOString();
  const end = new Date(tests[tests.length - 1].time).toISOString();
  const byHost = new Map<string, Set<number>>();
  for (const t of tests) byHost.set(t.host, (byHost.get(t.host) ?? new Set()).add(t.port));
  const hosts = [...byHost.keys()];
  const sorted = (ports: Iterable<number>): string[] => [...ports].sort((a, b) => a - b).map(String);
  const ports = sorted(new Set(tests.map((t) => t.port)));
  const [account, machine] = [accountOf(row), row.asset ?? ""];
  // "Test commands", not tests: `timeout` and the shell it starts each write a record for one test.
  const lead =
    `Port tests: ${plural(tests.length, "test command")}` +
    `${account ? ` by ${named(account)}` : ""}${machine ? ` on ${named(machine)}` : ""} tried ` +
    `${plural(ports.length, "port")} on ${plural(hosts.length, "address")} between ${start} and ${end} ` +
    `[ports: ${listed(ports, PORTS_ROOM)}] [addresses: `;
  const room = DESCRIPTION_MAX - lead.length - "and 999999 more]".length;
  const details = hosts.map((h) => `${h}: ${sorted(byHost.get(h)!).join(", ")}`);
  const locators = tests.slice(0, LOCATORS_MAX).flatMap((t) => t.row.canonical?.evidence.rawRecords ?? []);
  return {
    description: boundedTextTo(`${lead}${listed(hosts, room)}]`, DESCRIPTION_MAX),
    message: `Addresses and ports tried:\n${listed(details, DETAILS_MAX, "\n")}`,
    severity: "Medium",
    mitre: ["T1046"],
    aggKey: boundedAggKey(
      `audit-port-tests|${machine.toLowerCase()}|${account.toLowerCase()}|${start}|${tests[0].index}`,
    ),
    ...(row.asset ? { asset: row.asset } : {}),
    ...(row.sources ? { sources: row.sources } : {}),
    // No account or process: the row is a count of commands, not one of them.
    canonical: createCanonicalEvent({
      event: { category: "process", type: "port-tests", outcome: "pattern" },
      ...(machine ? { target: { kind: "host", name: machine } } : {}),
      time: { observed: start, normalized: start, ...localClock(row) },
      evidence: { rawRecords: locators },
      producer: {
        importer: "auditd",
        parserVersion: "1",
        mappingVersion: "audit-port-tests-v1",
        ruleVersions: ["audit-port-tests-v1"],
      },
    }),
  };
}

/** One test row as a member of its summary: its own time and record references, nothing of the command. */
function asMember({ row }: Test, summary: Summary): MappedEvent {
  const { recordRefs, recordHashes, recordConflict, recordHashIdentified } = row;
  return {
    ...summary,
    timestamp: row.timestamp,
    ...(recordRefs ? { recordRefs } : {}),
    ...(recordHashes ? { recordHashes } : {}),
    ...(recordConflict ? { recordConflict } : {}),
    ...(recordHashIdentified ? { recordHashIdentified } : {}),
  };
}

/** True when the tests of one target repeat for a long time with nearly equal pauses. */
function isSteady(tests: readonly Test[]): boolean {
  if (tests.length < CHECK_ROUNDS_MIN) return false;
  const rounds: number[] = [];
  for (const time of tests.map((t) => t.time).sort((a, b) => a - b))
    if (!rounds.length || time - rounds[rounds.length - 1] >= CHECK_ROUND_MS) rounds.push(time);
  if (rounds.length < CHECK_ROUNDS_MIN || rounds[rounds.length - 1] - rounds[0] < CHECK_SPAN_MIN_MS)
    return false;
  const pauses = rounds.slice(1).map((time, i) => time - rounds[i]);
  const middle = [...pauses].sort((a, b) => a - b)[Math.floor(pauses.length / 2)];
  const tolerance = Math.max(CHECK_PAUSE_TOLERANCE_MIN_MS, middle * CHECK_PAUSE_TOLERANCE);
  const steady = pauses.filter((pause) => Math.abs(pause - middle) <= tolerance).length;
  return steady >= pauses.length * CHECK_STEADY_SHARE;
}

/**
 * The tests of one account and machine without its service checks. A check keeps its own rows, one
 * counted row for each command, and a scan by the same account keeps its own times.
 */
function withoutServiceChecks(tests: readonly Test[]): readonly Test[] {
  const byTarget = new Map<string, Test[]>();
  const keyOf = (t: Test): string => `${t.host} ${t.port}`;
  for (const t of tests) {
    const same = byTarget.get(keyOf(t));
    if (same) same.push(t);
    else byTarget.set(keyOf(t), [t]);
  }
  const checked = new Set([...byTarget].filter(([, same]) => isSteady(same)).map(([key]) => key));
  if (checked.size === 0 || checked.size > CHECK_TARGETS_MAX) return tests;
  return tests.filter((t) => !checked.has(keyOf(t)));
}

/** The tests of one account and machine, split where ten minutes pass without one. */
function sessions(tests: readonly Test[]): Test[][] {
  const out: Test[][] = [];
  for (const t of [...tests].sort((a, b) => a.time - b.time || a.index - b.index)) {
    const last = out.at(-1);
    if (last && t.time - last[last.length - 1].time < PORT_TEST_GAP_MS) last.push(t);
    else out.push([t]);
  }
  return out;
}

// One address and port tried again and again is a script that waits for a service. Its rows are one
// counted row already, so it keeps its own text and grade.
const triesSeveral = (tests: readonly Test[]): boolean =>
  tests.some((t) => t.host !== tests[0].host || t.port !== tests[0].port);

/**
 * The mapped audit rows, in their order, with the port tests of each long enough session rewritten to
 * one summary the aggregator folds to a single counted row. Every other row is returned as it is.
 */
export function foldPortTests(rows: readonly MappedEvent[]): MappedEvent[] {
  const groups = new Map<string, Test[]>();
  rows.forEach((row, index) => {
    const target = rowTarget(row);
    if (!target) return;
    const key = JSON.stringify([(row.asset ?? "").toLowerCase(), accountOf(row).toLowerCase()]);
    const test = { ...target, index, time: Date.parse(row.timestamp), row };
    const group = groups.get(key);
    if (group) group.push(test);
    else groups.set(key, [test]);
  });
  const out = [...rows];
  for (const tests of groups.values())
    for (const session of sessions(withoutServiceChecks(tests))) {
      if (session.length < PORT_TESTS_MIN || !triesSeveral(session)) continue;
      const summary = summaryOf(session);
      for (const t of session) out[t.index] = asMember(t, summary);
    }
  return out;
}
