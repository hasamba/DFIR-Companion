import { describe, expect, it } from "vitest";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { timelineRow } from "../../src/analysis/ai/watson/timelineLookup.js";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { parseShellHistoryFile } from "../../src/analysis/bashHistoryImport.js";
import { parseJournald } from "../../src/analysis/journaldImport.js";
import { parseOsqueryLog } from "../../src/analysis/osqueryImport.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import {
  FORMS,
  JWT_CLAIMS,
  KEY_HEADERS,
  PASSWORD,
  leak,
  masked,
  pemKey,
  puttyKey,
  shownKeyLines,
  shownRows,
  words,
} from "./cutMaskingFixtures.js";

// #4211: an importer stores a limited length of a description, and that is the evidence, so it stays as it
// is. When the limit cuts a password in a web address or a token, the masker must know the piece.

type Row = Parameters<typeof timelineRow>[0];
const withId = (e: SiemEvent): Row => ({ ...e, id: "e1", sourceScreenshots: [], relatedFindingIds: [] });
const AUDIT = "msg=audit(1717200000.000:7):";

/** [importer, its row for one command, the characters of the command it stores]. */
const IMPORTERS: readonly (readonly [string, (command: string) => Row, number])[] = [
  ["shell history", (c) => withId(parseShellHistoryFile(`#1717200000\n${c}`).events[0]), 568],
  [
    "osquery",
    (c) =>
      withId(
        parseOsqueryLog(
          JSON.stringify({
            name: "processes",
            hostIdentifier: "web01",
            unixTime: 1717200000,
            action: "added",
            columns: { cmdline: c, uid: "1000" },
          }),
        ).events[0],
      ),
    120,
  ],
  [
    "auditd",
    (c) =>
      withId(
        parseAuditdLog(
          [
            `type=SYSCALL ${AUDIT} arch=c000003e syscall=59 success=yes exit=0 pid=71 auid=1000 uid=0 comm="curl" exe="/usr/bin/curl" key="exec"`,
            `type=PROCTITLE ${AUDIT} proctitle=${Buffer.from(c).toString("hex").toUpperCase()}`,
          ].join("\n"),
        ).events[0],
      ),
    200,
  ],
  [
    "journald",
    (c) =>
      withId(
        parseJournald(
          JSON.stringify({
            __REALTIME_TIMESTAMP: "1717200000000000",
            PRIORITY: "4",
            MESSAGE: c,
            SYSLOG_IDENTIFIER: "backup",
            _HOSTNAME: "web01",
          }),
        ).events[0],
      ),
    582,
  ],
  // #4259: here the cut mark stands before the host that ends the row.
  [
    "Velociraptor shell history",
    (c) =>
      withId(
        parseVelociraptorJson(
          JSON.stringify([
            {
              Line: c,
              OSPath: "/home/lab.example/.bash_history",
              _Source: "Linux.Sys.BashHistory",
              Fqdn: "h1.example",
            },
          ]),
        ).events[0],
      ),
    530,
  ],
];

const form = (name: string): readonly [string, string, string] => {
  const found = FORMS.find(([n]) => n === name);
  if (!found) throw new Error(`no form ${name}`);
  return found;
};

describe.each(IMPORTERS)("a value cut by the length limit of the %s import (#4211)", (_name, row, limit) => {
  /** Slides `text` over the limit and gives each row to `check`; returns how many stored part of `value`. */
  function sweep(text: string, value: string, check: (e: Row, before: number) => void): number {
    let stored = 0;
    for (let before = limit - text.length - 20; before <= limit + 5; before++) {
      const e = row(`curl ${words(before - 5)}${text} ${words(80)}`);
      if (leak(e.description, value) && !e.description.includes(value)) stored++;
      check(e, before);
    }
    return stored;
  }

  it.each(["web address", "web address, no user"])("%s: the AI gets no part of the password", (name) => {
    const [, text, value] = form(name);
    const stored = sweep(text, value, (e, before) => {
      const sent = [e.description, promptDescription(e.description), timelineRow(e)];
      for (const s of sent) expect(leak(masked(s), value), `${before} characters before`).toBe("");
    });
    expect(stored).toBeGreaterThan(5);
  });

  it("token: the AI does not get the part that names a user", () => {
    const [, text, value] = form("JWT");
    const stored = sweep(text, value, (e, before) => {
      const sent = [e.description, promptDescription(e.description)];
      for (const s of sent) expect(leak(masked(s), JWT_CLAIMS), `${before} characters before`).toBe("");
    });
    expect(stored).toBeGreaterThan(5);
  });
});

// #4222: the import puts a key on one line and stores its start, so there is never an END line.
it.each(Object.entries(KEY_HEADERS))("a journald row with a %s that has header lines", (what, headers) => {
  const key = pemKey(what, 25, headers);
  const [, row] = IMPORTERS[3];
  const { description } = row(key.join("\n"));
  expect(shownKeyLines(description, key).length).toBeGreaterThan(4);
  for (const sent of [description, promptDescription(description)])
    expect(shownKeyLines(masked(sent), key)).toEqual([]);
});

// #4236: a PuTTY key file has no BEGIN line. The stored text is the evidence and stays as it is.
it("a journald row with a PuTTY key: stored as before, no private row in what the AI gets", () => {
  const { lines, privateRows } = puttyKey();
  const [, row] = IMPORTERS[3];
  const { description } = row(lines.slice(lines.indexOf(`Private-Lines: ${privateRows.length}`)).join("\n"));
  expect(shownRows(description, privateRows).length).toBeGreaterThan(4);
  for (const sent of [description, promptDescription(description)])
    expect(shownRows(masked(sent), privateRows)).toEqual([]);
});

// #4254: these rows are Medium now, so the AI reads them.
it.each(["amqps", "ftps", "mariadb", "sqlserver", "mysql+pymysql"])(
  "a journald row with a cut %s address reaches the AI without its password",
  (scheme) => {
    const [, row, limit] = IMPORTERS[3];
    const address = [scheme, "://svc:", PASSWORD, "@store.example.com/x"].join("");
    let stored = 0;
    for (let before = limit - address.length - 20; before <= limit + 5; before++) {
      const e = row(`curl ${words(before - 6)} ${address} ${words(80)}`);
      expect(e.severity).toBe("Medium");
      if (leak(e.description, PASSWORD) && !e.description.includes(PASSWORD)) stored++;
      for (const sent of [e.description, promptDescription(e.description), timelineRow(e)])
        expect(leak(masked(sent), PASSWORD), `${before} characters before`).toBe("");
    }
    expect(stored).toBeGreaterThan(5);
  },
);

// #4263: the key is written on one line with its line ends written out, and the END line is cut away.
it.each(["\\n", "#012"])("a command with a key written with %s reaches the AI without a key row", (brk) => {
  const key = pemKey();
  const command = `echo "${key.join(brk)}" > /tmp/k`;
  for (const [name, row] of IMPORTERS) {
    const e = row(command);
    for (const sent of [
      e.description,
      promptDescription(e.description),
      promptDescription(e.description, 300),
    ])
      expect(shownRows(masked(sent), key.slice(1, -1)), name).toEqual([]);
  }
});

// #4263: the space form is known by its shape, so a cut that leaves fewer than 12 characters leaves them
// readable. That is the most the AI can get: swept here at every position.
it("a password stated after a space: no 12 characters of it reach the AI, wherever the cut lands", () => {
  const value = [PASSWORD, "Qm4Rt6Yp"].join("");
  for (const [name, row, limit] of IMPORTERS) {
    for (let before = limit - value.length - 40; before <= limit + 5; before++) {
      const e = row(`curl ${words(before - 5)} password ${value} ${words(80)}`);
      for (const sent of [e.description, promptDescription(e.description)])
        expect(leak(masked(sent), value, 12), `${name}, ${before}`).toBe("");
    }
  }
});

// #4276: PowerShell writes a line end as a backtick and "n" inside a double-quoted string.
const windowsRow = (channel: string, id: number, data: Record<string, string>): Row =>
  withId(
    parseSiemExport(
      JSON.stringify({
        "@timestamp": "2024-06-01T10:00:00Z",
        winlog: { channel, event_id: id, computer_name: "ws01", event_data: data },
      }),
      { minSeverity: "Info" },
    ).events[0],
  );
const POWERSHELL: readonly (readonly [string, (script: string) => Row])[] = [
  [
    "Sysmon EID 1",
    (c) =>
      windowsRow("Microsoft-Windows-Sysmon/Operational", 1, {
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        CommandLine: `powershell.exe -c ${c}`,
        ProcessId: "4242",
      }),
  ],
  [
    "PowerShell 4104",
    (c) => windowsRow("Microsoft-Windows-PowerShell/Operational", 4104, { ScriptBlockText: c }),
  ],
];

describe.each(POWERSHELL)("a key written with PowerShell line ends in a %s row (#4276)", (_name, row) => {
  it.each(["`n", "`r`n"])("joined by %j, cut or whole: the AI gets no key row", (brk) => {
    for (const lines of [6, 25, 49]) {
      const key = pemKey("RSA PRIVATE KEY", lines);
      const { description } = row(`$k = "${key.join(brk)}"`);
      for (const sent of [description, promptDescription(description), promptDescription(description, 300)])
        expect(shownRows(masked(sent), key.slice(1, -1)), `${lines} lines`).toEqual([]);
    }
  });
});
