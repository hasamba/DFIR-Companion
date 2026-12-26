import { describe, expect, it } from "vitest";
import { parseCrowdstrikeExport } from "../../src/analysis/crowdstrikeImport.js";
import { parseEcarJson } from "../../src/analysis/ecarImport.js";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { parseShellHistoryFile } from "../../src/analysis/bashHistoryImport.js";
import { parseJournald } from "../../src/analysis/journaldImport.js";
import { parseOsqueryLog } from "../../src/analysis/osqueryImport.js";
import { privateKeySignal } from "../../src/analysis/privateKeyText.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { decodeSsmCall } from "../../src/analysis/ssmExecution.js";
import { parseSysdig } from "../../src/analysis/sysdigImport.js";
import { parseSyslog } from "../../src/analysis/syslogImport.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { masked, pemKey, puttyKey, shownRows } from "./cutMaskingFixtures.js";

// #4263: the same line has the same grade whichever log carried it. Every value is made up.

const KEY = pemKey("RSA PRIVATE KEY", 6);
/** A database address with a password, and a key on one line. */
const ADDRESS = ["postgres", "://svc:", "Synth3tic!Qx", "@db.example.com/app"].join("");
const AUDIT = "msg=audit(1717200000.000:7):";

const rows = (commands: readonly string[]): string => commands.join("\n");

/** [importer, its events for these commands]. */
const IMPORTERS: readonly (readonly [string, (commands: readonly string[]) => SiemEvent[]])[] = [
  ["shell history", (c) => parseShellHistoryFile(rows(c.map((x, i) => `#17172000${10 + i}\n${x}`))).events],
  [
    "auditd",
    (c) =>
      parseAuditdLog(
        rows(
          c.flatMap((x, i) => {
            const id = AUDIT.replace(":7)", `:${7 + i})`);
            return [
              `type=SYSCALL ${id} arch=c000003e syscall=59 success=yes exit=0 pid=71 auid=1000 uid=0 comm="sh" exe="/bin/sh" key="exec"`,
              `type=PROCTITLE ${id} proctitle=${Buffer.from(x).toString("hex").toUpperCase()}`,
            ];
          }),
        ),
      ).events,
  ],
  [
    "journald",
    (c) =>
      parseJournald(
        rows(
          c.map((x) =>
            JSON.stringify({
              __REALTIME_TIMESTAMP: "1717200000000000",
              PRIORITY: "6",
              MESSAGE: x,
              SYSLOG_IDENTIFIER: "backup",
              _HOSTNAME: "web01",
            }),
          ),
        ),
      ).events,
  ],
  [
    "syslog",
    // rsyslog writes a line end inside a message as #012.
    (c) =>
      parseSyslog(rows(c.map((x) => `Jun  1 10:00:00 web01 backup: ${x.replace(/\n/g, "#012")}`))).events,
  ],
  [
    "osquery",
    (c) =>
      parseOsqueryLog(
        rows(
          c.map((x) =>
            JSON.stringify({
              name: "process_events",
              hostIdentifier: "web01",
              unixTime: 1717200000,
              action: "added",
              columns: { cmdline: x, uid: "1000" },
            }),
          ),
        ),
      ).events,
  ],
  [
    "sysdig",
    (c) =>
      parseSysdig(
        rows(
          c.map((x, i) =>
            JSON.stringify({
              "evt.num": i + 1,
              "evt.type": "write",
              "evt.dir": ">",
              "evt.datetime": "2024-06-01 10:00:00.000",
              "proc.name": "sh",
              "evt.args": x,
            }),
          ),
        ),
      ).events,
  ],
  [
    "Falco",
    (c) =>
      parseSysdig(
        rows(
          c.map((x) =>
            JSON.stringify({
              rule: "Shell in container",
              priority: "Notice",
              output: x,
              time: "2024-06-01T10:00:00Z",
              output_fields: { "proc.name": "sh" },
            }),
          ),
        ),
      ).events,
  ],
  [
    "shipped syslog",
    (c) =>
      parseSiemExport(
        rows(
          c.map((x) =>
            JSON.stringify({
              "@timestamp": "2024-06-01T10:00:00Z",
              agent: { type: "filebeat" },
              host: { name: "web01" },
              message: x,
            }),
          ),
        ),
      ).events,
  ],
];

const one = (events: SiemEvent[]): SiemEvent => {
  expect(events).toHaveLength(1);
  return events[0];
};

describe.each(IMPORTERS)("a secret in a %s line (#4263)", (_name, events) => {
  it.each([
    ["a database address with a password", `backup --to ${ADDRESS}`, "T1552.001"],
    ["a private key, line ends written out", `echo "${KEY.join("\\n")}" > /tmp/k`, "T1552.004"],
  ])("%s is at least Medium", (_what, command, technique) => {
    const event = one(events([command]));
    expect(["Medium", "High", "Critical"]).toContain(event.severity);
    expect(event.mitreTechniques).toContain(technique);
  });

  it("with masking on, the AI gets no row of the key and no password", () => {
    for (const command of [`echo "${KEY.join("\\n")}" > /tmp/k`, `backup --to ${ADDRESS}`]) {
      const { description } = one(events([command]));
      const sent = masked(promptDescription(description));
      expect(shownRows(sent, KEY.slice(1, -1))).toEqual([]);
      expect(sent).not.toContain("Synth3tic!Qx");
    }
  });

  it("a row with a secret does not fold into an ordinary one", () => {
    expect(events([`backup --to cache`, `backup --to ${ADDRESS}`])).toHaveLength(2);
  });

  it.each([
    ["a search for key files", `grep -r "${KEY[0]}" /home`],
    ["a range printed by sed", `sed -n '/${KEY[0]}/,/${KEY.at(-1)}/p' /tmp/k`],
    ["prose", "password expired for user alice"],
    [
      "a variable in a database address",
      ["connect jdbc:sqlserver", "://srv1:1433;user=a@srv1;password=$PW"].join(""),
    ],
  ])("%s gets no secret technique", (_what, command) => {
    const event = one(events([command]));
    expect(event.mitreTechniques.join()).not.toContain("T1552");
  });
});

// The text of a sysdig or Falco row is not part of its group, and a new token must not make a new row.
it.each(IMPORTERS.filter(([name]) => name === "sysdig" || name === "Falco"))(
  "%s: a sign-in token that changes on each event stays one row",
  (_name, events) => {
    const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
    const commands = Array.from({ length: 20 }, (_, i) =>
      ["auth " + part({ alg: "HS256" }), part({ sub: `user${i}` }), "q7RtY2uXw9Lk4Vb8"].join("."),
    );
    expect(events(commands)).toHaveLength(1);
  },
);

describe("privateKeySignal (#4263)", () => {
  it.each(["\n", "\r\n", "#012", "#015#012", "\\n", " ", "`n", "`r`n"])(
    "finds a whole key joined by %j",
    (brk) => {
      expect(privateKeySignal(KEY.join(brk))?.mitre).toEqual(["T1552.004"]);
    },
  );

  it.each(["\n", "#012", "\\n", "`n"])("finds a key whose END line was cut, joined by %j", (brk) => {
    expect(privateKeySignal(KEY.slice(0, 3).join(brk))).not.toBeNull();
  });

  it("tells two keys apart and counts one key once", () => {
    const other = pemKey("RSA PRIVATE KEY", 6, [], 9);
    const both = [...KEY, ...other, ...KEY].join("\n");
    expect(privateKeySignal(both)?.keys).toHaveLength(2);
  });

  it("reads no key in the path that follows an unquoted search for the BEGIN line", () => {
    const path = "/home/analyst/projects/servicerepo/deployments/certificates";
    expect(privateKeySignal(`grep -r ${KEY[0]} ${path}`)).toBeNull();
  });

  it("reports no key for a BEGIN line alone", () => {
    expect(privateKeySignal(`found ${KEY[0]} in /tmp/k`)).toBeNull();
  });
});

// #4276: a key file printed to a log is one row per line.
describe("privateKeySignal: a message that is only the first line of a key (#4276)", () => {
  const PUTTY = puttyKey().lines.find((line) => line.startsWith("Private-Lines:")) as string;
  const mark = (what: string): string => ["-----", what, "-----"].join("");

  it.each([KEY[0], `  ${KEY[0]}  `, pemKey("OPENSSH PRIVATE KEY", 6)[0], PUTTY])("reports %j", (line) => {
    expect(privateKeySignal(line)).toEqual({ keys: [], mitre: ["T1552.004"] });
  });

  it.each([
    mark("BEGIN CERTIFICATE"),
    mark("BEGIN PUBLIC KEY"),
    mark("BEGIN RSA PUBLIC KEY"),
    mark("END RSA PRIVATE KEY"),
    `/tmp/k:${KEY[0]}`,
    `the file starts with ${KEY[0]}`,
    `head: ${PUTTY}`,
  ])("reports nothing for %j", (line) => {
    expect(privateKeySignal(line)).toBeNull();
  });

  it.each(IMPORTERS.filter(([name]) => name === "journald" || name === "syslog"))(
    "%s: a key split over rows gives one report, on its first line",
    (_name, events) => {
      const reported = events(KEY).filter((e) => e.mitreTechniques?.includes("T1552.004"));
      expect(reported).toHaveLength(1);
      expect(reported[0].severity).toBe("Medium");
      expect(reported[0].description).toContain("BEGIN RSA PRIVATE KEY");
    },
  );
});

const windows = (channel: string, id: number, data: Record<string, string>): SiemEvent[] =>
  parseSiemExport(
    JSON.stringify({
      "@timestamp": "2024-06-01T10:00:00Z",
      winlog: { channel, event_id: id, computer_name: "ws01", event_data: data },
    }),
    { minSeverity: "Info" },
  ).events;

const COMMANDS: readonly (readonly [string, (command: string) => SiemEvent[]])[] = [
  [
    "Sysmon EID 1",
    (c) =>
      windows("Microsoft-Windows-Sysmon/Operational", 1, {
        Image: "C:\\Windows\\System32\\cmd.exe",
        CommandLine: c,
        ProcessId: "4242",
      }),
  ],
  [
    "PowerShell 4104",
    (c) => windows("Microsoft-Windows-PowerShell/Operational", 4104, { ScriptBlockText: c }),
  ],
  [
    "ECAR",
    (c) =>
      parseEcarJson(
        JSON.stringify({
          timestamp_ms: 1717200000000,
          id: "00000000-0000-0000-0000-000000000000",
          hostname: "ws01",
          object: "PROCESS",
          action: "CREATE",
          pid: 4242,
          properties: { image_path: "/bin/sh", command_line: c },
        }),
      ).events,
  ],
  [
    "CrowdStrike",
    (c) =>
      parseCrowdstrikeExport(
        JSON.stringify({
          event_simpleName: "ProcessRollup2",
          timestamp: "1717200000000",
          aid: "0123456789abcdef0123456789abcdef",
          ImageFileName: "/usr/bin/sh",
          CommandLine: c,
          RawProcessId: "4242",
        }),
      ).events,
  ],
];

describe.each(COMMANDS)("a private key written in a %s command (#4276)", (_name, events) => {
  it.each(["\n", " "])("joined by %j is at least Medium", (brk) => {
    const event = one(events(`echo "${KEY.join(brk)}" > /tmp/k`));
    expect(["Medium", "High", "Critical"]).toContain(event.severity);
    expect(event.mitreTechniques).toContain("T1552.004");
  });

  it("a search for key files gets no secret technique", () => {
    expect(one(events(`grep -r "${KEY[0]}" /home`)).mitreTechniques?.join()).not.toContain("T1552.004");
  });
});

describe("a private key in an SSM command (#4276)", () => {
  it.each([
    ["one entry", [`cat > /tmp/k <<EOF\n${KEY.join("\n")}\nEOF`]],
    ["one entry per line", ["cat > /tmp/k <<EOF", ...KEY, "EOF"]],
  ])("sent as %s gets the technique", (_what, commands) => {
    const d = decodeSsmCall(
      "ssm.amazonaws.com",
      "SendCommand",
      { documentName: "AWS-RunShellScript", instanceIds: ["i-0abc123def456789a"], parameters: { commands } },
      { command: { commandId: "cmd-1", status: "Pending" } },
      "",
      "evt-1",
    );
    expect(d?.mitre).toContain("T1552.004");
  });
});
