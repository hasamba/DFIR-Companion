// #4280: the older log's 800 row and the 4104 row of one command must read the same commands. The
// text after the command in each row (the next field, the host) is not part of it.
import { describe, it, expect } from "vitest";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { scriptCommandFacts } from "../../src/analysis/scriptBlockCommands.js";
import { backfillScriptCommandFindings } from "../../src/analysis/scriptBlockCommandFindings.js";
import type { ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";

const CONTEXT =
  "\tDetailSequence=1\r\n\tDetailTotal=1\r\n\r\n\tUserId=CORP\\demo-a\r\n\tHostName=ConsoleHost";
const OLD = "Windows PowerShell";
const PWSH = "Microsoft-Windows-PowerShell/Operational";

const record = (channel: string, eventId: number, data: object, message?: string) => ({
  event_id: eventId,
  channel,
  computer_name: "ws07.example.com",
  "@timestamp": "2026-09-22T08:33:05Z",
  event_data: data,
  ...(message ? { message } : {}),
});

const rows = (records: object[], id: string): ForensicEvent[] =>
  parseSiemExport(JSON.stringify(records)).events.map((e, i) => ({
    ...(e as unknown as ForensicEvent),
    id: `${id}${i}`,
    relatedFindingIds: [],
  }));

const echo = (names: string[]) =>
  (names.length ? names : ["Out-Default"])
    .map((n) => `CommandInvocation(${n}): "${n}"\r\nParameterBinding(${n}): name="InputObject"; value="1"`)
    .join("\r\n");

const old = (command: string, invoked: string[] = [], message?: string): ForensicEvent =>
  rows([record(OLD, 800, { param1: command, param2: CONTEXT, param3: echo(invoked) }, message)], "a")[0];

const block = (text: string, message?: string): ForensicEvent =>
  rows([record(PWSH, 4104, { ScriptBlockText: text }, message)], "b")[0];

const commands = (e: ForensicEvent) =>
  scriptCommandFacts(e)
    .map((f) => f.command)
    .sort();

const findings = (...events: ForensicEvent[]) => {
  const state = {
    caseId: "INC-0000-000",
    findings: [],
    forensicTimeline: events,
    iocs: [],
  } as unknown as InvestigationState;
  return backfillScriptCommandFindings(state, new Set(events.map((e) => e.id)), "2026-09-22T10:00:00Z")
    .findings;
};

describe("one command in an 800 row and a 4104 row", () => {
  it.each<[string, string[], string[]]>([
    ["dsquery user", [], ["dsquery user"]],
    ["Get-ADGroupMember", ["Get-ADGroupMember"], ["Get-ADGroupMember"]],
    ["vssadmin create shadow /for=C:", [], ["vssadmin create shadow /for=C:"]],
    ["gpresult /r", [], ["gpresult /r"]],
    ["dsquery user - Payload=1", [], ["dsquery user - Payload=1"]],
    ["net user a @ b /domain", [], ["net user a @ b /domain"]],
    ["hostname | gpresult /r", ["gpresult"], ["gpresult /r"]],
    ["hostname; dsquery user", [], ["dsquery user"]],
    [
      'Get-ADTrust -Filter *; Get-ADGroupMember "Domain Admins"',
      ["Get-ADTrust", "Get-ADGroupMember"],
      ['Get-ADGroupMember "Domain Admins"', "Get-ADTrust -Filter *"],
    ],
  ])("is read the same way: %s", (line, invoked, expected) => {
    expect(commands(old(line, invoked))).toEqual(expected);
    expect(commands(block(line))).toEqual(expected);
  });

  it("keeps a command behind a pipe or semicolon after a quoted separator", () => {
    const line = "Write-Output 'a - Payload=b @ c' | Get-Process; Get-ADTrust";
    for (const e of [old(line), block(line)]) expect(commands(e)).toEqual(["Get-ADTrust", "Get-Process"]);
  });

  it("keeps a command the script runs both bare and with arguments", () => {
    const line = "Get-ADTrust; Get-ADTrust -Filter *";
    for (const e of [old(line, ["Get-ADTrust"]), block(line)])
      expect(commands(e)).toEqual(["Get-ADTrust", "Get-ADTrust -Filter *"]);
  });

  it("keeps a name only the invocation list holds", () => {
    expect(commands(old("hostname", ["Get-ADDomain"]))).toEqual(["Get-ADDomain"]);
    expect(commands(old('Get-ADGroupMember "x"', ["Get-ADGroup"]))).toEqual([
      "Get-ADGroup",
      'Get-ADGroupMember "x"',
    ]);
  });

  it.each([
    "nltest /domain_trusts; dsquery user",
    "Get-ADTrust; Get-ADGroupMember",
    'Get-ADTrust -Filter *; Get-ADGroupMember "Domain Admins"',
  ])("gives one finding: %s", (line) => {
    const invoked = ["Get-ADTrust", "Get-ADGroupMember"].filter((n) => line.includes(n));
    expect(findings(old(line, invoked), block(line))).toHaveLength(1);
  });

  it("gives one finding when both records carry their message", () => {
    const line = "Get-ADTrust -Filter *; Get-ADGroupMember";
    const invoked = ["Get-ADTrust", "Get-ADGroupMember"];
    const oldMessage =
      `Pipeline execution details for command line: ${line}. \r\n\r\nContext Information: \r\n${CONTEXT}` +
      `\r\n\r\nDetails: \r\n${echo(invoked)}`;
    const blockMessage = `Creating Scriptblock text (1 of 1):\r\n${line}\r\n\r\nScriptBlock ID: e643e141`;
    expect(commands(block(line, blockMessage))).toEqual(commands(old(line, invoked, oldMessage)));
    expect(findings(old(line, invoked, oldMessage), block(line, blockMessage))).toHaveLength(1);
  });

  it.each(["nltest /domain_trusts", "Get-ADTrust -Filter *", "gpresult /r"])(
    "stops at the full stop the 800 message puts after the command: %s",
    (line) => {
      const oldMessage =
        `Pipeline execution details for command line: ${line}. \r\n\r\nContext Information: ` +
        `\r\n${CONTEXT}\r\n\r\nDetails: \r\n${echo([])}`;
      const blockMessage = `Creating Scriptblock text (1 of 1):\r\n${line}\r\n\r\nScriptBlock ID: e643e141`;
      expect(commands(old(line, [], oldMessage))).toEqual([line]);
      expect(commands(block(line, blockMessage))).toEqual([line]);
    },
  );

  it("reads rows that stand for repeats, and rows with a note after the host", () => {
    const twice = record(PWSH, 4104, { ScriptBlockText: "gpresult /r" });
    const [aggregated] = rows([twice, twice], "c");
    expect(commands(aggregated)).toEqual(["gpresult /r"]);
    const one = block("gpresult /r");
    const noted = { ...one, description: `${one.description} [signed in from 10.0.0.1] [x2]` };
    expect(commands(noted)).toEqual(["gpresult /r"]);
  });

  it("keeps two different commands as two findings", () => {
    expect(findings(old("nltest /domain_trusts"), block("nltest /all_trusts"))).toHaveLength(2);
    expect(
      findings(
        old("nltest /domain_trusts; dsquery user - Payload=1"),
        block("nltest /domain_trusts; dsquery user"),
      ),
    ).toHaveLength(2);
  });

  // The rows keep only the start of a long command, so the two records read different sets.
  it("leaves a long line split", () => {
    const line = `nltest /domain_trusts; Write-Output '${"x".repeat(420)}'; Get-ADGroupMember "x"`;
    expect(findings(old(line, ["Get-ADTrust", "Get-ADGroupMember"]), block(line))).toHaveLength(2);
  });
});
