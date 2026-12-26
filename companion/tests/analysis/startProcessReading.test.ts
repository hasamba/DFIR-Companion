import { describe, it, expect } from "vitest";
import { startProcessCommands } from "../../src/analysis/startProcessReading.js";
import { expectLinearScan } from "../helpers/growth.js";

// Start-Process takes the program and its arguments apart. The reader puts them back together as the
// command Windows runs, so the rules read it like a typed one (#4226). Synthetic texts only.

const CATALOG = "wbadmin.exe delete catalog -quiet";

describe("startProcessCommands — value forms", () => {
  it.each([
    ["one text", "Start-Process wbadmin -ArgumentList 'delete catalog -quiet'"],
    ["double quotes", 'Start-Process wbadmin -ArgumentList "delete catalog -quiet"'],
    ["a quoted list", "Start-Process wbadmin -ArgumentList 'delete','catalog','-quiet'"],
    ["a quoted list with spaces", "Start-Process wbadmin -ArgumentList 'delete' , 'catalog', '-quiet'"],
    ["a list without quotes", "Start-Process wbadmin -ArgumentList delete,catalog,-quiet"],
    ["an array", "Start-Process wbadmin -ArgumentList @('delete', 'catalog', '-quiet')"],
    ["parentheses", "Start-Process wbadmin -ArgumentList ('delete','catalog','-quiet')"],
    ["the second value", "Start-Process wbadmin 'delete catalog -quiet'"],
    ["the short name", "saps wbadmin 'delete catalog -quiet'"],
    ["another letter case", "start-process WBADMIN.EXE -argumentlist 'delete catalog -quiet'"],
    ["a colon after the option", "Start-Process -FilePath:wbadmin -ArgumentList:'delete catalog -quiet'"],
    ["-Args", "Start-Process wbadmin -Args 'delete catalog -quiet'"],
    ["-Arg", "Start-Process wbadmin -Arg 'delete catalog -quiet'"],
    ["the arguments first", "Start-Process -ArgumentList 'delete catalog -quiet' -FilePath wbadmin"],
    ["the arguments first, program without a name", "saps -Args delete,catalog,-quiet wbadmin"],
    [
      "other options",
      "Start-Process -Wait -Verb RunAs -FilePath wbadmin -WindowStyle Hidden -NoNewWindow -ArgumentList 'delete catalog -quiet' -PassThru",
    ],
    [
      "an option value in parentheses",
      "Start-Process wbadmin -Credential (Get-Credential 'bob') -ArgumentList 'delete catalog -quiet'",
    ],
    ["a switch with a value", "Start-Process wbadmin -Wait:$true -ArgumentList 'delete catalog -quiet'"],
    ["a value in a variable", "Start-Process wbadmin -Credential $c -ArgumentList 'delete catalog -quiet'"],
    [
      "a JSON-style quote",
      String.raw`powershell.exe -Command "Start-Process wbadmin -ArgumentList \"delete catalog -quiet\""`,
    ],
    [
      "inside a quoted command",
      `powershell.exe -c "Start-Process wbadmin -ArgumentList delete,catalog,-quiet"`,
    ],
    ["the module name", "Microsoft.PowerShell.Management\\Start-Process wbadmin 'delete catalog -quiet'"],
  ])("reads %s", (_form, text) => {
    expect(startProcessCommands(text).map((c) => c.toLowerCase())).toEqual([CATALOG]);
  });

  it.each([
    [
      "a backtick at the line end",
      "Start-Process wbadmin `\r\n  -ArgumentList `\r\n  'delete catalog -quiet'",
    ],
    ["a line end after a comma", "Start-Process wbadmin -ArgumentList 'delete',\n  'catalog',\n  '-quiet'"],
    ["one argument per line", "Start-Process wbadmin -ArgumentList @(\n 'delete',\n 'catalog'\n '-quiet'\n)"],
  ])("reads over lines: %s", (_form, text) => {
    expect(startProcessCommands(text)).toEqual([CATALOG]);
  });

  it("keeps a path, adds .exe only to a name without an extension, and quotes a path with a space", () => {
    expect(
      startProcessCommands("Start-Process -FilePath 'C:\\Windows\\System32\\wbadmin.exe' 'delete catalog'"),
    ).toEqual(["C:\\Windows\\System32\\wbadmin.exe delete catalog"]);
    expect(startProcessCommands("Start-Process C:\\Tools\\run.cmd /all")).toEqual([
      "C:\\Tools\\run.cmd /all",
    ]);
    expect(
      startProcessCommands("Start-Process 'C:\\Program Files\\7-Zip\\7z' 'a D:\\x.7z D:\\Data'"),
    ).toEqual(['"C:\\Program Files\\7-Zip\\7z.exe" a D:\\x.7z D:\\Data']);
  });

  it("reads the quotes inside a text as PowerShell does", () => {
    expect(startProcessCommands("Start-Process net 'user ''Bob B'' /domain'")).toEqual([
      "net.exe user 'Bob B' /domain",
    ]);
    expect(startProcessCommands('Start-Process net "user `"Bob B`" /domain"')).toEqual([
      'net.exe user "Bob B" /domain',
    ]);
    expect(startProcessCommands('Start-Process net "user ""Bob B"" /domain"')).toEqual([
      'net.exe user "Bob B" /domain',
    ]);
  });

  it("reads each command of a script once", () => {
    const text = "Start-Process net 'view'\nStart-Process arp '-a'; Start-Process net 'view'";
    expect(startProcessCommands(text)).toEqual(["net.exe view", "arp.exe -a"]);
  });
});

describe("startProcessCommands — one command only", () => {
  it.each([
    ["; ", "Start-Process wevtutil -Wait; Start-Example -ArgumentList 'cl'"],
    ["|", "Start-Process wevtutil -Wait | Start-Example -ArgumentList 'cl'"],
    ["&", "Start-Process wevtutil -Wait & Start-Example -ArgumentList 'cl'"],
    ["a line end", "Start-Process wevtutil -Wait\nStart-Example -ArgumentList 'cl'"],
    ["a comment", "Start-Process wevtutil -Wait # -ArgumentList 'cl'"],
    ["a closing brace", "if ($x) { Start-Process wevtutil } -ArgumentList 'cl'"],
    ["a closing parenthesis", "(Start-Process wevtutil -PassThru) -ArgumentList 'cl'"],
  ])("stops at %s", (_stop, text) => {
    expect(startProcessCommands(text)).toEqual([]);
  });

  it.each([
    ["no Start-Process", "wbadmin delete catalog -quiet"],
    ["no arguments", "Start-Process wbadmin -Wait"],
    ["nothing after it", "Start-Process"],
    ["a program in a variable", "Start-Process $setup -ArgumentList '/quiet'"],
    ["a program in a quoted variable", "Start-Process \"$setup\" -ArgumentList '/quiet'"],
    ["a program from an expression", "Start-Process (Join-Path $d 'x.exe') -ArgumentList '/quiet'"],
    ["a quote that is not closed", "Start-Process wbadmin -ArgumentList 'delete catalog"],
    ["an array that is not closed", "Start-Process wbadmin -ArgumentList @('delete', 'catalog'"],
    ["a text built with an operator", "Start-Process wbadmin -ArgumentList ('delete' + $x)"],
    ["a longer word", "Restart-Process wbadmin 'delete catalog'; Start-ProcessX wbadmin 'delete catalog'"],
    ["a folder with the short name", "dir C:\\saps wbadmin 'delete catalog'"],
    ["parameters in a table", "Start-Process @params"],
  ])("gives no answer for %s", (_why, text) => {
    expect(startProcessCommands(text)).toEqual([]);
  });
});

describe("startProcessCommands — limits", () => {
  it("leaves out a command longer than 2,000 characters", () => {
    const list = (n: number) => `Start-Process x -ArgumentList '${"a".repeat(n)}'`;
    expect(startProcessCommands(list(1900))).toHaveLength(1);
    expect(startProcessCommands(list(2100))).toEqual([]);
    expect(startProcessCommands(`Start-Process x ${"a".repeat(2100)}`)).toEqual([]);
  });

  it("returns at most 100 different commands", () => {
    const text = Array.from({ length: 150 }, (_, i) => `Start-Process x 'n${i}'`).join("\n");
    expect(startProcessCommands(text)).toHaveLength(100);
  });

  it.each([
    ["the name alone", "Start-Process "],
    ["quotes that are not closed", "Start-Process x -ArgumentList '"],
    ["arrays that are not closed", "Start-Process x -ArgumentList @( "],
    ["groups that are not closed", "Start-Process x -Credential ((( "],
    ["a long list", "Start-Process x a,"],
  ])("takes linear time for a text that repeats %s", (label, unit) => {
    expectLinearScan(label, (n) => startProcessCommands(unit.repeat(n)), 500);
  });
});
