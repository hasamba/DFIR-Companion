import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { parsePsTranscript } from "../../src/analysis/psTranscriptImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { fakePfxDer, fakeTicket, fakeToken } from "../helpers/printedSecretSamples.js";

// Three signs of theft that an importer keeps but nothing graded: a domain password set with
// `net user`, and two things a PowerShell transcript shows on screen: the files Windows keeps saved
// passwords in, and a Kubernetes private key. Rows come from the real importers. Synthetic data only.
// Where in a transcript they are found is psTranscriptKubeKey.test.ts and psTranscriptSavedPasswords.test.ts.

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const OURS = [
  "net_user_domain_password_set",
  "transcript_saved_password_files",
  "transcript_saved_password_files_event",
  "transcript_kube_private_key",
  "transcript_kube_client_key_event",
];

function graded(events: object[]): Array<{ severity: string; ruleIds: string[]; mitre: string[] }> {
  return events.map((e, i) => {
    const event = {
      mitreTechniques: [],
      ...e,
      id: `e${i}`,
      relatedFindingIds: [],
      sourceScreenshots: [],
    } as unknown as ForensicEvent;
    const p = runTagger([event], RULES).perEvent[0];
    const after = p ? applyToForensicEvent(event, p) : event;
    const ruleIds = (p?.ruleIds ?? []).filter((id) => OURS.includes(id));
    return { severity: after.severity, ruleIds, mitre: after.mitreTechniques };
  });
}

const command = (ProcessCommandLine: string) =>
  graded(
    parseMdeHunting(
      JSON.stringify([
        {
          Timestamp: "2026-03-01T08:00:00Z",
          DeviceId: "d1",
          DeviceName: "ws-01.example.test",
          ActionType: "ProcessCreated",
          FileName: "net.exe",
          FolderPath: "C:\\Windows\\System32\\net.exe",
          ProcessCommandLine,
          AccountDomain: "example",
          AccountName: "alice",
          InitiatingProcessFileName: "cmd.exe",
          ReportId: 1,
        },
      ]),
    ).events,
  )[0];

const SEP = "**********************";
const transcript = (typed: string, ...output: string[]) =>
  graded(
    parsePsTranscript(
      [
        SEP,
        "Windows PowerShell transcript start",
        "Start time: 20260301080000",
        "Username: EXAMPLE\\alice",
        "RunAs User: EXAMPLE\\alice",
        "Configuration Name: ",
        "Machine: WS-01 (Microsoft Windows NT 10.0.19045.0)",
        "Host Application: powershell.exe",
        "Process ID: 4242",
        SEP,
        SEP,
        "Command start time: 20260301080010",
        SEP,
        `PS C:\\Users\\alice> ${typed}`,
        ...output,
        SEP,
        "Windows PowerShell transcript end",
        "End time: 20260301080020",
        SEP,
      ].join("\r\n"),
      "PowerShell_transcript.WS-01.AbCdEf12.20260301080000.txt",
    ).events,
  );

describe("net user sets a domain password", () => {
  it.each([
    "net user bob N3w-Passw0rd /domain",
    'net  user "bob smith" "N3w Passw0rd" /domain',
    "C:\\Windows\\System32\\net1 user bob N3w-Passw0rd /domain",
    "net.exe user bob * /DOMAIN",
    "net user bob ******** /do", // Defender hides the password
    "net user bob N3w-Passw0rd /active:yes /domain",
    'cmd.exe /c "net user bob N3w-Passw0rd /domain"',
    "cmd.exe /c cd C:\\Temp && net user bob N3w-Passw0rd /domain",
    '"C:\\Windows\\System32\\net.exe" user bob N3w-Passw0rd /domain',
    // Single quotes, as PowerShell accepts them (#4213).
    `powershell.exe -Command "& 'C:\\Windows\\System32\\net.exe' user bob N3w-Passw0rd /domain"`,
    `powershell.exe -Command "& 'C:\\Windows\\System32\\net1.exe' user 'bob smith' 'N3w Passw0rd' /domain"`,
    "net user 'bob' 'N3w-Passw0rd' /domain",
    // Run by PowerShell directly after -Command (#4226).
    "powershell.exe -NoProfile -Command net user bob N3w-Passw0rd /domain",
    'powershell.exe -Command "net user bob N3w-Passw0rd /domain"',
    "powershell.exe -c net.exe user bob N3w-Passw0rd /domain",
    'powershell.exe -Command "& {net user bob N3w-Passw0rd /domain}"',
  ])("is Medium: %s", (line) => {
    const r = command(line);
    expect(r.ruleIds).toEqual(["net_user_domain_password_set"]);
    expect(r.severity).toBe("Medium");
    expect(r.mitre).toContain("T1098");
  });

  it.each([
    "net user bob /domain",
    'net user "bob smith" /domain',
    "net user /domain",
    "net user /domain bob",
    "net user 'bob smith' /domain", // one name in single quotes, not a name and a password (#4213)
    `powershell.exe -Command "& 'C:\\Windows\\System32\\net.exe' user 'bob smith' /domain"`,
    "net user bob *******", // may be a hidden `/domain`: a lookup
    "net user bob N3w-Passw0rd", // a local account
    "net user bob N3w-Passw0rd /add /domain",
    "net user bob /delete /domain",
    "net user bob 2>&1 /domain",
    "net user bob > out.txt /domain",
    "net user bob & net user carol /domain",
    "net group admins bob /domain",
    "cmd.exe /c echo net user bob N3w-Passw0rd /domain",
    "powershell.exe -Command net user bob /domain",
    'powershell.exe -Command "net user bob N3w-Passw0rd"',
    "powershell.exe -Command \"net user 'bob smith' /domain\"",
    "powershell.exe -c net user bob N3w-Passw0rd /add /domain",
    'powershell.exe -Command "Write-Host net user bob N3w-Passw0rd /domain"',
  ])("is not: %s", (line) => {
    expect(command(line).ruleIds).toEqual([]);
  });
});

describe("a transcript shows saved passwords or keys", () => {
  const HEX = "0123456789ABCDEF".repeat(2);
  // What a login file holds: the PEM text of a key, in base64. Built here, so no key is in this file.
  const pem = (what: string) =>
    Buffer.from(`${"-".repeat(5)}BEGIN ${what}${"-".repeat(5)}\n${"x".repeat(60)}`);
  const KEY = pem("EC PRIVATE KEY").toString("base64");

  it("is Medium when it lists the files of the Windows credential store", () => {
    const rows = transcript(
      "$found",
      "C:\\Users\\alice\\Documents\\notes.txt",
      `C:\\Users\\alice\\AppData\\Local\\Microsoft\\Credentials\\${HEX}`,
    );
    const hit = rows.filter((r) => r.ruleIds.length);
    expect(hit.map((r) => [r.ruleIds, r.severity])).toEqual([
      [["transcript_saved_password_files_event"], "Medium"],
    ]);
    expect(hit[0].mitre).toContain("T1555.004");
  });

  // An output row stored before #4185 has no event of its own for the listing, so the rule still raises it.
  it("still raises an output row with a listing that an earlier version stored", () => {
    const row = {
      description: "PowerShell transcript output [EXAMPLE\\alice]: found: (+1 more line(s))",
      message: `Output: found:\nC:\\Users\\alice\\AppData\\Local\\Microsoft\\Credentials\\${HEX}\nTranscript: a.txt`,
      severity: "Info",
      sources: ["PowerShell transcript"],
    };
    expect(graded([row])).toEqual([
      { severity: "Medium", ruleIds: ["transcript_saved_password_files"], mitre: ["T1555.004"] },
    ]);
  });

  it("is High when it shows the private key of a Kubernetes admin file", () => {
    const rows = transcript("$text", "users:", "- name: admin", `    client-key-data: ${KEY}`);
    const hit = rows.filter((r) => r.ruleIds.length);
    expect(hit.map((r) => [r.ruleIds, r.severity])).toEqual([[["transcript_kube_client_key_event"], "High"]]);
    expect(hit[0].mitre).toContain("T1552.001");
  });

  // An output row stored before #4176 has no event of its own for the key, so the rule still raises it.
  it("still raises an output row that an earlier version stored", () => {
    const row = {
      description: "PowerShell transcript output [EXAMPLE\\alice]: users: (+1 more line(s))",
      message: `Output: users:\n    client-key-data: ${KEY}\nUser: EXAMPLE\\alice\nTranscript: a.txt`,
      severity: "Info",
      sources: ["PowerShell transcript"],
    };
    expect(graded([row])).toEqual([
      { severity: "High", ruleIds: ["transcript_kube_private_key"], mitre: ["T1552.001"] },
    ]);
  });

  it("reads the usual folder listing, where the folder stands above the file names", () => {
    const rows = transcript(
      "gci -Force $dir",
      "",
      "    Directory: C:\\Users\\alice\\AppData\\Local\\Microsoft\\Credentials",
      "",
      "Mode                 LastWriteTime         Length Name",
      "----                 -------------         ------ ----",
      `-a-hs-          3/1/2026   8:00 AM          11068 ${HEX}`,
    );
    expect(rows.flatMap((r) => r.ruleIds)).toEqual(["transcript_saved_password_files_event"]);
  });

  it("reads the key in JSON too", () => {
    const rows = transcript("$text", "{", `  "client-key-data": "${KEY}"`);
    expect(rows.flatMap((r) => r.ruleIds)).toEqual(["transcript_kube_client_key_event"]);
  });

  // #4162: `kubectl config set-credentials` style and .env style listings write `=`.
  it("reads the key after an equals sign, and gives no second row for it", () => {
    for (const line of [`client-key-data=${KEY}`, `client-key-data = "${KEY}"`]) {
      const rows = transcript("$text", line);
      expect(rows.filter((r) => r.severity !== "Info").map((r) => [r.ruleIds, r.severity])).toEqual([
        [["transcript_kube_client_key_event"], "High"],
      ]);
    }
  });

  it("does not raise the row that names a printed secret (#4162)", () => {
    const rows = transcript("$text", fakePfxDer(), fakeTicket(), fakeToken());
    expect(rows.map((r) => r.severity).sort()).toEqual(["High", "Info", "Info", "Info", "Medium", "Medium"]);
    expect(rows.flatMap((r) => r.ruleIds)).toEqual([]);
  });

  it("is quiet for a typed command that only names such a file or key", () => {
    for (const typed of [
      `Test-Path C:\\Users\\alice\\AppData\\Local\\Microsoft\\Credentials\\${HEX}`,
      `Write-Output "client-key-data: ${KEY}" > $null`,
    ])
      expect(transcript(typed, "False").flatMap((r) => r.ruleIds)).toEqual([]);
  });

  it("is quiet for the folder alone, a hidden key, a public certificate, and plain output", () => {
    for (const line of [
      "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Credentials",
      "    client-key-data: DATA+OMITTED",
      "    client-key-data: REDACTED",
      "    client-key-data=REDACTED",
      `    client-certificate-data: ${KEY}`,
      `    client-key-data: ${"QUJD".repeat(30)}`, // an example, not a key
      "example\\alice",
    ])
      expect(transcript("$text", "first line", line).flatMap((r) => r.ruleIds)).toEqual([]);
  });

  it("reads transcripts only", () => {
    const row = {
      description: "PowerShell transcript output copied into another log",
      severity: "Low",
      sources: ["Sysmon"],
    };
    const text = `C:\\Users\\alice\\AppData\\Local\\Microsoft\\Credentials\\${HEX} client-key-data: ${KEY}`;
    expect(graded([{ ...row, message: text }])[0].ruleIds).toEqual([]);
  });
});
