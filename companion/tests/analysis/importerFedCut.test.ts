import { describe, expect, it } from "vitest";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { boundedDescription, boundedTextTo } from "../../src/analysis/aggKey.js";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { parseShellHistoryFile } from "../../src/analysis/bashHistoryImport.js";
import { parseJournald } from "../../src/analysis/journaldImport.js";
import { parseOsqueryLog } from "../../src/analysis/osqueryImport.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { parseSyslog } from "../../src/analysis/syslogImport.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { leak, masked, words } from "./cutMaskingFixtures.js";

// #4271: here the word that marks a password can stand BEHIND it, so a row ends before a password that the
// length limit would keep without that word. Every value is made up.
const PW = ["Zk9!", "fed", "Qx7+", "Lm4vTr2"].join("");
const AUDIT = "msg=audit(1717200000.000:7):";
const velo = (row: object): string => JSON.stringify([{ ...row, Fqdn: "h1.example" }]);

/** [importer, the description of its row for one command, the characters of the command it stores]. */
const IMPORTERS: readonly (readonly [string, (command: string) => string, number])[] = [
  ["shell history", (c) => parseShellHistoryFile(`#1717200000\n${c}`).events[0].description, 568],
  [
    "osquery",
    (c) =>
      parseOsqueryLog(
        JSON.stringify({
          name: "processes",
          hostIdentifier: "web01",
          unixTime: 1717200000,
          action: "added",
          columns: { cmdline: c, uid: "1000" },
        }),
      ).events[0].description,
    120,
  ],
  [
    "auditd",
    (c) =>
      parseAuditdLog(
        [
          `type=SYSCALL ${AUDIT} arch=c000003e syscall=59 success=yes exit=0 pid=71 auid=1000 uid=0 comm="bash" exe="/usr/bin/bash" key="exec"`,
          `type=PROCTITLE ${AUDIT} proctitle=${Buffer.from(c).toString("hex").toUpperCase()}`,
        ].join("\n"),
      ).events[0].description,
    200,
  ],
  [
    "journald",
    (c) =>
      parseJournald(
        JSON.stringify({
          __REALTIME_TIMESTAMP: "1717200000000000",
          PRIORITY: "4",
          MESSAGE: c,
          SYSLOG_IDENTIFIER: "backup",
          _HOSTNAME: "web01",
        }),
      ).events[0].description,
    582,
  ],
  ["syslog", (c) => parseSyslog(`<12>Jun  1 00:00:00 web01 backup: ${c}`).events[0].description, 585],
  [
    "Velociraptor shell history",
    (c) =>
      parseVelociraptorJson(
        velo({
          Line: c,
          OSPath: "/home/lab.example/.bash_history",
          _Source: "Linux.Sys.BashHistory",
        }),
      ).events[0].description,
    530,
  ],
  [
    "Velociraptor message",
    (c) => parseVelociraptorJson(velo({ Message: c, _Source: "Generic.Client.Info" })).events[0].description,
    575,
  ],
  [
    "SIEM message",
    (c) =>
      parseSiemExport(JSON.stringify([{ "@timestamp": "2024-06-01T00:00:00Z", message: c, host: "web01" }]))
        .events[0].description,
    570,
  ],
];

const FORMS: readonly (readonly [string, string])[] = [
  ["chpasswd pipe", `echo 'admin:${PW}' | chpasswd`],
  ["sudo -S pipe", `echo '${PW}' | sudo -S id`],
  ["sudo -S here-string", `sudo -S id <<< '${PW}'`],
  ["chpasswd here-string", `chpasswd <<< 'admin:${PW}'`],
];

describe.each(IMPORTERS)("a password on standard input, cut by the %s import (#4271)", (_n, row, limit) => {
  it.each(FORMS)("%s: the AI gets no part of the password", (_name, text) => {
    for (let before = Math.max(5, limit - text.length - 30); before <= limit + 30; before++) {
      const description = row(`curl ${words(before - 5)}; ${text}; ${words(90)}`);
      for (const sent of [description, promptDescription(description)])
        expect(leak(masked(sent), PW), `${before} characters before`).toBe("");
    }
  });

  it("a long command with no password keeps its stored length", () => {
    const tail = "; echo done | sudo tee /etc/motd; cat x | sudo sh; ";
    const lengths = new Set<number>();
    for (let before = limit - 60; before <= limit; before += 3) {
      const description = row(`curl ${words(before - 5)}${tail}${words(700)}`);
      expect(masked(description)).not.toContain("REDACTED");
      lengths.add(description.length);
    }
    expect(lengths.size).toBe(1);
  });
});

it("a description with no password is cut as before", () => {
  const text = `echo done | sudo tee /etc/motd ${words(700)}`;
  expect(boundedDescription(text, 600)).toBe(boundedTextTo(text, 600));
});

// The text shortened for the AI is cut a second time, at its own length and from both ends.
it.each(FORMS)("%s across the cut of a shortened description: no part of the password", (_name, text) => {
  for (let at = 0; at <= 1400; at += 3) {
    for (const line of [
      `curl ${words(at)}; ${text}; ${words(1500)}`,
      `curl ${words(1500)}; ${text}; ${words(at)}`,
    ]) {
      expect(leak(masked(promptDescription(line)), PW), `${at}`).toBe("");
    }
  }
});
