import { describe, expect, it } from "vitest";
import { withoutOtherFindings } from "../../src/analysis/otherFindingsText.js";
import { allEvents, importLog, logLedgerApp } from "../helpers/logLedgerApp.js";

// #4264: a web row that joins another tool's row on a file hash leaves its bundled rule name behind
// in a note, once, however often the files are imported. Through the real route: only there does each
// web row have its own record ledger, so the two never join each other. Synthetic values only.

const HASH = "d41d8cd98f00b204e9800998ecf8427e";
const web = (uri: string, time: string) =>
  `198.51.100.7 - - [01/Mar/2026:${time} +0000] "GET ${uri} HTTP/1.1" 200 512 "-" "Mozilla/5.0"`;
const LOG = [
  web(`/SetupWizard.aspx/x?cb=${HASH}`, "10:00:00"),
  web(`/a?cb=${HASH}&q=1+UNION+SELECT+password+FROM+users--`, "10:05:00"),
].join("\n");
const THOR = JSON.stringify({
  time: "2026-03-01T11:00:00Z",
  hostname: "WS01.example.test",
  scanid: "S-invented",
  level: "Alert",
  module: "Filescan",
  message: "Possibly Dangerous file found",
  file: "C:\\Tools\\invented.exe",
  md5: HASH,
});

const times = (text: string, part: string): number => text.split(part).length - 1;

describe("bundled rule names on a joined row (#4264)", () => {
  it("names each web rule once, on the first import and the next", async () => {
    const h = await logLedgerApp();
    const counts: number[] = [];
    for (const run of [1, 2, 3]) {
      await importLog(h, LOG, `access-${run}.log`);
      await importLog(h, THOR, `thor-${run}.json`);
      counts.push((await h.stateStore.load("c1")).forensicTimeline.length);
    }
    const titles = new Set(
      (await allEvents(h)).flatMap((e) => (e.canonical?.producer?.sigmaMatches ?? []).map((m) => m.title)),
    );
    const timeline = (await h.stateStore.load("c1")).forensicTimeline;
    // The "also reported" note quotes the joined finding whole, its rule name included; once at most.
    const whole = timeline.map((e) => e.description).join("\n");
    const text = withoutOtherFindings(whole);
    expect(titles.size).toBeGreaterThanOrEqual(2);
    for (const title of titles) {
      // A note writes " — " for " - "; the row that is shown writes the name as the rule does.
      const named = new Set([title, title.replace(/ - /g, " — ")]);
      expect(
        [...named].reduce((n, name) => n + times(text, name), 0),
        `${title}\n${text}`,
      ).toBe(1);
      expect(times(whole, title.replace(/ - /g, " — "))).toBeLessThanOrEqual(2);
    }
    expect(counts[2]).toBe(counts[1]);
  }, 90_000);
});
