import { describe, it, expect } from "vitest";
import { importLog, logLedgerApp, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import {
  auditdExport,
  chainsawExport,
  hayabusaExport,
  journaldExport,
  securityOnionExport,
  wazuhExport,
} from "../helpers/siemLogFixtures.js";
import { everyMinutes, syslogFail } from "../helpers/logLedgerFixtures.js";

// #3361: a ledgered log importer's group names its import ("log-<n>:…", "log-hayabusa.<n>:…"), and two
// groups key apart in the raw record (#3294). Undo keeps the raw record's rows and forgets the import's
// ledger batch, so importing the SAME file again must fold back into those rows — not add every row a
// second time under the new import's group. Synthetic fixtures only.

const superRows = async (h: LogLedgerApp) =>
  h.superTimelineStore.collect("c1", (e) => e.sourceRecords?.group);

const CASES: Array<{ source: string; file: string; text: () => string }> = [
  { source: "Hayabusa", file: "hayabusa-results.jsonl", text: () => hayabusaExport(0, 6) },
  { source: "Chainsaw", file: "chainsaw-hunt.json", text: () => chainsawExport(0, 6) },
  { source: "journald", file: "journal.json", text: () => journaldExport(0, 6) },
  { source: "Wazuh", file: "alerts.json", text: () => wazuhExport(0, 6) },
  { source: "Security Onion", file: "so-alerts.json", text: () => securityOnionExport(0, 6) },
  { source: "auditd", file: "audit.log", text: () => auditdExport(0, 6) },
  { source: "syslog", file: "auth.log", text: () => everyMinutes(10, 11, 10, syslogFail).join("\n") },
];

describe.each(CASES)("$source: undo, then import the same file again (#3361)", ({ file, text }) => {
  it("leaves the super-timeline with the rows it had, now under the new import's group", async () => {
    const h = await logLedgerApp();
    await importLog(h, text(), `a-${file}`);
    const before = await superRows(h);
    expect(before.length).toBeGreaterThan(0);

    await undoStep(h, "undo");
    const again = await importLog(h, text(), `a2-${file}`);
    expect(again).not.toContain("duplicate");

    const after = await superRows(h);
    expect(after).toHaveLength(before.length);
    // The kept rows took the re-import's group, so a further plain re-import is a ledger duplicate
    // and the raw record still holds one row per record.
    expect(after.some((g, i) => g !== before[i])).toBe(true);
    const retry = await importLog(h, text(), `a3-${file}`);
    expect(retry).toContain("duplicate record(s) skipped");
    expect(await superRows(h)).toHaveLength(before.length);
  });
});
