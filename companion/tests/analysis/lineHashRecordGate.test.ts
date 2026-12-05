import { describe, it, expect } from "vitest";
import { parseSnortLog, parseSnortLogGated } from "../../src/analysis/snortImport.js";
import { parseCombinedLog, parseCombinedLogGated } from "../../src/analysis/combinedLogImport.js";
import { parseSysdig, parseSysdigGated } from "../../src/analysis/sysdigImport.js";
import { parseKapeCsv, parseKapeCsvGated } from "../../src/analysis/kapeImport.js";
import { MAX_ATTACK_VARIANTS } from "../../src/analysis/webRequestDecode.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { fromImporter } from "../../src/analysis/ingest/logOverlapNotice.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";
import {
  accessExport,
  falcoExport,
  falcoRecord,
  snortExport,
  snortLine,
  srumExport,
  sysdigRecord,
} from "../helpers/lineHashLogFixtures.js";

// #3361 part C, inside the parsers: a record the case already holds is not folded into any group's
// count, and without a ledger the gated parse equals the plain one.

const counted = (events: readonly SiemEvent[]) => events.reduce((n, e) => n + (e.count ?? 1), 0);
const keysOf = (seen: { key: string }[]) => seen.map((id) => id.key.replace(/sha256:[0-9a-f]+/, "h"));

describe("Snort: the gated parse (#3361)", () => {
  it("folds only B's new alerts into the group", async () => {
    const a = fakeLedger();
    await parseSnortLogGated(snortExport(0, 20), { recordLedger: a.ledger, assumeYear: 2026 });
    const b = fakeLedger(a.keys());
    const r = await parseSnortLogGated(snortExport(10, 30), { recordLedger: b.ledger, assumeYear: 2026 });
    expect(counted(r.events)).toBe(10);
    expect(r.total).toBe(20);
    expect(r.dropped).toBe(0);
    expect(r.events[0].sourceRecords?.group).toMatch(/^log-t:/);
  });

  it("the key holds no time: a different assumed year still matches", async () => {
    const a = fakeLedger();
    await parseSnortLogGated(snortExport(0, 5), { recordLedger: a.ledger, assumeYear: 2025 });
    const b = fakeLedger(a.keys());
    const r = await parseSnortLogGated(snortExport(0, 5), { recordLedger: b.ledger, assumeYear: 2026 });
    expect(r.events).toEqual([]);
  });

  it("two identical lines stay two records; non-alert lines are never records", async () => {
    const a = fakeLedger();
    await parseSnortLogGated([snortLine(3), "not an alert", snortLine(3)].join("\n"), {
      recordLedger: a.ledger,
      assumeYear: 2026,
    });
    expect(keysOf(a.seen)).toEqual(["log:snort|h|#1", "log:snort|h|#2"]);
  });

  it("without a ledger it is the plain parse", async () => {
    const text = [snortExport(0, 5), "junk line"].join("\n");
    expect(await parseSnortLogGated(text, { assumeYear: 2026 })).toEqual(
      parseSnortLog(text, { assumeYear: 2026 }),
    );
  });
});

describe("combined access log: the gated parse (#3361)", () => {
  it("folds only B's new requests into the group", async () => {
    const a = fakeLedger();
    await parseCombinedLogGated(accessExport(0, 20), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await parseCombinedLogGated(accessExport(10, 30), { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(10);
    expect(r.dropped).toBe(0);
    expect(keysOf(a.seen)[0]).toBe("log:combined-log|h|#1");
  });

  it("the attack-variant bound still applies to stamped rows", async () => {
    const n = MAX_ATTACK_VARIANTS + 5;
    const text = Array.from(
      { length: n },
      (_, k) =>
        `198.51.100.7 - - [01/Mar/2026:11:00:00 +0000] "GET /search?q=1%27%20UNION%20SELECT%20${k},2-- HTTP/1.1" 200 512 "-" "sqlmap/1.7"`,
    ).join("\n");
    const plain = parseCombinedLog(text);
    const gated = await parseCombinedLogGated(text, { recordLedger: fakeLedger().ledger });
    expect(gated.events.length).toBe(plain.events.length);
    expect(gated.events.some((e) => e.description.includes("[overflow:"))).toBe(true);
  });

  it("without a ledger it is the plain parse", async () => {
    const text = [accessExport(0, 5), "garbage"].join("\n");
    expect(await parseCombinedLogGated(text)).toEqual(parseCombinedLog(text));
  });
});

describe("sysdig / Falco: the gated parse (#3361)", () => {
  it("folds only B's new Falco hits; the alert count and host describe the whole file", async () => {
    const a = fakeLedger();
    await parseSysdigGated(falcoExport(0, 4), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await parseSysdigGated(falcoExport(2, 6), { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(2);
    expect(r.alerts).toBe(4);
    expect(r.hostname).toBe("node1.example.test");
    expect(r.dropped).toBe(0);
  });

  it("Falco and sysdig records carry their own identity names", async () => {
    const a = fakeLedger();
    await parseSysdigGated([falcoRecord(1), sysdigRecord(1)].join("\n"), { recordLedger: a.ledger });
    expect(keysOf(a.seen)).toEqual(["log:falco|h|#1", "log:sysdig|h|#1"]);
  });

  it("without a ledger it is the plain parse", async () => {
    const text = [falcoExport(0, 3), sysdigRecord(4), JSON.stringify({ other: 1 })].join("\n");
    expect(await parseSysdigGated(text)).toEqual(parseSysdig(text));
    expect(await parseSysdigGated("")).toEqual(parseSysdig(""));
  });
});

describe("SRUM network (KAPE): the gated parse (#3361)", () => {
  const perRow = (events: readonly SiemEvent[]) => events.filter((e) => /^SRUM network:/.test(e.description));

  it("folds only B's new rows into the group; its bytes are only those rows' samples", async () => {
    const a = fakeLedger();
    await parseKapeCsvGated(srumExport(0, 20, 1000), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await parseKapeCsvGated(srumExport(10, 30, 1000), { recordLedger: b.ledger });
    expect(counted(perRow(r.events))).toBe(10);
    expect(perRow(r.events)[0].transfer?.sent).toBe(10 * 1000);
    expect(r.dropped).toBe(0);
  });

  it("the SRUM total still describes the whole export", async () => {
    const big = 10 * 1024 * 1024;
    const a = fakeLedger();
    await parseKapeCsvGated(srumExport(0, 20, big), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await parseKapeCsvGated(srumExport(10, 30, big), { recordLedger: b.ledger });
    const total = r.events.find((e) => /^SRUM total:/.test(e.description));
    expect(total?.description).toContain(`${20 * big} bytes sent`);
    expect(total?.sourceRecords).toBeUndefined();
  });

  it("other KAPE profiles ignore the ledger", async () => {
    const prefetch = "SourceFilename,ExecutableName,RunCount,LastRun\nC:\\x.pf,X.EXE,2,2026-03-01 11:00:00";
    const a = fakeLedger();
    expect(await parseKapeCsvGated(prefetch, { recordLedger: a.ledger })).toEqual(parseKapeCsv(prefetch));
    expect(a.seen).toEqual([]);
  });

  it("without a ledger it is the plain parse", async () => {
    const text = srumExport(0, 5, 1000);
    expect(await parseKapeCsvGated(text)).toEqual(parseKapeCsv(text));
  });
});

describe("the old-import notice for SRUM (#3361)", () => {
  it("a SRUM total row is a per-file summary, never an old import's record", () => {
    expect(fromImporter("srum-network", { sources: ["SRUM"], description: "SRUM network: curl.exe" })).toBe(
      true,
    );
    expect(fromImporter("srum-network", { sources: ["SRUM"], description: "SRUM total: 2.0 GB sent" })).toBe(
      false,
    );
    expect(fromImporter("falco", { sources: ["Falco"] })).toBe(true);
    expect(fromImporter("sysdig", { sources: ["Falco"] })).toBe(false);
  });
});
