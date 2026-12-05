import { describe, it, expect } from "vitest";
import { parseAwsFlowLog, parseAwsFlowLogGated } from "../../src/analysis/awsFlowLogImport.js";
import { parseAzureFlowLog, parseAzureFlowLogGated } from "../../src/analysis/azureFlowLogImport.js";
import { gateMappedRecords } from "../../src/analysis/lineRecordGate.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";
import { awsFlowLine, azureFlowBlob, azureTuple } from "../helpers/flowLogFixtures.js";

// #3361 part A, inside the parsers: a flow record the case already holds is not folded into any
// group's count or bytes, and without a ledger the gated parse equals the plain one.

const MB = 1_000_000;
const counted = (events: readonly SiemEvent[]) => events.reduce((n, e) => n + (e.count ?? 1), 0);
const awsFile = (from: number, to: number) =>
  Array.from({ length: to - from }, (_, k) => awsFlowLine(from + k, MB)).join("\n");

describe("AWS VPC flow: the gated parse (#3361)", () => {
  it("folds only B's new records into the group: count and bytes", async () => {
    const a = fakeLedger();
    await parseAwsFlowLogGated(awsFile(0, 20), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await parseAwsFlowLogGated(awsFile(10, 30), { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(10);
    expect(r.events[0].transfer).toEqual({ kind: "flow", sent: 10 * MB });
    expect(r.events[0].sourceRecords?.group).toMatch(/^log-t:/);
  });

  it("without a ledger it is the plain parse", async () => {
    const text = [awsFile(0, 5), "2 123456789012 eni-0a1b2c3d - - - - - - - 1 2 - NODATA", "junk"].join("\n");
    expect(await parseAwsFlowLogGated(text)).toEqual(parseAwsFlowLog(text));
  });

  it("the identity is the line and its occurrence, timed by the record's start", async () => {
    const a = fakeLedger();
    const twin = awsFlowLine(3, MB);
    await parseAwsFlowLogGated([twin, twin].join("\n"), { recordLedger: a.ledger });
    expect(a.seen.map((id) => id.key.replace(/sha256:[0-9a-f]+/, "h"))).toEqual([
      "log:aws-vpc-flow|h|#1",
      "log:aws-vpc-flow|h|#2",
    ]);
  });
});

describe("Azure VNet flow: the gated parse (#3361)", () => {
  const blob = (from: number, to: number) =>
    azureFlowBlob(
      Array.from({ length: to - from }, (_, k) => azureTuple(from + k, "B", "10.0.0.6", "198.51.100.7")),
    );

  it("folds only B's new tuples into the hourly group", async () => {
    const a = fakeLedger();
    await parseAzureFlowLogGated(blob(0, 20), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await parseAzureFlowLogGated(blob(10, 30), { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(10);
    expect(r.tuples).toBe(20);
  });

  it("the same tuple under another rule is another record", async () => {
    const a = fakeLedger();
    const tuple = azureTuple(1, "D", "203.0.113.4", "10.0.0.6");
    await parseAzureFlowLogGated(azureFlowBlob([tuple]), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const other = azureFlowBlob([tuple]).replace("DefaultRule_AllowInternetOutBound", "UserRule_DenySsh");
    const r = await parseAzureFlowLogGated(other, { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(1);
  });

  it("without a ledger it is the plain parse", async () => {
    const text = azureFlowBlob([azureTuple(1, "B", "10.0.0.6", "198.51.100.7"), "not,a,tuple"]);
    expect(await parseAzureFlowLogGated(text)).toEqual(parseAzureFlowLog(text));
  });
});

describe("gateMappedRecords (#3361)", () => {
  const row = (n: number) => ({
    timestamp: "2026-03-01T11:00:00.000Z",
    description: `r${n}`,
    severity: "Low" as const,
    mitre: [],
    aggKey: `k${n}`,
  });
  const id = (n: number) => ({ key: `k${n}`, payloadHash: `h${n}`, hashIdentified: false });

  it("maps only non-duplicates, stamps kept rows and counts duplicates", async () => {
    const mappedCalls: number[] = [];
    const { ledger } = fakeLedger(new Set(["k2"]));
    const out = await gateMappedRecords(ledger, [1, 2, 3], id, (n) => {
      mappedCalls.push(n);
      return n === 3 ? null : row(n);
    });
    expect(mappedCalls).toEqual([1, 3]);
    expect(out.duplicates).toBe(1);
    expect(out.rows.map((r) => r.recordRefs)).toEqual([["k1"]]);
  });

  it("without a ledger maps every record unstamped", async () => {
    const out = await gateMappedRecords(undefined, [1, 2], id, row);
    expect(out.rows).toEqual([row(1), row(2)]);
    expect(out.duplicates).toBe(0);
  });
});
