// #3774 — the App Gateway importer numbers records per file (`record:<n>`), so an access row from one
// upload and a WAF row from another can share a record id and a second while being two different
// records. Record identity (correlate step 0b, observationCount) reads the App Gateway category from
// the row's sources. Synthetic values only (agw-test gateway, 203.0.113.x, example.test).
import { describe, expect, it } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { independentToolCount } from "../../src/analysis/observationCount.js";
import { recordKey } from "../../src/analysis/correlateRecordClusters.js";
import { AGW_ACCESS_SOURCE, AGW_WAF_SOURCE } from "../../src/analysis/appGatewayImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const AT = "2026-01-01T10:00:00.000Z";

function row(
  id: string,
  sources: string[],
  description: string,
  over: Partial<ForensicEvent> = {},
): ForensicEvent {
  return {
    id,
    timestamp: AT,
    description,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    sources,
    sourceRecordId: "record:0",
    ...over,
  };
}

const access = (over: Partial<ForensicEvent> = {}) =>
  row("acc", [AGW_ACCESS_SOURCE], "GET /index.html -> 200 (host app.example.test) from 203.0.113.20", over);
// A stored WAF row from before #3718: no canonical join block, only its sources and record id.
const wafRow = (over: Partial<ForensicEvent> = {}) =>
  row(
    "waf",
    [AGW_WAF_SOURCE],
    "WAF Matched rule 942100 (SQLi): SQL Injection Attack — /item.aspx from 203.0.113.50",
    over,
  );

// protects=#3774: an access row and a WAF row from different uploads with one per-file record number
// and one second stay two forensic rows, in either input order; fails_when=step 0b unions them;
// no_claim=same-category rows from two files (step 0 exact dedup still applies, R3).
describe("correlate step 0b keeps App Gateway categories apart (#3774)", () => {
  it("access then WAF: two rows, the WAF row keeps its own description", () => {
    const out = correlateEvents([access(), wafRow()]);
    expect(out).toHaveLength(2);
    expect(out.find((e) => e.sources?.includes(AGW_WAF_SOURCE))?.description).toContain("rule 942100");
  });

  it("WAF then access: two rows", () => {
    expect(correlateEvents([wafRow(), access()])).toHaveLength(2);
  });

  it("a second correlate pass over the result is still two rows", () => {
    expect(correlateEvents(correlateEvents([access(), wafRow()]))).toHaveLength(2);
  });
});

// protects=step 0b's #688 merge for every other importer; fails_when=the category scoping leaks to
// non-App-Gateway rows or to ids that are not a bare per-file record number; no_claim=App Gateway.
describe("record identity is unchanged outside App Gateway (#3774)", () => {
  it("two parsers reading one Windows record still merge", () => {
    const a = row("h", ["Hayabusa"], "Logon 4624 alice", { sourceRecordId: "Security:4711", asset: "ws1" });
    const b = row("c", ["Chainsaw"], "Successful logon by alice", {
      sourceRecordId: "Security:4711",
      asset: "ws1",
    });
    expect(correlateEvents([a, b])).toHaveLength(1);
  });

  it("the key carries the category only for App Gateway rows with a bare record number", () => {
    expect(recordKey(access())).not.toBe(recordKey(wafRow()));
    expect(recordKey(row("x", ["Hayabusa"], "d"))).toBe("record:0");
    expect(recordKey(access({ sourceRecordId: "Security:7" }))).toBe("Security:7");
    expect(recordKey(row("m", [AGW_ACCESS_SOURCE, AGW_WAF_SOURCE], "d"))).toBe("record:0");
  });
});

// protects=#3774 in the corroboration count: an access row and a WAF row sharing a per-file record
// number are two records, so their tools are not folded into one reader; fails_when=the count reads
// them as one record (independent 1); no_claim=rows already merged before the fix (recordReaders).
describe("independentToolCount does not treat the pair as one record (#3774)", () => {
  it("counts two independent tools", () => {
    expect(independentToolCount([access(), wafRow()])).toEqual({ independent: 2, readings: 2 });
  });
});
