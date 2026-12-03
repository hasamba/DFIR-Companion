import { describe, it, expect } from "vitest";
import {
  outputDelta,
  rescanSupported,
  type OutputDelta,
} from "../../src/integrations/tools/toolOutputDelta.js";

// Every case below is comparable; a null here is a failure, not a value to assert on.
function delta(...args: Parameters<typeof outputDelta>): OutputDelta {
  const d = outputDelta(...args);
  if (!d) throw new Error("outputs were not comparable");
  return d;
}

// #3175 — the rule-update re-scan ingests only matches the tool did not already report for the same
// file. Synthetic data only.

const HDR = "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details";
const ROW_A =
  "2026-05-26 12:00:00.000 +00:00,Suspicious Logon,high,WS-EXAMPLE-01,Security,4624,884213,TgtUser: bob";
const ROW_B = '2026-05-26 12:05:00.000 +00:00,New Rule,medium,WS-EXAMPLE-01,Security,4688,884300,"Cmd: a, b"';

describe("rescanSupported", () => {
  it("covers the deterministic rule-driven tools and nothing else", () => {
    for (const t of ["hayabusa", "chainsaw", "velociraptor_cli", "yara"])
      expect(rescanSupported(t)).toBe(true);
    for (const t of ["suricata", "snort", "socrates", "my-custom"]) expect(rescanSupported(t)).toBe(false);
  });
});

describe("outputDelta — Hayabusa CSV", () => {
  it("keeps the header and only the rows not seen before", () => {
    const d = delta("hayabusa", [[HDR, ROW_A].join("\n")], [HDR, ROW_A, ROW_B].join("\n"));
    expect(d.newRecords).toBe(1);
    expect(d.totalRecords).toBe(2);
    expect(d.text).toBe([HDR, ROW_B].join("\n"));
  });

  it("an unchanged replay yields no delta", () => {
    const text = [HDR, ROW_A, ROW_B].join("\n");
    expect(delta("hayabusa", [text], text).newRecords).toBe(0);
    expect(delta("hayabusa", [text], text).text).toBe("");
  });

  it("a reordered or extended header still matches the old rows", () => {
    const hdr2 = "RuleTitle,Timestamp,Level,Computer,Channel,EventID,RecordID,Details,ExtraField";
    const rowA2 =
      "Suspicious Logon,2026-05-26 12:00:00.000 +00:00,high,WS-EXAMPLE-01,Security,4624,884213,TgtUser: bob,x";
    const d = delta("hayabusa", [[HDR, ROW_A].join("\n")], [hdr2, rowA2].join("\n"));
    expect(d.newRecords).toBe(0);
  });

  it("keeps a quoted multi-line field as one record", () => {
    const multi = '2026-05-26 12:06:00.000 +00:00,R,low,WS-EXAMPLE-01,Security,1,2,"line1\nline2"';
    const d = delta("hayabusa", [[HDR, ROW_A].join("\n")], [HDR, ROW_A, multi].join("\n"));
    expect(d.newRecords).toBe(1);
    expect(d.text).toBe([HDR, multi].join("\n"));
  });

  it("a second identical detection is a new occurrence (multiset)", () => {
    const d = delta("hayabusa", [[HDR, ROW_A].join("\n")], [HDR, ROW_A, ROW_A].join("\n"));
    expect(d.newRecords).toBe(1);
  });

  it("diffs against every earlier output for the file", () => {
    const d = delta(
      "hayabusa",
      [[HDR, ROW_A].join("\n"), [HDR, ROW_B].join("\n")],
      [HDR, ROW_A, ROW_B].join("\n"),
    );
    expect(d.newRecords).toBe(0);
  });
});

describe("outputDelta — YARA", () => {
  const before = [
    'OldRule [author="a",date="2026-01-01"] /cases/c1/imports/0001_s.bin',
    "0x10:$a: evil",
  ].join("\n");

  it("a rule whose metadata changed is not a new hit", () => {
    const after = [
      'OldRule [author="a",date="2026-11-30"] /cases/c1/imports/0001_s.bin',
      "0x10:$a: evil",
    ].join("\n");
    expect(delta("yara", [before], after).newRecords).toBe(0);
  });

  it("a new rule's hit is emitted with its string lines", () => {
    const after = [
      'OldRule [author="a"] /cases/c1/imports/0001_s.bin',
      "0x10:$a: evil",
      'NewRule [author="b"] /cases/c1/imports/0001_s.bin',
      "0x20:$x: worse",
    ].join("\n");
    const d = delta("yara", [before], after);
    expect(d.newRecords).toBe(1);
    expect(d.text).toBe(['NewRule [author="b"] /cases/c1/imports/0001_s.bin', "0x20:$x: worse"].join("\n"));
  });

  it("a clean earlier scan (no output) makes every hit new", () => {
    const d = delta("yara", [], "NewRule /cases/c1/imports/0001_s.bin");
    expect(d.newRecords).toBe(1);
  });
});

describe("outputDelta — Chainsaw JSON", () => {
  const doc1 = { kind: "evtx", data: { Event: { System: { EventRecordID: 1, Computer: "WS-EXAMPLE-01" } } } };
  const doc2 = { kind: "evtx", data: { Event: { System: { EventRecordID: 2, Computer: "WS-EXAMPLE-01" } } } };

  it("a group gaining one document yields only that document", () => {
    const before = JSON.stringify([{ name: "Rule X", level: "high", documents: [doc1] }]);
    const after = JSON.stringify([{ name: "Rule X", level: "high", documents: [doc1, doc2] }]);
    const d = delta("chainsaw", [before], after);
    expect(d.newRecords).toBe(1);
    const parsed = JSON.parse(d.text) as Array<Record<string, unknown>>;
    expect(parsed).toHaveLength(1);
    expect(parsed[0].name).toBe("Rule X");
    expect(parsed[0].document).toEqual(doc2);
    expect(parsed[0].documents).toBeUndefined();
  });

  it("key order does not matter", () => {
    const before = JSON.stringify([{ name: "R", document: doc1 }]);
    const after = JSON.stringify([{ document: doc1, name: "R" }]);
    expect(delta("chainsaw", [before], after).newRecords).toBe(0);
  });

  it("reads JSON lines too", () => {
    const before = JSON.stringify({ name: "R", document: doc1 });
    const after = [
      JSON.stringify({ name: "R", document: doc1 }),
      JSON.stringify({ name: "R2", document: doc1 }),
    ].join("\n");
    const d = delta("chainsaw", [before], after);
    expect(d.newRecords).toBe(1);
    expect(JSON.parse(d.text)[0].name).toBe("R2");
  });
});

describe("outputDelta — Velociraptor rows", () => {
  it("diffs JSON rows by content", () => {
    const a = { Title: "A", EventRecordID: 1 };
    const b = { Title: "B", EventRecordID: 2 };
    const d = delta("velociraptor", [JSON.stringify([a])], JSON.stringify([a, b]));
    expect(d.newRecords).toBe(1);
    expect(JSON.parse(d.text)).toEqual([b]);
  });
});
