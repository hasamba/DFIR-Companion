import { describe, it, expect } from "vitest";
import { parseSiemExport } from "../../src/analysis/siemImport.js";

// #3919: three Security 4663 reads of DIFFERENT files by one user and process folded into one
// counted row that kept only the first file name, so the Sensitive Access panel showed one access.
// The fold key now carries the object, like a 4657 carries its key (#1670).

function read(objectName: string, handleId: string, second: number): Record<string, unknown> {
  return {
    "@timestamp": `2026-03-04T10:15:0${second}Z`,
    channel: "Security",
    computer_name: "HOST-A.example.com",
    event_id: 4663,
    event_data: {
      SubjectUserSid: "S-1-5-21-1111111111-2222222222-3333333333-1104",
      SubjectUserName: "alice",
      SubjectDomainName: "EXAMPLE",
      SubjectLogonId: "0x3e7a21",
      ObjectServer: "Security",
      ObjectType: "File",
      ObjectName: objectName,
      HandleId: handleId,
      AccessList: "%%4416",
      AccessMask: "0x1",
      ProcessId: "0x1a2c",
      ProcessName: "C:\\Windows\\explorer.exe",
      ResourceAttributes: "S:AI",
    },
  };
}

const parse = (rows: Record<string, unknown>[]) => parseSiemExport(JSON.stringify(rows)).events;

describe("Security 4663 fold key carries the object (#3919)", () => {
  it("keeps reads of different files by one process as one row each", () => {
    const events = parse([
      read("C:\\Share\\a.docx", "0x1f4", 1),
      read("C:\\Share\\b.xlsx", "0x1f8", 2),
      read("C:\\Share\\c.pdf", "0x1fc", 3),
    ]);
    expect(events).toHaveLength(3);
    expect(events.map((e) => e.canonical?.file?.path).sort()).toEqual([
      "C:\\Share\\a.docx",
      "C:\\Share\\b.xlsx",
      "C:\\Share\\c.pdf",
    ]);
  });

  it("still folds repeated reads of the same file", () => {
    const events = parse([read("C:\\Share\\a.docx", "0x1f4", 1), read("C:\\Share\\a.docx", "0x200", 2)]);
    expect(events).toHaveLength(1);
    expect(events[0].count).toBe(2);
  });

  it("keeps two long paths that share a prefix apart", () => {
    const deep = `C:\\Share\\${"d".repeat(200)}`;
    const events = parse([read(`${deep}\\one.docx`, "0x1f4", 1), read(`${deep}\\two.docx`, "0x1f8", 2)]);
    expect(events).toHaveLength(2);
  });
});
