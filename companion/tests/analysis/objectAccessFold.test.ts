import { describe, it, expect } from "vitest";
import { parseSiemExport } from "../../src/analysis/siemImport.js";

// #3919: three Security 4663 reads of DIFFERENT files by one user and process folded into one
// counted row that kept only the first file name, so the Sensitive Access panel showed one access.
// The fold key now carries the object, like a 4657 carries its key (#1670).

function read(objectName: string, handleId: string, second: number, mask = "0x1"): Record<string, unknown> {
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
      AccessMask: mask,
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

  it("still folds repeated reads of the same file on the same handle", () => {
    const events = parse([read("C:\\Share\\a.docx", "0x1f4", 1), read("C:\\Share\\a.docx", "0x1f4", 2)]);
    expect(events).toHaveLength(1);
    expect(events[0].count).toBe(2);
  });

  // #3920: each open of a file gets a new handle; repeated reads of one file still fold, so a busy
  // file server does not get one forensic row per open.
  it("folds reads of the same file on different handles", () => {
    const events = parse([read("C:\\Share\\a.docx", "0x1f4", 1), read("C:\\Share\\a.docx", "0x200", 2)]);
    expect(events).toHaveLength(1);
    expect(events[0].count).toBe(2);
  });

  // #3920: a DELETE access keeps its handle, because the deletion pairing joins 4656 / 4660 by it.
  it("keeps DELETE accesses of the same file on different handles apart", () => {
    const events = parse([
      read("C:\\Share\\a.docx", "0x1f4", 1, "0x10000"),
      read("C:\\Share\\a.docx", "0x200", 2, "0x10000"),
    ]);
    expect(events).toHaveLength(2);
  });

  it("keeps two long paths that share a prefix apart", () => {
    const deep = `C:\\Share\\${"d".repeat(200)}`;
    const events = parse([read(`${deep}\\one.docx`, "0x1f4", 1), read(`${deep}\\two.docx`, "0x1f8", 2)]);
    expect(events).toHaveLength(2);
  });
});

// #3920: the handle-request, handle-closed and object-deleted records carry the same identity.
function rec(eventId: number, second: number, data: Record<string, string>): Record<string, unknown> {
  return {
    "@timestamp": `2026-03-04T10:15:0${second}Z`,
    channel: "Security",
    computer_name: "HOST-A.example.com",
    event_id: eventId,
    event_data: {
      SubjectUserSid: "S-1-5-21-1111111111-2222222222-3333333333-1104",
      SubjectUserName: "alice",
      SubjectDomainName: "EXAMPLE",
      SubjectLogonId: "0x3e7a21",
      ProcessId: "0x1a2c",
      ProcessName: "C:\\Windows\\System32\\cmd.exe",
      ...data,
    },
  };
}

describe("Security object-access fold key carries object, process, handle and rights (#3920)", () => {
  it("keeps a read and a delete of the same object on one handle apart", () => {
    const events = parse([
      read("C:\\Share\\a.docx", "0x1f4", 1),
      read("C:\\Share\\a.docx", "0x1f4", 2, "0x10000"),
    ]);
    expect(events).toHaveLength(2);
  });

  it("keeps 4656 handle requests on different handles and processes apart, folds an identical repeat", () => {
    const open = (handle: string, pid: string, second: number) =>
      rec(4656, second, {
        ObjectName: "C:\\Share\\a.docx",
        HandleId: handle,
        AccessMask: "0x10080",
        ProcessId: pid,
      });
    const events = parse([
      open("0x2c4", "0x1a2c", 1),
      open("0x2c8", "0x1a2c", 2),
      open("0x2c4", "0x1b00", 3),
      open("0x2c4", "0x1a2c", 4),
    ]);
    expect(events).toHaveLength(3);
    expect(events.map((e) => e.count ?? 1).sort()).toEqual([1, 1, 2]);
  });

  it("keeps sequential 4660 deletes on a reused handle value apart, folds a duplicate record", () => {
    const del = (second: number) => rec(4660, second, { HandleId: "0x2c4" });
    const events = parse([del(1), del(3), del(5), del(5)]);
    expect(events).toHaveLength(3);
  });

  it("keeps 5145 share checks of one file with different rights apart", () => {
    const check = (mask: string, second: number) =>
      rec(5145, second, {
        ShareName: "\\\\*\\Finance",
        ShareLocalPath: "\\??\\D:\\Finance",
        RelativeTargetName: "q1.xlsx",
        AccessMask: mask,
      });
    const events = parse([check("0x1", 1), check("0x10000", 2), check("0x1", 3)]);
    expect(events).toHaveLength(2);
  });
});
