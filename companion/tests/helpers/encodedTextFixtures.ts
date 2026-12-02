import { createHash } from "node:crypto";

// #3223 / #3243 — the same Hayabusa CSV as three real-world encodings a Windows tool writes:
// plain UTF-8, UTF-8 with a byte-order mark, and UTF-16LE with a byte-order mark (PowerShell 5
// `Out-File`, `reg export`). A custody hash must match these bytes, not the decoded text.

export const HAYABUSA_CSV =
  "Timestamp,Computer,Channel,EventID,Level,RuleTitle,Details\r\n" +
  "2026-05-02 10:00:00.000 +00:00,WS-A,Sec,4624,info,Logon,User: alice\r\n" +
  "2026-05-02 10:01:00.000 +00:00,WS-A,Sec,4688,low,Proc Exec,Cmd: whoami\r\n";

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const UTF16LE_BOM = Buffer.from([0xff, 0xfe]);

export const ENCODED_ORIGINALS: ReadonlyArray<{ label: string; bytes: Buffer }> = [
  { label: "UTF-8", bytes: Buffer.from(HAYABUSA_CSV, "utf8") },
  { label: "UTF-8 with BOM", bytes: Buffer.concat([UTF8_BOM, Buffer.from(HAYABUSA_CSV, "utf8")]) },
  { label: "UTF-16LE with BOM", bytes: Buffer.concat([UTF16LE_BOM, Buffer.from(HAYABUSA_CSV, "utf16le")]) },
];

export const sha256 = (b: Buffer): string => createHash("sha256").update(b).digest("hex");
