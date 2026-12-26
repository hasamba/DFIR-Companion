// #3714: a Defender advanced-hunting result exported as CSV (the portal's Export button) is read by
// the advanced-hunting importer, not handed to the generic AI CSV importer. Synthetic data only.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { readMdeHuntingRecords, mdeHuntingCsvTimeNote } from "../../src/analysis/mdeHuntingRecords.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";

type Row = Record<string, unknown>;

const cell = (v: unknown): string => {
  const s = v == null ? "" : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
function csv(rows: Row[]): string {
  const headers = [...new Set(rows.flatMap((r) => Object.keys(r)))];
  return [headers.join(","), ...rows.map((r) => headers.map((h) => cell(r[h])).join(","))].join("\r\n");
}

const DCSYNC: Row = {
  Timestamp: "2026-01-05T10:00:00.1234567Z",
  ActionType: "Directory Services replication",
  Application: "Active Directory",
  DeviceName: "ws01.example.test",
  DestinationDeviceName: "dc01.example.test",
  AccountName: "svc-backup",
  AccountDomain: "example.test",
  IPAddress: "10.0.0.15",
  AdditionalFields: JSON.stringify({ SourceComputerOperatingSystemType: "windows" }),
  ReportId: "12345",
};

const PROCESS: Row = {
  Timestamp: "2026-01-05T10:05:00.0000000Z",
  DeviceId: "aaaabbbbccccdddd",
  DeviceName: "ws01.example.test",
  ActionType: "ProcessCreated",
  FileName: "vssadmin.exe",
  FolderPath: "C:\\Windows\\System32\\vssadmin.exe",
  ProcessCommandLine: "vssadmin.exe delete shadows /all /quiet",
  AccountName: "user1",
  InitiatingProcessFileName: "cmd.exe",
  ReportId: "777",
};

const SIGNIN = (at: string, code: number | string, id: string): Row => ({
  Timestamp: at,
  Application: "Example Portal",
  LogonType: '["interactiveUser"]',
  ErrorCode: code,
  AccountUpn: "user1@example.test",
  IPAddress: "203.0.113.5",
  ReportId: id,
  ResourceTenantId: "00000000-0000-4000-8000-0000000000aa",
  RequestId: `req-${id}`,
  SessionId: "s1",
});

describe("advanced-hunting CSV detection (#3714)", () => {
  it("claims a DeviceProcessEvents export", () => {
    expect(detectImportKind("DeviceProcessEvents.csv", csv([PROCESS]))).toBe("mdehunting");
  });
  it("claims an IdentityDirectoryEvents export (ReportId, no DeviceId)", () => {
    expect(detectImportKind("export.csv", csv([DCSYNC]))).toBe("mdehunting");
  });
  it("claims a sign-in table export without ActionType (#3688 tables)", () => {
    expect(detectImportKind("export.csv", csv([SIGNIN("2026-01-05T10:00:00Z", 50126, "r1")]))).toBe(
      "mdehunting",
    );
  });
  it("claims the file when the first data row has blank anchor cells", () => {
    const sparse = { ...PROCESS, Timestamp: "", ActionType: "" };
    expect(detectImportKind("export.csv", csv([sparse, PROCESS]))).toBe("mdehunting");
  });
  it("detects an export whose only row has a blank Timestamp cell (#3865)", () => {
    expect(detectImportKind("export.csv", csv([{ ...PROCESS, Timestamp: "" }]))).toBe("mdehunting");
  });
  it("leaves a generic EDR CSV with Timestamp, ActionType and DeviceName but no AH id column to the CSV importer", () => {
    const text = csv([{ Timestamp: "2026-01-05T10:00:00Z", ActionType: "ProcessCreated", DeviceName: "h1" }]);
    expect(detectImportKind("edr.csv", text)).toBe("csv");
  });
  it("leaves a Timestamp + DeviceName-only table to the CSV importer", () => {
    expect(
      detectImportKind("x.csv", csv([{ Timestamp: "2026-01-05T10:00:00Z", DeviceName: "h1", Note: "x" }])),
    ).toBe("csv");
  });
  it("leaves a Log Analytics SigninLogs CSV to the M365 importer", () => {
    const text = csv([
      {
        "TimeGenerated [UTC]": "1/5/2026, 10:00:00.000 AM",
        UserPrincipalName: "user1@example.test",
        AppDisplayName: "Example Portal",
        IPAddress: "203.0.113.5",
        ResultType: "50126",
        Category: "SignInLogs",
        OperationName: "Sign-in activity",
      },
    ]);
    expect(detectImportKind("SigninLogs.csv", text)).not.toBe("mdehunting");
  });
});

describe("advanced-hunting CSV records (#3714)", () => {
  it("reads CSV rows and keeps JSON reading unchanged", () => {
    expect(readMdeHuntingRecords(csv([PROCESS])).records).toHaveLength(1);
    const json = readMdeHuntingRecords(JSON.stringify([PROCESS, DCSYNC]));
    expect(json.records).toHaveLength(2);
    expect(json.format).not.toBe("csv");
  });
  it("turns a whole-number ErrorCode cell into a number and a whitespace-only cell into empty", () => {
    const [row] = readMdeHuntingRecords(
      csv([{ ...SIGNIN("  ", "50126", "r1"), TimeGenerated: "2026-01-05T10:00:00Z" }]),
    ).records as Row[];
    expect(row.ErrorCode).toBe(50126);
    expect(row.Timestamp).toBe("");
  });
  it("converts the ErrorCode_long and ErrorCode_int forms too", () => {
    const [row] = readMdeHuntingRecords(
      csv([{ ErrorCode_long: "50126", ErrorCode_int: "0", ErrorCode_string: "7" }]),
    ).records as Row[];
    expect([row.ErrorCode_long, row.ErrorCode_int, row.ErrorCode_string]).toEqual([50126, 0, "7"]);
  });
  it("NDJSON with a damaged first line keeps its valid records", () => {
    const text = `not json at all\n${JSON.stringify(PROCESS)}\n${JSON.stringify(DCSYNC)}`;
    const read = readMdeHuntingRecords(text);
    expect(read.records).toHaveLength(2);
    expect(read.format).not.toBe("csv");
  });
  it("grades CSV rows as the JSON rows are graded", () => {
    const fromCsv = parseMdeHunting(csv([DCSYNC, PROCESS]), {
      records: readMdeHuntingRecords(csv([DCSYNC, PROCESS])).records,
    });
    const fromJson = parseMdeHunting(JSON.stringify([DCSYNC, PROCESS]));
    expect(fromCsv.events.map((e) => [e.severity, e.description])).toEqual(
      fromJson.events.map((e) => [e.severity, e.description]),
    );
    expect(fromCsv.events.some((e) => e.severity === "High")).toBe(true);
  });
  it("reads a CSV when parseMdeHunting gets text alone", () => {
    expect(parseMdeHunting(csv([PROCESS])).events.length).toBeGreaterThan(0);
  });
  it("notes CSV rows whose time is not in ISO form", () => {
    const read = readMdeHuntingRecords(csv([PROCESS, { ...PROCESS, Timestamp: "Jan 5, 2026 10:05:00 AM" }]));
    expect(mdeHuntingCsvTimeNote(read)).toMatch(/1 CSV row/);
    expect(mdeHuntingCsvTimeNote(readMdeHuntingRecords(csv([PROCESS])))).toBe("");
  });
  it("does not call a time that is not a time 'kept as written' (#3783)", () => {
    const read = readMdeHuntingRecords(csv([PROCESS, { ...PROCESS, Timestamp: "yesterday-ish" }]));
    expect(mdeHuntingCsvTimeNote(read)).toBe("");
    expect(parseMdeHunting(csv([PROCESS, { ...PROCESS, Timestamp: "yesterday-ish" }])).undatedTimes).toBe(1);
  });
});

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-ahcsv-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    authObservationStore: new AuthObservationStore(cases, 168),
    cloudRecordStore: new CloudRecordStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { pipeline };
}
const opts = (idPrefix: string, ext: string) => ({
  label: `${idPrefix}.${ext}`,
  idPrefix,
  importedAt: "2026-06-02T00:00:00Z",
});

describe("advanced-hunting CSV import, AI off (#3714)", () => {
  it("imports a CSV export into the forensic timeline with the deterministic grades", async () => {
    const { pipeline } = await harness();
    const s = await pipeline.importMdeHunting("c1", csv([DCSYNC, PROCESS]), opts("a1", "csv"));
    expect(s.forensicTimeline.some((e) => e.severity === "High")).toBe(true);
  });
  it("a sign-in exported with ErrorCode_long as JSON and then as CSV is one record", async () => {
    const { pipeline } = await harness();
    const suffixed = (r: Row): Row => {
      const { ErrorCode, ...rest } = r;
      return { ...rest, ErrorCode_long: ErrorCode };
    };
    const rows = [
      SIGNIN("2026-01-05T10:00:00.0000000Z", 50126, "r1"),
      SIGNIN("2026-01-05T10:01:00.0000000Z", 0, "r2"),
    ].map(suffixed);
    const first = await pipeline.importMdeHunting(
      "c1",
      rows.map((r) => JSON.stringify(r)).join("\n"),
      opts("a1", "json"),
    );
    const second = await pipeline.importMdeHunting("c1", csv(rows), opts("a2", "csv"));
    expect(second.forensicTimeline.length).toBe(first.forensicTimeline.length);
  });
  it("the same sign-in from a JSON export and then a CSV export is one record, not a conflict", async () => {
    const { pipeline } = await harness();
    const rows = [
      SIGNIN("2026-01-05T10:00:00.0000000Z", 50126, "r1"),
      SIGNIN("2026-01-05T10:01:00.0000000Z", 0, "r2"),
    ];
    const first = await pipeline.importMdeHunting(
      "c1",
      rows.map((r) => JSON.stringify(r)).join("\n"),
      opts("a1", "json"),
    );
    const before = first.forensicTimeline.length;
    const second = await pipeline.importMdeHunting("c1", csv(rows), opts("a2", "csv"));
    expect(second.forensicTimeline.length).toBe(before);
  });
  it("a port scan in a CSV export is one Medium timeline row, also when the export is imported again (#4156)", async () => {
    const { pipeline } = await harness();
    const rows = Array.from({ length: 20 }, (_, i) => ({
      Timestamp: `2026-01-05T10:0${Math.floor(i / 10)}:${10 + (i % 10)}.0000000Z`,
      DeviceName: "db01.example.test",
      ActionType: "ConnectionRequest",
      RemoteIP: "192.0.2.5",
      RemotePort: 100 + i,
      InitiatingProcessFileName: "nc",
      InitiatingProcessAccountName: "svc",
      ReportId: String(i),
    }));
    const first = await pipeline.importMdeHunting("c1", csv(rows), opts("a1", "csv"));
    const scans = first.forensicTimeline.filter((e) => e.description.startsWith("Port scan"));
    expect(scans.map((e) => e.severity)).toEqual(["Medium"]);
    expect(scans[0].description).toContain("at least 20 ports on 192.0.2.5: 100-119");
    expect(first.forensicTimeline).toHaveLength(21);
    const second = await pipeline.importMdeHunting("c1", csv(rows), opts("a2", "csv"));
    expect(second.forensicTimeline).toHaveLength(21);
  });
});
