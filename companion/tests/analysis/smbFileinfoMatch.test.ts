import { describe, it, expect } from "vitest";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { joinSmbChains } from "../../src/analysis/smbChainJoin.js";
import type { SmbObservation } from "../../src/analysis/smbChainRead.js";
import { mapSmbRows, selectSmbRows } from "../../src/analysis/smbChainRows.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import type { TransferObservation } from "../../src/analysis/webChainRead.js";

// Review of #3770: every SMB operation looked its fileinfo match up by flow + transaction and then
// filtered the WHOLE bucket, allocating every candidate, though only 0 / 1 / more decides the join.
// Inside a pre-grade scope every chain is mapped before the budget, so one large shared bucket made
// the import quadratic. Synthetic data only: 10.x addresses, .example.test sensor names.

const op = (i: number, extra: Partial<SmbObservation> = {}): SmbObservation => ({
  timestamp: `2024-01-01T00:00:${String(i % 60).padStart(2, "0")}Z`,
  locator: `record:${i}`,
  command: "SMB2_COMMAND_READ",
  status: "STATUS_SUCCESS",
  filename: `docs\\f${i}.docx`,
  fuid: `F${i}`,
  src: "10.0.0.5",
  dst: "10.0.1.5",
  port: 445,
  flowId: "FL1",
  txId: "1",
  observer: { name: "sensor-a.example.test", sourceField: "host" },
  ...extra,
});

const fileinfo = (i: number, extra: Partial<TransferObservation> = {}): TransferObservation => ({
  source: "suricata-fileinfo",
  timestamp: "2024-01-01T00:00:00Z",
  locator: `record:fi${i}`,
  over: "SMB",
  seenBytes: 100 + i,
  flowSrc: "10.0.0.5",
  flowDst: "10.0.1.5",
  flowId: "FL1",
  txId: "1",
  observer: { name: "sensor-a.example.test", sourceField: "host" },
  connUids: [],
  identifiersDropped: 0,
  ...extra,
});

const rows = (ops: SmbObservation[], transfers: TransferObservation[]) =>
  mapSmbRows(joinSmbChains({ observations: ops, overflow: 0 }), transfers);

const NOTHING = compileRuleset({
  none: { any: [{ field: "description", contains: "no-such-text" }], severity: "High" },
});

describe("SMB fileinfo match on a shared flow + transaction bucket (review of #3770)", () => {
  it("0, 1 and many eligible candidates join as no match, matched and conflict", () => {
    const otherSensor = { name: "sensor-b.example.test", sourceField: "host" };
    const transfers = [
      fileinfo(1),
      fileinfo(2, { observer: otherSensor }),
      fileinfo(3, { flowSrc: "10.9.9.9", flowDst: "10.9.9.8" }),
    ];
    const [one, none, many] = rows(
      [
        op(1),
        op(2, { observer: { name: "sensor-c.example.test", sourceField: "host" } }),
        op(3, { observer: otherSensor }),
      ],
      [...transfers, fileinfo(4, { observer: otherSensor })],
    );
    // sensor-a: fileinfo 1 only (3's endpoints disagree, 2 and 4 are sensor-b's).
    expect(one.description).toContain("[transfer: 101 bytes observed]");
    // sensor-c: every candidate names another sensor.
    expect(none.description).toContain("[transfer: no matching fileinfo record in this upload]");
    // sensor-b: fileinfo 2 and 4.
    expect(many.description).toContain("[transfer: conflicting fileinfo records — not joined]");
  });

  it("two operations of one bucket with different endpoints or sensors keep their own result", () => {
    const [a, b] = rows(
      [op(1), op(2, { src: "10.0.0.6" })],
      [fileinfo(1), fileinfo(2, { flowSrc: "10.0.0.6" })],
    );
    expect(a.description).toContain("[transfer: 101 bytes observed]");
    expect(b.description).toContain("[transfer: 102 bytes observed]");
  });

  it("a large shared bucket (matching and non-matching) stays fast, scoped and not", async () => {
    // Every operation and every fileinfo record shares one flow + transaction; one fileinfo record
    // names the operation's endpoints, the rest other endpoints. At HEAD each operation scanned and allocated the
    // whole bucket: 2,000 x 50,001 candidate checks a pass, twice when scoped (probe, then kept row).
    const ops = Array.from({ length: 2000 }, (_, i) => op(i));
    const transfers = [
      fileinfo(0),
      ...Array.from({ length: 50_000 }, (_, i) =>
        fileinfo(i + 1, { flowSrc: "10.9.0.1", flowDst: "10.9.0.2" }),
      ),
    ];
    const chains = joinSmbChains({ observations: ops, overflow: 0 });
    const timed = <T>(fn: () => T): [T, number] => {
      const t = performance.now();
      const out = fn();
      return [out, performance.now() - t];
    };
    // The cost of building the rows themselves, with no fileinfo record to look at.
    const [, rowsMs] = timed(() => mapSmbRows(chains, []));
    const [plain, plainMs] = timed(() => mapSmbRows(chains, transfers));
    const [scoped, scopedMs] = await runInImportPreGrade(createPreGrader(NOTHING), async () =>
      timed(() => selectSmbRows(chains, transfers, 0, chains.length)),
    );
    expect(plain.every((r) => r.description.includes("[transfer: 100 bytes observed]"))).toBe(true);
    expect(scoped.ranked.map((r) => r.description)).toEqual(plain.map((r) => r.description));
    // Linear: the bucket is scanned once per set of deciding facts. Generous for a slow CI runner.
    expect(plainMs).toBeLessThan(3 * rowsMs + 1000);
    expect(scopedMs).toBeLessThan(6 * rowsMs + 2000);
  });
});
