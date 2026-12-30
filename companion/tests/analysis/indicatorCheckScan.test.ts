import { describe, expect, it, vi } from "vitest";
import { parseIndicatorList } from "../../src/analysis/indicatorList.js";
import {
  IDS_ALWAYS_KEPT,
  IDS_KEPT,
  scanIndicators,
  type IndicatorRows,
} from "../../src/analysis/indicatorCheckScan.js";
import { PUBLIC_DNS_SERVERS, commonReasons } from "../../src/analysis/indicatorCheckCommon.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const row = (id: string, description: string, over: Partial<ForensicEvent> = {}): ForensicEvent =>
  ({
    id,
    timestamp: "2026-01-01T00:00:00Z",
    description,
    severity: "Info",
    sources: [],
    ...over,
  }) as ForensicEvent;

function rowsOf(forensic: ForensicEvent[], superRows: ForensicEvent[]) {
  const pages = (list: ForensicEvent[]) =>
    async function* () {
      for (let i = 0; i < list.length; i += 100) yield list.slice(i, i + 100);
    };
  const rows: IndicatorRows = {
    forensic: vi.fn(pages(forensic)),
    superTimeline: vi.fn(pages(superRows)),
    inForensic: async (_c, ids) => new Set(forensic.map((e) => e.id).filter((id) => ids.includes(id))),
    forensicCopies: vi.fn(async (_c: string, ids: readonly string[]) =>
      forensic.filter((e) => ids.includes(e.id)),
    ),
  };
  return rows;
}

const values = (list: string) => parseIndicatorList(list).values;

describe("scanIndicators (#4385)", () => {
  it("counts each row once across the two timelines, with hosts, times and lab rows", async () => {
    const a = row("f1", "to 192.0.2.1", {
      asset: "ACME-DC01",
      count: 3,
      endTimestamp: "2026-01-03T00:00:00Z",
    });
    const rows = rowsOf(
      [a],
      [
        a,
        row("s1", "to 192.0.2.1", { asset: "ACME-WS01", timestamp: "2025-12-31T00:00:00Z" }),
        row("s2", "to 192.0.2.1", { timestamp: "", origin: "lab" }),
      ],
    );
    const out = await scanIndicators({ caseId: "c1", values: values("192.0.2.1"), rows });
    expect(out).toMatchObject({ cancelled: false, rowsForensic: 1, rowsSuperOnly: 2 });
    expect(out.tallies[0]).toMatchObject({
      rows: 3,
      occurrences: 5,
      forensicRows: 1,
      superOnlyRows: 2,
      labRows: 1,
      undatedRows: 1,
      aggregatedRows: 1,
      hosts: ["ACME-DC01", "ACME-WS01"],
      firstSeen: "2025-12-31T00:00:00Z",
      lastSeen: "2026-01-03T00:00:00Z",
      forensicIds: ["f1"],
      superIds: ["s1", "s2"],
    });
  });

  it("counts a forensic row as forensic when only its super-timeline copy names the value", async () => {
    const rows = rowsOf([row("f1", "short")], [row("f1", "short", { message: "evil.example" })]);
    const out = await scanIndicators({ caseId: "c1", values: values("evil.example"), rows });
    expect(out.tallies[0]).toMatchObject({ rows: 1, forensicRows: 1, superOnlyRows: 0 });
    expect(out.rowsSuperOnly).toBe(0);
  });

  it("de-duplicates from the forensic copies of each slice's hits, not from a list it keeps", async () => {
    const hit = Array.from({ length: 450 }, (_, i) => row(`f${i}`, "192.0.2.1"));
    const forensic = [...hit, row("quiet", "noise")];
    const rows = rowsOf(forensic, forensic);
    const out = await scanIndicators({ caseId: "c1", values: values("192.0.2.1"), rows });
    expect(out.tallies[0]).toMatchObject({ rows: 450, forensicRows: 450 });
    const asked = vi.mocked(rows.forensicCopies).mock.calls.map((c) => c[1]);
    expect(Math.max(...asked.map((ids) => ids.length))).toBeLessThanOrEqual(200);
    expect(asked.flat()).toHaveLength(450);
    expect(asked.flat()).not.toContain("quiet");
  });

  it("reads each timeline once whatever the list size, and keeps a bounded number of ids", async () => {
    const many = Array.from({ length: 200 }, (_, i) => `h${i}.acme.example`);
    const superRows = Array.from({ length: IDS_KEPT + 40 }, (_, i) => row(`s${i}`, "h0.acme.example"));
    const rows = rowsOf([], superRows);
    const out = await scanIndicators({ caseId: "c1", values: values(many.join("\n")), rows });
    expect(rows.forensic).toHaveBeenCalledTimes(1);
    expect(rows.superTimeline).toHaveBeenCalledTimes(1);
    expect(out.tallies[0].rows).toBe(IDS_KEPT + 40);
    expect(out.tallies[0].superIds).toHaveLength(IDS_KEPT);
    expect(IDS_ALWAYS_KEPT).toBeLessThan(IDS_KEPT);
  });

  it("stops between pages when cancelled", async () => {
    const controller = new AbortController();
    const superRows = Array.from({ length: 500 }, (_, i) => row(`s${i}`, "192.0.2.1"));
    const out = await scanIndicators({
      caseId: "c1",
      values: values("192.0.2.1"),
      rows: rowsOf([], superRows),
      signal: controller.signal,
      onProgress: () => controller.abort(),
    });
    expect(out.cancelled).toBe(true);
    expect(out.rowsSuperOnly).toBeLessThan(500);
  });

  it("gives the event loop a turn while it works through a page", async () => {
    const page = Array.from({ length: 2_000 }, (_, i) => row(`s${i}`, "noise"));
    const rows: IndicatorRows = {
      forensic: async function* () {},
      superTimeline: async function* () {
        yield page;
      },
      inForensic: async () => new Set(),
      forensicCopies: async () => [],
    };
    let turns = 0;
    let scanning = true;
    const tick = (): void => {
      turns++;
      if (scanning) setImmediate(tick);
    };
    setImmediate(tick);
    await scanIndicators({ caseId: "c1", values: values("192.0.2.1"), rows });
    scanning = false;
    expect(turns).toBeGreaterThanOrEqual(10);
  });

  it("counts a row a case IOC was extracted from, though its text no longer holds the value", async () => {
    const out = await scanIndicators({
      caseId: "c1",
      values: values("evil.example"),
      rows: rowsOf([row("f1", "nothing")], []),
      linked: new Map([["f1", [0]]]),
    });
    expect(out.tallies[0]).toMatchObject({ rows: 1, forensicRows: 1 });
  });
});

describe("common values (#4385)", () => {
  const [priv, dns, frequent, clean] = values(`::1\n${PUBLIC_DNS_SERVERS[0]}\nevil.example\n203.0.113.9`);
  it("tags private, public DNS and very frequent values", () => {
    expect(commonReasons(priv, 1, 10, [])).toContain("private or internal address");
    expect(commonReasons(dns, 1, 10, [])).toContain("public DNS server");
    expect(commonReasons(frequent, 1_001, 2_000, [])).toEqual(["very frequent"]);
    expect(commonReasons(frequent, 1_001, 1_000_000, [])).toEqual([]);
    expect(commonReasons(clean, 1, 10, [])).toEqual([]);
  });
});
