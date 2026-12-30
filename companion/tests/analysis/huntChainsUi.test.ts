import { readFile } from "node:fs/promises";
import { describe, expect, it, vi } from "vitest";
import {
  chainExport,
  chainStatus,
  formatGap,
  isSequenceQuery,
  promoteChain,
  renderChains,
} from "../../../public/js/hunt-chains.js";

const HOSTILE = "<img src=x onerror=alert(1)>";

const RESULT = {
  dataset: "super",
  matched: 3,
  truncated: true,
  scanned: 9,
  durationMs: 4,
  notes: ["Clock correction is off."],
  explanation: "scan",
  chains: [
    {
      key: HOSTILE,
      spanMs: 1_200_000,
      flags: ["order unknown"],
      steps: [
        {
          eventId: 'e"1',
          time: "2026-07-31T10:00:00.000Z",
          count: 3,
          startTime: "2026-07-31T09:59:00.000Z",
          endTime: "2026-07-31T10:01:00.000Z",
        },
        {
          eventId: "e2",
          time: "2026-07-31T10:05:00.000Z",
          gapMs: 250_000,
          recordedTime: "2026-07-31T09:55:00.000Z",
        },
      ],
    },
  ],
  events: [
    { id: 'e"1', severity: "Low", asset: "=cmd|'/C calc'!A0", description: HOSTILE },
    { id: "e2", severity: "Low", asset: "ACME-DC01", description: "ok" },
  ],
};

describe("ordered hunt cards (#4387)", () => {
  it("recognises only the ordered syntax", () => {
    expect(isSequenceQuery("  Sequence BY user.name within 1h (id=a)")).toBe(true);
    expect(isSequenceQuery('description contains "sequence by"')).toBe(false);
  });

  it("formats gaps in two units", () => {
    expect([formatGap(0), formatGap(250_000), formatGap(90_061_000)]).toEqual(["0s", "4m 10s", "1d 1h"]);
  });

  it("shows each chain with gaps, marks and a promote button, all escaped", () => {
    const html = renderChains(RESULT, new Set(["e2"]));
    expect(html).not.toContain("<img");
    expect(html).toContain('data-hq-select="e&quot;1"');
    expect(html).toContain('data-hq-select="e2" checked');
    expect(html).toContain("+4m 10s");
    expect(html).toContain("order unknown");
    expect(html).toContain("3 occurrences, 2026-07-31T09:59:00.000Z to 2026-07-31T10:01:00.000Z");
    expect(html).toContain("recorded 2026-07-31T09:55:00.000Z");
    expect(html).toContain('data-hq-promote-chain="0"');
    expect(renderChains({ ...RESULT, dataset: "forensic" })).not.toContain("data-hq-promote-chain");
  });

  it("states that only the first chains are shown and exported", () => {
    expect(chainStatus(RESULT)).toContain("3 chains found, showing the first 1");
    const exported = chainExport(null, RESULT, "case-a");
    expect(exported.fileName).toBe("case-a-hunt-chains-first1.csv");
    expect(exported.csv.split("\r\n")[1]).toContain("\"'=cmd|'/C calc'!A0\"");
    expect(exported.csv).toContain("2026-07-31T09:59:00.000Z,2026-07-31T10:01:00.000Z");
    expect(exported.csv.split("\r\n")).toHaveLength(4);
  });

  it("promotes the chain's rows and reports how many went", async () => {
    const request = vi.fn(async () => ({ ok: true, json: async () => ({ promoted: 2 }) }));
    const text = await promoteChain("case a", RESULT.chains[0], request);
    expect(text).toBe("Promoted 2 of 2 rows to the forensic timeline.");
    expect(request.mock.calls[0]).toMatchObject([
      "/cases/case%20a/super-timeline/promote",
      { body: JSON.stringify({ eventIds: ['e"1', "e2"] }) },
    ]);
  });

  it("is served with the workbench", async () => {
    const assets = await readFile(new URL("../../src/http/staticAssets.ts", import.meta.url), "utf8");
    expect(assets).toContain('"/js/hunt-chains.js"');
    expect(assets).toContain('"/js/hunt-workbench-style.js"');
  });
});
