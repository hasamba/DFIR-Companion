// #4433: through the real import and merge, a year the ASA line states survives the year-clamp, and
// lines the parser cannot read are said in the case note.
import { describe, it, expect } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";

const deny = (header: string, host: number): string =>
  `${header}%ASA-4-106023: Deny tcp src outside:203.0.113.${host}/51542 dst inside:192.0.2.200/22 by access-group "outside_in"`;

async function withPipeline<T>(use: (p: AnalysisPipeline) => Promise<T>): Promise<T> {
  const root = await mkdtemp(join(tmpdir(), "dfir-asa-year-"));
  try {
    const caseStore = new CaseStore(root);
    await caseStore.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: "mock" });
    return await use(
      new AnalysisPipeline({
        provider: new MockProvider("mock", "{}"),
        stateStore: new StateStore(caseStore),
        imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      }),
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

const run = (p: AnalysisPipeline, idPrefix: string, lines: string[], assumeYear = 2024) =>
  p.importCiscoAsa("c1", lines.join("\n"), {
    label: `${idPrefix}.log`,
    idPrefix,
    importedAt: "2027-01-01T00:00:00.000Z",
    ciscoAsa: { assumeYear },
  });

describe("Cisco ASA import and the year-clamp (#4433)", () => {
  it("never moves a stated year, and still re-anchors an assumed one", async () => {
    await withPipeline(async (p) => {
      const body = Array.from({ length: 30 }, (_, i) =>
        deny(`May 14 2030 12:${String(i).padStart(2, "0")}:00 fw01 : `, 10 + i),
      );
      await run(p, "a", body);
      const state = await run(p, "b", [
        deny("May 14 2026 12:05:00 fw01 : ", 7),
        deny("May 14 12:05:00 fw01 ", 8),
      ]);
      const of = (ip: string) => state.forensicTimeline.find((e) => e.srcIp === ip)!;
      expect(of("203.0.113.7").timestamp).toBe("2026-05-14T12:05:00.000Z");
      expect(of("203.0.113.7").yearInferred).toBeUndefined();
      expect(of("203.0.113.7").yearClampedFrom).toBeUndefined();
      expect(of("203.0.113.8").timestamp).toBe("2030-05-14T12:05:00.000Z");
      expect(of("203.0.113.8").yearClampedFrom).toBe("2024-05-14T12:05:00.000Z");
    });
  });

  it("says when no line could be read", async () => {
    await withPipeline(async (p) => {
      const state = await run(p, "a", [deny("May 14 12:05:00 CST fw01 : ", 7)]);
      expect(state.forensicTimeline).toEqual([]);
      expect(state.timeline.at(-1)!.description).toBe(
        "Cisco ASA import: no events from 1 record(s) — nothing added to the case; 1 line(s) could not be read",
      );
    });
  });

  it("says how many lines of a partly read file were not read or not dated", async () => {
    await withPipeline(async (p) => {
      const state = await run(p, "a", [
        deny("May 14 2026 12:05:00 fw01 : ", 7),
        deny("Feb 30 2026 12:05:00 fw01 : ", 8),
        deny("May 14 12:05:00 CST fw01 : ", 9),
      ]);
      expect(state.timeline.at(-1)!.description).toContain(
        "2 event(s) from 3 line(s), 1 line(s) could not be read, 1 line(s) have no readable date",
      );
    });
  });
});

// Not covered: the yearless copy imported first, in its own import. The case merge then keeps that row's
// mark. Its year is the stated one, but the year-clamp may still move it.
describe("a dated line and its yearless twin (#4433)", () => {
  const dated = deny("May 14 2026 12:05:00 fw01 : ", 7);
  const yearless = deny("May 14 12:05:00 fw01 ", 7);
  const rows = (s: { forensicTimeline: { timestamp: string; yearInferred?: boolean }[] }) =>
    s.forensicTimeline.map((e) => [e.timestamp.slice(0, 4), e.yearInferred ?? false]);

  it.each([
    ["in one file", [[dated, yearless]]],
    ["dated first", [[dated], [yearless]]],
    ["one file, yearless line first", [[yearless, dated]]],
  ])("never marks the stated year as assumed, %s", async (_name, files) => {
    await withPipeline(async (p) => {
      let state = await run(p, "a", files[0], 2026);
      if (files[1]) state = await run(p, "b", files[1], 2026);
      expect(rows(state)).toContainEqual(["2026", false]);
    });
  });
});
