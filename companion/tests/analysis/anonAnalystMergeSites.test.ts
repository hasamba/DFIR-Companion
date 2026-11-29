import { describe, it, expect } from "vitest";
import { asAnalystEntities, sanitizeCustomEntities } from "../../src/analysis/anonEntities.js";
import type { CustomEntity } from "../../src/analysis/anonymize.js";
import { knownEntitiesFor } from "../../src/analysis/ai/maskRequest.js";
import type { ProviderCallContext } from "../../src/analysis/ai/providerCallContext.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { buildRedactedExport, type RedactedExportDeps } from "../../src/reports/redactedExportBuilder.js";
import { DEFAULT_REDACTED_EXPORT_OPTIONS } from "../../src/analysis/redactedExport.js";
import { readZip } from "../../src/analysis/zipArchive.js";

// #3105: the analyst's own custom values are flagged `analyst: true` in memory where the two stores
// are merged; the saved discoveries are not. Synthetic values only.

const ip = (...p: number[]) => p.join(".");
const ANALYST: CustomEntity[] = [{ value: ip(8, 8, 810), category: "IP" }];
const SAVED: CustomEntity[] = [{ value: ip(10, 0, 0, 510), category: "IP" }];
const state = (): InvestigationState =>
  ({
    summary: "",
    forensicTimeline: [],
    findings: [],
    iocs: [],
    mitreTechniques: [],
    attackerPath: [],
    keyQuestions: [],
    threads: [],
  }) as unknown as InvestigationState;

describe("#3105: the analyst flag", () => {
  it("flags each entry without changing the input", () => {
    const out = asAnalystEntities(ANALYST);
    expect(out).toEqual([{ ...ANALYST[0], analyst: true }]);
    expect(ANALYST[0]).not.toHaveProperty("analyst");
  });

  it("is never stored: sanitizing drops it", () => {
    expect(sanitizeCustomEntities(asAnalystEntities(ANALYST))).toEqual(ANALYST);
  });

  it("knownEntitiesFor flags the analyst store and leaves the discoveries unflagged", async () => {
    const ctx = {
      opts: {
        customEntitiesStore: { load: async () => ANALYST },
        discoveredStore: { load: async () => ({ discovered: SAVED, suppressed: [] }) },
      },
    } as unknown as ProviderCallContext;
    const known = await knownEntitiesFor(ctx, "case-fake1", state());
    expect(known.custom).toEqual([{ ...ANALYST[0], analyst: true }, SAVED[0]]);
  });

  it("the redacted export hides an analyst address across a glued pair (public masking off)", async () => {
    const input = `x ${ip(8, 8, 8, 8)}${ip(10, 0, 0, 5)} y`;
    const deps = {
      store: {},
      stateStore: { load: async () => state() },
      customEntities: { load: async () => ANALYST },
      discoveredEntities: { load: async () => ({ discovered: SAVED, suppressed: [] }) },
      ocrRunner: { recognize: async () => [] },
      reportWriter: {
        redactedReportContents: async (_id: string, redact: (s: string) => string) => ({
          ...{ markdown: redact(input), html: "", findingsCsv: "", iocsCsv: "" },
          ...{ timelineCsv: "", forensicTimelineCsv: "", stateJson: "{}" },
        }),
      },
      listScreenshots: async () => [],
      readScreenshot: async () => Buffer.alloc(0),
    } as unknown as RedactedExportDeps;
    const { zip } = await buildRedactedExport(deps, "case-fake1", DEFAULT_REDACTED_EXPORT_OPTIONS);
    const md = readZip(zip)
      .find((e) => e.path === "report/report.md")!
      .data.toString("utf8");
    expect(md).not.toContain("8.8.8");
    expect(md).not.toContain("0.0.5");
  });
});
