import { describe, it, expect, vi } from "vitest";
import type { KnownEntities } from "../../src/analysis/anonymize.js";
import { buildSupportBundleZip, type SupportBundleDeps } from "../../src/reports/supportBundleBuilder.js";

// #3105: the support bundle flags the analyst's own custom values `analyst: true` where they join the
// saved discoveries, as the AI wire and the redacted export do. The support redactor masks public
// addresses, so no glued shape shows a difference in its output: the vocabulary it is built from is
// checked instead. Synthetic values only.

const seen = vi.hoisted(() => [] as KnownEntities[]);
vi.mock("../../src/analysis/supportLogRedact.js", async (load) => {
  const real = await load<typeof import("../../src/analysis/supportLogRedact.js")>();
  return {
    ...real,
    createSupportRedactor: (input: Parameters<typeof real.createSupportRedactor>[0]) => {
      seen.push(input.known);
      return real.createSupportRedactor(input);
    },
  };
});

const LINE = "case-fake1 x 8.8.8.810.0.0.5 y\n";
const deps: SupportBundleDeps = {
  store: {
    casesRoot: "/cases-fake",
    listCases: async () => [{ caseId: "case-fake1", name: "n" }],
    caseDir: (id: string) => `/cases-fake/${id}`,
    importsDir: (id: string) => `/cases-fake/${id}/imports`,
    caseExists: async () => true,
  } as unknown as SupportBundleDeps["store"],
  logPaths: { sessionLogPath: "/s.log" } as unknown as SupportBundleDeps["logPaths"],
  recentImportFailures: [],
  canSee: () => true,
  env: {},
  readTail: async () => {
    const bytes = Buffer.from(LINE, "utf8");
    return { bytes, size: bytes.length };
  },
  loadCustomEntities: async () => [{ value: "8.8.810", category: "IP" }],
  loadDiscovered: async () => ({ discovered: [{ value: "10.0.0.510", category: "IP" }], suppressed: [] }),
};

describe("support bundle — the analyst flag (#3105)", () => {
  it("flags the analyst store's values and leaves the saved discoveries unflagged", async () => {
    seen.length = 0;
    await buildSupportBundleZip(deps, {
      generatedAt: "2026-11-15T00:00:00.000Z",
      version: "test",
      diagnosticsText: "",
      supportJson: "{}",
      includeCaseLog: false,
    });
    const custom = seen.flatMap((k) => k.custom ?? []);
    expect(custom).toContainEqual({ value: "8.8.810", category: "IP", analyst: true });
    expect(custom).toContainEqual({ value: "10.0.0.510", category: "IP" });
  });
});
