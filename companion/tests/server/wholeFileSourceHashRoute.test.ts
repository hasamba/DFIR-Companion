import { describe, it, expect } from "vitest";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { sigmaRuleMitreIndex } from "../../src/analysis/sigmaRegradeSources.js";
import { loadRegradePlan } from "../../src/routes/sigmaRegradePlan.js";
import { allEvents, importLog, logLedgerApp } from "../helpers/logLedgerApp.js";

// #4228: a web access log collected twice, through the generic import route. Every stored row names
// the upload it came from, and the Sigma re-grade still accepts both stored files. Synthetic lines:
// RFC 5737 addresses only.

const HOUR = 3_600_000;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
// Recent, so the rows stay inside the store's retention window (it is measured from now).
const T0 = Date.now() - 6 * HOUR;

const line = (i: number): string => {
  const d = new Date(T0 + i * 60_000);
  const two = (n: number): string => String(n).padStart(2, "0");
  const when = `${two(d.getUTCDate())}/${MONTHS[d.getUTCMonth()]}/${d.getUTCFullYear()}:${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:00 +0000`;
  return `203.0.113.5 - - [${when}] "GET /admin/page-${i} HTTP/1.1" 403 512 "-" "curl/8.0"\r\n`;
};
const upload = (from: number, to: number): string =>
  Array.from({ length: to - from }, (_, k) => line(from + k)).join("");

describe("web access log: the uploaded file's hash on stored rows (#4228)", () => {
  it("two overlapping uploads: each row names its own file, and both files can be re-graded", async () => {
    const h = await logLedgerApp();
    const [first, second] = [upload(0, 4), upload(2, 6)];
    await importLog(h, first, "access-day1.log");
    await importLog(h, second, "access-day2.log");

    const rows = (await allEvents(h)).filter((e) => e.canonical?.producer.importer === "combined-log");
    const hashOf = (page: number) => {
      const hits = rows.filter((e) => e.description.includes(`/admin/page-${page} `));
      expect(hits, `page ${page}`).toHaveLength(1);
      return hits[0].canonical?.evidence.sourceArtifactHash;
    };
    for (const page of [0, 1, 2, 3]) expect(hashOf(page)).toBe(sourceArtifactHash(first));
    for (const page of [4, 5]) expect(hashOf(page)).toBe(sourceArtifactHash(second));

    const { set } = loadBundledSigmaRuleSet({ statuses: ["stable", "test"] });
    const plan = await loadRegradePlan(
      {
        stateStore: h.stateStore,
        superTimelineStore: h.superTimelineStore,
        importsDir: h.cases.importsDir("c1"),
        snapshot: createSigmaImportGrader(set).snapshot()!,
        gate: "Low",
        ruleMitre: sigmaRuleMitreIndex(set),
      },
      "c1",
    );
    expect(plan.files).toHaveLength(2);
    for (const f of plan.files) expect(f.status, JSON.stringify(f)).not.toBe("skipped");
    expect(plan.counts.unmatched).toBe(0);
  }, 60_000);
});
