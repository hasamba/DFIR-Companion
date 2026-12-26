import { describe, expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { tempCase } from "../helpers/cloudCollectFakes.js";
import { isStreamKind } from "../../src/analysis/ingest/cloudStreamProviders.js";
import { accessRow, jsonl, wafRow } from "../helpers/appGatewayFixtures.js";

// #3692 — App Gateway logs through the real pipeline: the whole-file path and the streaming path a
// large export takes (both sample tables are past the 32 MB streaming threshold).

const base = (n: number) => ({
  label: `agw-${n}.jsonl`,
  idPrefix: `agw${n}`,
  importedAt: "2026-12-02T00:00:00Z",
});
const UPLOAD = () =>
  jsonl([accessRow(5), wafRow(5), accessRow(6), wafRow(6, { RuleId: "920350", Message: "Host header" })]);

describe("App Gateway whole-file import (#3692)", () => {
  it("lands the joined High request and the WAF detection", async () => {
    const t = await tempCase();
    const state = await t.pipeline.importAppGateway("c1", UPLOAD(), base(1));
    const sev = state.forensicTimeline.map((e) => e.severity).sort();
    expect(sev).toContain("High");
    expect(sev).toContain("Medium");
    const note = state.timeline.map((n) => n.description).join("\n");
    expect(note).toMatch(
      /Azure Application Gateway import: .* 2 access and 2 WAF record\(s\), 1 request\(s\) joined/,
    );
    expect(state.iocs.some((i) => i.value === "203.0.113.50")).toBe(true);
  });

  it("says a WAF-less upload carries no verdict, and a re-import adds nothing", async () => {
    const t = await tempCase();
    const one = await t.pipeline.importAppGateway("c1", jsonl([accessRow(1, { HttpStatus: 403 })]), base(1));
    expect(one.timeline.map((n) => n.description).join("\n")).toMatch(/no WAF records in this upload/);
    const n = one.forensicTimeline.length;
    const again = await t.pipeline.importAppGateway(
      "c1",
      jsonl([accessRow(1, { HttpStatus: 403 })]),
      base(2),
    );
    expect(again.forensicTimeline.length).toBe(n);
  });
});

describe("App Gateway payloads that differ past the shown text (#4159)", () => {
  it("are two rows after the full import, also in the same second", async () => {
    const t = await tempCase();
    const long = (last: string) =>
      accessRow(1, {
        RequestUri: "/page",
        RequestQuery: `pad=${"a".repeat(400)}&id=1';ALTER TABLE users RENAME COLUMN a TO ${last};--`,
      });
    const second = { ...long("c"), TransactionId: "f".repeat(32) };
    const state = await t.pipeline.importAppGateway("c1", jsonl([long("b"), second]), base(1));
    expect(state.forensicTimeline.filter((e) => e.severity === "Medium")).toHaveLength(2);
  });
});

describe("App Gateway streaming import (#3692)", () => {
  it("is a stream kind", () => {
    expect(isStreamKind("azureappgateway")).toBe(true);
  });

  it("joins across batch borders whatever the order, from a gzipped file", async () => {
    const t = await tempCase();
    const path = join(t.root, "agw.jsonl.gz");
    // The access row comes first, its WAF rows two batches later.
    await writeFile(
      path,
      gzipSync(Buffer.from(jsonl([accessRow(5), accessRow(6), wafRow(6, { RuleId: "920350" }), wafRow(5)]))),
    );
    const { state, disclosure } = await t.pipeline.importCloudFile("c1", "azureappgateway", path, {
      ...base(1),
      batchRecords: 1,
    });
    expect(disclosure.records).toBe(4);
    const high = state.forensicTimeline.filter((e) => e.severity === "High");
    expect(high).toHaveLength(1);
    expect(high[0].description).toMatch(/\[waf: matched, not blocked: SQLi — answered 2xx\]/);
    const sup = await t.superTimelineStore.query("c1", { limit: 50 });
    expect(JSON.stringify(sup)).toMatch(/GET \/index\.aspx -> 200/);
  });

  it("one attacked page does not use up the detail rows of the client (#4159)", async () => {
    const t = await tempCase();
    const path = join(t.root, "agw.jsonl.gz");
    const page = (n: number, query: string, uri = "/page") =>
      accessRow(n, { RequestUri: uri, RequestQuery: query });
    const union = (n: number) => `id=1' UNION SELECT c${n} FROM users--`;
    const sent = [
      ...Array.from({ length: 60 }, (_, i) => page(i, union(i))),
      page(60, "id=1';ALTER TABLE users RENAME COLUMN a TO b;--"),
      page(61, union(61), "/other"),
    ];
    await writeFile(path, gzipSync(Buffer.from(jsonl(sent))));
    const { state } = await t.pipeline.importCloudFile("c1", "azureappgateway", path, {
      ...base(1),
      batchRecords: 20,
    });
    const medium = state.forensicTimeline.filter((e) => e.severity === "Medium");
    expect(medium).toHaveLength(62);
    expect(medium.some((e) => e.description.includes("ALTER TABLE users"))).toBe(true);
    expect(medium.some((e) => e.description.includes("/other"))).toBe(true);
    expect(medium.some((e) => e.description.includes("[aggregated:"))).toBe(false);
  });
});
