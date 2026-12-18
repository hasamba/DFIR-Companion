import { describe, expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { tempCase } from "../helpers/cloudCollectFakes.js";
import { isStreamKind } from "../../src/analysis/ingest/cloudStreamProviders.js";
import { streamsCloudImport } from "../../src/routes/importCloudStream.js";
import { G, USER, jsonl, mgal, xdr, type Req } from "../helpers/graphActivityFixtures.js";

// #3689 — Microsoft Graph request logs through the real pipeline: the whole-file path and the
// streaming path (a large or gzipped export).

const base = (n: number) => ({
  label: `graph-${n}.jsonl`,
  idPrefix: `gr${n}`,
  importedAt: "2026-11-02T00:00:00Z",
});

const REQS: Req[] = [
  { n: 1, uri: `${G}/me` },
  { n: 2, uri: `${G}/me` },
  { n: 3, uri: `${G}/users?$top=999` },
  { n: 4, method: "POST", uri: `${G}/applications/${USER}/addPassword`, time: "2026-11-01T10:05:00Z" },
  {
    n: 5,
    method: "POST",
    uri: "https://graph.microsoft.com/beta/roleManagement/directory/roleAssignments",
    status: 403,
  },
];

// Graded rows. Info rows reach the whole-file state too; the route's settle step demotes them (§7).
const graphRows = (s: { forensicTimeline: Array<{ description: string; severity: string }> }) =>
  s.forensicTimeline.filter((e) => /^Graph API /.test(e.description) && e.severity !== "Info");
const allGraphRows = (s: { forensicTimeline: Array<{ description: string }> }) =>
  s.forensicTimeline.filter((e) => /^Graph API /.test(e.description));

describe("Graph activity whole-file import (#3689)", () => {
  it("lands the graded changes in the forensic timeline and keeps reads out of it", async () => {
    const t = await tempCase();
    const state = await t.pipeline.importGraphActivity("c1", jsonl(REQS.map(mgal)), base(1));
    const rows = graphRows(state);
    expect(rows.map((e) => e.severity).sort()).toEqual(["High", "Medium"]);
    expect(rows.find((e) => /addpassword/.test(e.description))?.severity).toBe("High");
    expect(rows.find((e) => /roleassignments/.test(e.description))?.description).toMatch(/failed \(403\)$/);
    expect(
      state.timeline.some((n) =>
        /Microsoft Graph activity import: \d+ event\(s\) from 5 request record\(s\)/.test(n.description),
      ),
    ).toBe(true);
    // Two identical reads of /me are one counted row.
    const me = allGraphRows(state).filter((e) => /^Graph API GET \/me /.test(e.description));
    expect(me).toHaveLength(1);
  });

  it("the same requests from the other table, or the same file again, add nothing", async () => {
    const t = await tempCase();
    const first = await t.pipeline.importGraphActivity("c1", jsonl(REQS.map(mgal)), base(1));
    const n = allGraphRows(first).length;
    const xdrRows = REQS.flatMap((r) => [xdr(r, 1), xdr(r, 2)]); // XDR repeats a request under a new ReportId
    const after = await t.pipeline.importGraphActivity("c1", jsonl(xdrRows), base(2));
    expect(allGraphRows(after)).toHaveLength(n);
    expect(after.forensicTimeline.some((e) => /record id conflict/.test(e.description))).toBe(false);
    const again = await t.pipeline.importGraphActivity("c1", jsonl(REQS.map(mgal)), base(3));
    expect(allGraphRows(again)).toHaveLength(n);
  });
});

describe("Graph activity import note (#3783)", () => {
  it("names the requests kept undated because their time is not a time", async () => {
    const t = await tempCase();
    const rows = [mgal({ n: 1, time: "yesterday-ish" }), mgal({ n: 2, uri: `${G}/users?$top=999` })];
    const state = await t.pipeline.importGraphActivity("c1", jsonl(rows), base(1));
    expect(
      state.timeline.some((n) => /1 record\(s\) with an unreadable time, kept undated/.test(n.description)),
    ).toBe(true);
    expect(
      allGraphRows(state).every((e) => (e as { timestamp?: string }).timestamp !== "yesterday-ish"),
    ).toBe(true);
  });
});

describe("Graph activity streaming import (#3689)", () => {
  it("is a stream kind, so a large or gzipped export reads in parts", () => {
    expect(isStreamKind("graph")).toBe(true);
    expect(streamsCloudImport("graph", 10, true)).toBe(true);
    expect(streamsCloudImport("graph", 64 * 1024 * 1024, false)).toBe(true);
    expect(streamsCloudImport("graph", 10, false)).toBe(false);
  });

  it("streams a gzipped GraphAPIAuditEvents export, graded the same", async () => {
    const t = await tempCase();
    const path = join(t.root, "g.jsonl.gz");
    await writeFile(path, gzipSync(Buffer.from(jsonl(REQS.map((r) => xdr(r))))));
    const { state, disclosure } = await t.pipeline.importCloudFile("c1", "graph", path, {
      ...base(1),
      batchRecords: 2,
    });
    expect(disclosure.records).toBe(5);
    expect(
      graphRows(state)
        .map((e) => e.severity)
        .sort(),
    ).toEqual(["High", "Medium"]);
  });

  it("counts bulk mailbox reads over the whole file, past the summary window", async () => {
    const t = await tempCase();
    const path = join(t.root, "mail.jsonl");
    const filler = Array.from({ length: 30 }, (_, i) => mgal({ n: 1000 + i, uri: `${G}/me` }));
    const reads = Array.from({ length: 60 }, (_, i) =>
      mgal({ n: 2000 + i, uri: `${G}/me/messages/AAMkADsynthetic${String(i).padStart(8, "0")}x1` }),
    );
    await writeFile(path, jsonl([...filler, ...reads]));
    const { state } = await t.pipeline.importCloudFile("c1", "graph", path, {
      ...base(1),
      batchRecords: 10,
      summaryRecords: 20, // the window ends before the first message read
    });
    const bulk = state.forensicTimeline.filter((e) => /^Graph API bulk mailbox read/.test(e.description));
    expect(bulk).toHaveLength(1);
    expect(bulk[0].severity).toBe("Medium");
    expect(bulk[0].description).toContain("read 60 distinct mail message(s)");
    // Replaying the same export adds no second finding: its requests are all duplicates (review).
    const again = await t.pipeline.importCloudFile("c1", "graph", path, { ...base(2), batchRecords: 10 });
    expect(
      again.state.forensicTimeline.filter((e) => /^Graph API bulk mailbox read/.test(e.description)),
    ).toHaveLength(1);
  });
});
