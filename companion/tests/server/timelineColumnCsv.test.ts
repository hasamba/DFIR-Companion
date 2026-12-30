import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { StateStore } from "../../src/analysis/stateStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const ev = (id: string, s: number, p: Partial<ForensicEvent>): ForensicEvent => ({
  id,
  timestamp: `2026-01-05T10:00:0${s}Z`,
  description: `FortiGate traffic ${id}`,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...p,
});
const ROWS = [
  ev("a", 1, { srcIp: "198.51.100.7", port: 3389, viewFields: { action: "deny" } }),
  ev("b", 2, { srcIp: "192.0.2.40", port: 80, viewFields: { action: "=cmd" } }),
];

describe("column CSV and column sort routes (#4389)", () => {
  let app: ReturnType<typeof createApp>;
  beforeAll(async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-colcsv-")));
    const stateStore = new StateStore(store);
    const superTimelineStore = new SuperTimelineStore(store);
    app = createApp(store, {
      stateStore,
      superTimelineStore,
      reportWriter: new ReportWriter(store, stateStore),
    });
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    await superTimelineStore.append("c1", ROWS);
    await stateStore.save({ ...(await stateStore.load("c1")), forensicTimeline: ROWS });
  });
  const get = (path: string) => request(app).get(`/cases/c1/${path}`);

  it("downloads the chosen columns in time order, with a formula value defused", async () => {
    const r = await get(
      "super-timeline.csv?columns=time,source.ip,destination.port,action&sort=destination.port",
    );
    expect(r.status).toBe(200);
    expect(r.headers["content-disposition"]).toContain("super-timeline-columns.csv");
    expect(r.text.split("\n")).toEqual([
      '"time","source.ip","destination.port","action"',
      '"2026-01-05T10:00:01Z","198.51.100.7","3389","deny"',
      `"2026-01-05T10:00:02Z","192.0.2.40","80","'=cmd"`,
      "",
    ]);
  });

  it("applies the page's filters", async () => {
    const r = await get("super-timeline.csv?columns=source.ip&q=198.51.100.7");
    expect(r.text).toBe('"source.ip"\n"198.51.100.7"\n');
  });

  it("refuses a column that does not exist", async () => {
    for (const path of [
      "super-timeline.csv?columns=payload",
      "super-timeline.csv",
      "incident-timeline.csv?columns=payload",
      "super-timeline?sort=payload",
    ])
      expect((await get(path)).status).toBe(400);
  });

  it("sorts the page by a column", async () => {
    const r = await get("super-timeline?sort=destination.port&dir=asc");
    expect(r.body.events.map((e: { id: string }) => e.id)).toEqual(["b", "a"]);
  });

  it("gives the forensic export these columns, and is unchanged without them", async () => {
    const plain = await get("incident-timeline.csv");
    expect(plain.text.split("\n")[0]).toBe(
      "timestamp,endTimestamp,count,severity,description,mitreTechniques,sources,relatedFindingIds," +
        "sourceScreenshots,revisions",
    );
    const r = await get("incident-timeline.csv?columns=severity,source.ip");
    expect(r.text).toBe('"severity","source.ip"\n"Low","198.51.100.7"\n"Low","192.0.2.40"\n');
  });

  it("sends the store version with a sorted page, and says when it has gone", async () => {
    const page = (extra: string) => get(`super-timeline?sort=destination.port&limit=1${extra}`);
    const first = await page("");
    expect(first.body.version).toEqual(expect.any(String));
    const next = await page(`&offset=1&version=${first.body.version}`);
    expect([next.body.sortStale, next.body.events.length]).toEqual([undefined, 1]);
    const old = await page("&offset=1&version=gone");
    expect([old.body.sortStale, old.body.events]).toEqual([true, []]);
  });

  it("refuses a column id that names an object property", async () => {
    for (const name of ["constructor", "__proto__", "toString"]) {
      expect((await get(`super-timeline.csv?columns=${name}`)).status).toBe(400);
      expect((await get(`incident-timeline.csv?columns=${name}`)).status).toBe(400);
      expect((await get(`super-timeline?sort=${name}`)).status).toBe(400);
    }
  });
});
