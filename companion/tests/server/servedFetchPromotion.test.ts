import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { ServedLocationStore } from "../../src/analysis/servedLocation.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3921 part 2: a successful fetch (200) in a combined access log is Info and lives only in the
// super-timeline, so the Web Data Exposure panel never reached "retrieval requested". Declaring a
// served location (or importing a log for a host that has one) now promotes that host's successful
// fetches of the panel's LISTED resources at Low — never ordinary site traffic.

const HOST = "WEB01.example.com";
const LOG = [
  '203.0.113.7 - - [19/Dec/2026:10:00:00 +0000] "GET /backup/db.sql HTTP/1.1" 200 524288 "-" "curl/8.4.0"',
  '198.51.100.20 - - [19/Dec/2026:10:02:00 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (X11; Linux x86_64)"',
  '198.51.100.21 - - [19/Dec/2026:10:03:00 +0000] "GET /backup/notes.txt HTTP/1.1" 200 812 "-" "Mozilla/5.0 (X11; Linux x86_64)"',
  '198.51.100.9 - - [19/Dec/2026:10:01:00 +0000] "GET /admin/ HTTP/1.1" 403 199 "-" "Mozilla/5.0 (X11; Linux x86_64)"',
].join("\n");

/** The dump the attacker staged under the web root, an hour before the fetch. */
const STAGED: ForensicEvent = {
  id: "file-db-sql",
  timestamp: "2026-12-19T09:00:00.000Z",
  description: "File created: /var/www/html/backup/db.sql",
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: HOST,
  path: "/var/www/html/backup/db.sql",
  sources: ["auditd"],
  canonical: {
    event: { category: "file", type: "create" },
    file: { path: "/var/www/html/backup/db.sql" },
  } as never,
};

const LOCATION = { host: HOST, urlPrefix: "/", localRoot: "/var/www/html" };
const PUSH_TOKEN = "test-push-token";
const WIN_LOCATION = { host: HOST, urlPrefix: "/", localRoot: "C:\\inetpub\\wwwroot" };

/** The same dump as Windows file evidence: a Sysmon file-create (event 11) in an Elastic export. */
const SYSMON_STAGED = JSON.stringify({
  data: [
    {
      _index: "win",
      _type: "winevtx",
      _source: {
        "@timestamp": "2026-12-19T09:00:00Z",
        log_name: "Microsoft-Windows-Sysmon/Operational",
        computer_name: HOST,
        event_id: 11,
        level: "Information",
        event_data: {
          UtcTime: "2026-12-19 09:00:00.000",
          Image: "C:\\Windows\\System32\\cmd.exe",
          TargetFilename: "C:\\inetpub\\wwwroot\\backup\\db.sql",
          ProcessGuid: "{a}",
        },
      },
    },
  ],
});

async function makeApp(seed = true) {
  const root = await mkdtemp(join(tmpdir(), "dfir-3921-fetch-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    superTimelineStore,
    importMetaStore: new ImportMetaStore(store),
    forensicGateControlStore: new ForensicGateControlStore(store),
    activityLogStore: new ActivityLogStore(store),
    analysisRunStore: new AnalysisRunStore(store, { appVersion: "test" }),
    servedLocationStore: new ServedLocationStore(store),
    pushToken: PUSH_TOKEN,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  if (seed) {
    const seeded = await stateStore.load("c1");
    await stateStore.save({ ...seeded, forensicTimeline: [...seeded.forensicTimeline, STAGED] });
  }
  return { app, stateStore, superTimelineStore };
}

const fetchOf = (events: ForensicEvent[], target: string) =>
  events.filter((e) => e.canonical?.web?.target === target && e.canonical.web.statusCode === 200);

async function importLog(app: Parameters<typeof request>[0]) {
  const res = await request(app)
    .post("/cases/c1/import")
    .send({ filename: "access.log", text: LOG, assetHost: HOST });
  expect(res.status).toBe(202);
  expect(res.body.kind).toBe("combinedlog");
}

async function exposureOf(app: Parameters<typeof request>[0]) {
  const res = await request(app).get("/cases/c1/served-exposure");
  expect(res.status).toBe(200);
  return res.body.locations[0];
}

describe("served-location fetch promotion (#3921)", () => {
  it(
    "declaring a location after the import promotes the fetch of a listed resource, and only that",
    async () => {
      const { app, stateStore, superTimelineStore } = await makeApp();
      await importLog(app);
      await pollFor("the access log to settle", async () => {
        const s = await stateStore.load("c1");
        const raw = (await superTimelineStore.query("c1", { search: "db.sql", limit: 10 })).events;
        // Settled: the dual-write put the fetch in the raw record and the demote took the Info rows out.
        const demoted = !s.forensicTimeline.some((e) => e.canonical?.web && e.severity === "Info");
        const graded = s.forensicTimeline.some((e) => e.canonical?.web?.statusCode === 403);
        return graded && demoted && fetchOf(raw, "/backup/db.sql").length ? s : undefined;
      });
      // The defect: the 200 is Info, so it is in the super-timeline only.
      expect(fetchOf((await stateStore.load("c1")).forensicTimeline, "/backup/db.sql")).toHaveLength(0);

      const declared = await request(app).post("/cases/c1/served-locations").send(LOCATION);
      expect(declared.status).toBe(201);
      expect(declared.body.promotion).toMatchObject({ promoted: 1 });
      expect(declared.body.promotion.locations[0]).toMatchObject({ promoted: 1, eligible: 1 });

      const after = (await stateStore.load("c1")).forensicTimeline;
      const [fetched] = fetchOf(after, "/backup/db.sql");
      expect(fetched).toBeDefined();
      expect(fetched.severity).toBe("Low");
      expect(fetched.promotedAt).toBeTruthy();
      expect(fetched.provenance).toContain(`[served location: ${HOST} /]`);
      // Ordinary site traffic and a path with no file evidence stay in the super-timeline.
      expect(fetchOf(after, "/index.html")).toHaveLength(0);
      expect(fetchOf(after, "/backup/notes.txt")).toHaveLength(0);

      const loc = await exposureOf(app);
      const db = loc.resources.find((r: { relativePath: string }) => r.relativePath === "backup/db.sql");
      expect(db.stage).toBe("response-size-recorded");
      expect(db.evidence["retrieval-requested"]).toEqual([fetched.id]);
      expect(db.requests[0]).toMatchObject({ status: 200, size: 524288, sizeRecorded: true });
      expect(loc.gaps.join(" ")).not.toContain("promoted from the super-timeline");

      // Re-declaring is idempotent: nothing is promoted twice.
      const again = await request(app).post("/cases/c1/served-locations").send(LOCATION);
      expect(again.status).toBe(201);
      expect(again.body.promotion).toMatchObject({ promoted: 0 });
      expect(fetchOf((await stateStore.load("c1")).forensicTimeline, "/backup/db.sql")).toHaveLength(1);
    },
    POLL_TIMEOUT_MS * 2,
  );

  it(
    "an access log imported for a host that already has a location promotes its listed fetches",
    async () => {
      const { app, stateStore } = await makeApp();
      const declared = await request(app).post("/cases/c1/served-locations").send(LOCATION);
      expect(declared.status).toBe(201);
      expect(declared.body.promotion).toMatchObject({ promoted: 0 });
      await importLog(app);
      // Mid-import the row is still in the forensic timeline at Info (before the demote); wait for
      // the promoted copy.
      const state = await pollFor("the fetch to be promoted after the import", async () => {
        const s = await stateStore.load("c1");
        return fetchOf(s.forensicTimeline, "/backup/db.sql").some((e) => e.promotedAt) ? s : undefined;
      });
      const [fetched] = fetchOf(state.forensicTimeline, "/backup/db.sql");
      expect(fetched.severity).toBe("Low");
      expect(fetched.provenance).toContain(`[served location: ${HOST} /]`);
      expect(fetchOf(state.forensicTimeline, "/index.html")).toHaveLength(0);
      expect(fetchOf(state.forensicTimeline, "/backup/notes.txt")).toHaveLength(0);
      const db = (await exposureOf(app)).resources.find(
        (r: { relativePath: string }) => r.relativePath === "backup/db.sql",
      );
      expect(db.stage).toBe("response-size-recorded");
    },
    POLL_TIMEOUT_MS * 2,
  );

  it.each(["import", "push"] as const)(
    "file evidence sent by %s after the log and the declaration promotes the fetch (#3931)",
    async (via) => {
      const { app, stateStore, superTimelineStore } = await makeApp(false);
      await importLog(app);
      await pollFor("the access log to settle", async () => {
        const raw = (await superTimelineStore.query("c1", { search: "db.sql", limit: 10 })).events;
        return fetchOf(raw, "/backup/db.sql").length ? raw : undefined;
      });
      // Declared before any file evidence: nothing is listed, so nothing is promoted.
      const declared = await request(app).post("/cases/c1/served-locations").send(WIN_LOCATION);
      expect(declared.status).toBe(201);
      expect(declared.body.promotion).toMatchObject({ promoted: 0 });

      // The file evidence arrives last: a Sysmon file-create of the dump under the web root.
      const res = await (
        via === "import"
          ? request(app).post("/cases/c1/import")
          : request(app).post("/cases/c1/push").set("x-dfir-key", PUSH_TOKEN)
      ).send({ filename: "sysmon-web01.json", text: SYSMON_STAGED });
      expect(res.status).toBeLessThan(300);
      // The file evidence lists the dump, so a failure below is the missing promotion, not a fixture.
      await pollFor(
        "the dump to be listed by the panel",
        async () =>
          (await exposureOf(app)).resources.some(
            (r: { relativePath: string }) => r.relativePath === "backup/db.sql",
          ) || undefined,
      );
      const state = await pollFor("the fetch to be promoted after the file evidence", async () => {
        const s = await stateStore.load("c1");
        return fetchOf(s.forensicTimeline, "/backup/db.sql").some((e) => e.promotedAt) ? s : undefined;
      });
      const [fetched] = fetchOf(state.forensicTimeline, "/backup/db.sql");
      expect(fetched.severity).toBe("Low");
      expect(fetched.provenance).toContain(`[served location: ${HOST} /]`);
      expect(fetchOf(state.forensicTimeline, "/index.html")).toHaveLength(0);
      const db = (await exposureOf(app)).resources.find(
        (r: { relativePath: string }) => r.relativePath === "backup/db.sql",
      );
      expect(db).toBeDefined();
      expect(db.evidence["retrieval-requested"]).toEqual([fetched.id]);
    },
    POLL_TIMEOUT_MS * 3,
  );
});
