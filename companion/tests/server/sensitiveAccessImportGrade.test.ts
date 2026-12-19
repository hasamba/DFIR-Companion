import { describe, expect, it } from "vitest";
import type { Express } from "express";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { SensitiveLocationStore } from "../../src/analysis/sensitiveLocation.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3920: after a REAL import (merge → tagger → demote), a 4656 handle request and a 4660 delete that
// share host, pid, logon id and handle with a 4663 DELETE access reach the forensic timeline, so the
// Sensitive Access panel shows the handle context and the deletion candidate. Unpaired 4656 / 4660
// rows stay Info and leave for the super-timeline only.

const HOST = "HOST-A.example.com";
const elastic = (...sources: object[]) =>
  JSON.stringify({ data: sources.map((s) => ({ _index: "win", _type: "winevtx", _source: s })) });
const sec = (event_id: number, ts: string, event_data: Record<string, string>) => ({
  "@timestamp": ts,
  log_name: "Security",
  computer_name: HOST,
  event_id,
  level: "Information",
  event_data,
});
const subject = (logonId = "0x5a3c1") => ({
  SubjectUserSid: "S-1-5-21-1111111111-2222222222-3333333333-1104",
  SubjectUserName: "alice",
  SubjectDomainName: "EXAMPLE",
  SubjectLogonId: logonId,
});
const handleOpen = (ts: string, handle: string, object: string, pid = "0x1a4") =>
  sec(4656, ts, {
    ...subject(),
    ObjectServer: "Security",
    ObjectType: "File",
    ObjectName: object,
    HandleId: handle,
    AccessMask: "0x10080",
    ProcessId: pid,
    ProcessName: "C:\\Windows\\System32\\cmd.exe",
  });
const access = (ts: string, handle: string, object: string, mask: string, pid = "0x1a4") =>
  sec(4663, ts, {
    ...subject(),
    ObjectServer: "Security",
    ObjectType: "File",
    ObjectName: object,
    HandleId: handle,
    AccessList: "%%1537",
    AccessMask: mask,
    ProcessId: pid,
    ProcessName: "C:\\Windows\\System32\\cmd.exe",
  });
const deleted = (ts: string, handle: string, pid = "0x1a4") =>
  sec(4660, ts, {
    ...subject(),
    ObjectServer: "Security",
    HandleId: handle,
    ProcessId: pid,
    ProcessName: "C:\\Windows\\System32\\cmd.exe",
  });

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-3920-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const importMetaStore = new ImportMetaStore(store);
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
    importMetaStore,
    superTimelineStore,
    // The gate is what demotes Info rows (default floor: Low); without it nothing would leave.
    forensicGateControlStore: new ForensicGateControlStore(store),
    sensitiveLocationStore: new SensitiveLocationStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, stateStore, superTimelineStore, importMetaStore };
}

async function importFile(app: Express, importMetaStore: ImportMetaStore, text: string): Promise<void> {
  const res = await request(app).post("/cases/c1/import").send({ filename: "security.json", text });
  expect(res.status).toBe(202);
  const file = res.body.file as string;
  await pollFor(
    () => `import-meta to record '${file}'`,
    async () => ((await importMetaStore.load("c1")).lastImportFile === file ? true : undefined),
  );
  await new Promise((r) => setTimeout(r, 300));
}

const eidOf = (e: { canonical?: { event?: { type?: string } } }) => e.canonical?.event?.type;

describe("#3920 — handle context and deletion candidates survive a real import", () => {
  it(
    "keeps the 4656 / 4660 paired with a DELETE 4663 and shows the deletion candidate",
    async () => {
      const { app, stateStore, superTimelineStore, importMetaStore } = await makeApp();
      const doc = "C:\\Finance\\Board\\minutes.docx";
      await importFile(
        app,
        importMetaStore,
        elastic(
          handleOpen("2026-06-01T09:10:00.000Z", "0x2c4", doc),
          access("2026-06-01T09:10:00.100Z", "0x2c4", doc, "0x10000"),
          deleted("2026-06-01T09:10:00.200Z", "0x2c4"),
          // Unpaired: a handle request nobody exercised, and a delete on another handle.
          handleOpen("2026-06-01T09:20:00.000Z", "0x3d8", "C:\\Finance\\Board\\agenda.docx"),
          deleted("2026-06-01T09:21:00.000Z", "0x4e0"),
        ),
      );
      const forensic = (await stateStore.load("c1")).forensicTimeline;
      const types = forensic.map(eidOf).sort();
      expect(types).toEqual(["access", "handle-request", "object-deleted"]);
      for (const e of forensic) expect(e.severity).not.toBe("Info");
      // Every record is in the raw record (5 rows: the fold key keeps each handle apart); the unpaired
      // handle request and delete stay there only.
      const raw = await superTimelineStore.query("c1", { limit: 100 });
      expect(raw.events.map(eidOf).sort()).toEqual([
        "access",
        "handle-request",
        "handle-request",
        "object-deleted",
        "object-deleted",
      ]);
      const inForensic = new Set(forensic.map((e) => e.id));
      const leftOut = raw.events.filter((e) => !inForensic.has(e.id));
      expect(leftOut.map((e) => [eidOf(e), e.severity])).toEqual(
        expect.arrayContaining([
          ["handle-request", "Info"],
          ["object-deleted", "Info"],
        ]),
      );
      expect(leftOut).toHaveLength(2);

      await request(app)
        .post("/cases/c1/sensitive-locations")
        .send({ host: HOST, path: "C:\\Finance\\Board", kind: "folder" });
      const reading = (await request(app).get("/cases/c1/sensitive-access")).body;
      expect(reading.locations[0].hostsRead[0]).toMatchObject({ accessRows: 1, contextRows: 1 });
      const del = reading.locations[0].objects
        .flatMap((o: { accesses: { kind: string; deletionCandidates: string[] }[] }) => o.accesses)
        .find((a: { kind: string }) => a.kind === "access");
      const deleteRow = forensic.find((e) => eidOf(e) === "object-deleted")!;
      expect(del.deletionCandidates).toEqual([deleteRow.id]);
    },
    POLL_TIMEOUT_MS * 2,
  );
});
