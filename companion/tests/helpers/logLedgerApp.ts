import { expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import type { ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";
import { pollFor } from "./poll.js";

// #3294: a real app over a temp case — the generic import route (its import section, settle and
// demote), the case's record ledger, the undo stack and the routes that undo and redo an import.

export type App = Parameters<typeof request>[0];

export interface LogLedgerApp {
  app: App;
  stateStore: StateStore;
  superTimelineStore: SuperTimelineStore;
  records: CloudRecordStore;
  importLock: ImportLock;
}

export async function logLedgerApp(): Promise<
  LogLedgerApp & { signIns: AuthObservationStore; cases: CaseStore }
> {
  const root = await mkdtemp(join(tmpdir(), "dfir-logledger-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const records = new CloudRecordStore(cases);
  const importLock = new ImportLock();
  const signIns = new AuthObservationStore(cases);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(cases, {
    pipeline,
    stateStore,
    superTimelineStore,
    cloudRecordStore: records,
    importUndoStore: new ImportUndoStore(cases),
    importLock,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, stateStore, superTimelineStore, records, importLock, signIns, cases };
}

/** The import note of the import whose stored name ends with `filename`, once it has merged. */
export async function importNote(h: LogLedgerApp, filename: string): Promise<string> {
  const note = await pollFor(`the import of ${filename}`, async () => {
    const state = await h.stateStore.load("c1");
    const hit = state.timeline.find(
      (t) =>
        t.description.includes(" import") && (t.sourceScreenshots ?? []).some((s) => s.endsWith(filename)),
    );
    return hit?.description ?? null;
  });
  return note;
}

/** Resolves once no import section is held for the case (the settle, demote and checkpoint are done). */
export async function importsIdle(h: LogLedgerApp): Promise<void> {
  await h.importLock.runExclusive("c1", async () => undefined);
}

/** POST the text to the generic import route without waiting. */
export async function postLog(h: LogLedgerApp, text: string, filename: string): Promise<void> {
  const res = await request(h.app).post("/cases/c1/import").send({ text, filename });
  expect(res.status, JSON.stringify(res.body)).toBe(202);
}

/** POST the text to the generic import route and wait for its import note and its section to end. */
export async function importLog(h: LogLedgerApp, text: string, filename: string): Promise<string> {
  await postLog(h, text, filename);
  const note = await importNote(h, filename);
  await importsIdle(h);
  return note;
}

/** Every event in both stores: the forensic timeline and the super-timeline. */
export async function allEvents(h: LogLedgerApp): Promise<ForensicEvent[]> {
  const state: InvestigationState = await h.stateStore.load("c1");
  const raw = await h.superTimelineStore.collect("c1", (e) => e);
  const forensicIds = new Set(state.forensicTimeline.map((e) => e.id));
  return [...state.forensicTimeline, ...raw.filter((e) => !forensicIds.has(e.id))];
}

/** Undo or redo the newest import through its route. */
export async function undoStep(h: LogLedgerApp, step: "undo" | "redo"): Promise<void> {
  const res = await request(h.app).post(`/cases/c1/import/${step}`).send({});
  expect(res.status, JSON.stringify(res.body)).toBe(200);
}
