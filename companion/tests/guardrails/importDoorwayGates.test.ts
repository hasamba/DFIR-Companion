// GUARDRAIL: what every doorway refuses, and the two intakes the one-file comparison cannot reach (a
// drop batch and a collection zip). importDoorways.test.ts compares what the doorways leave.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { plainCollection } from "../helpers/offlineCollectionZip.js";
import { timeBudget } from "../helpers/poll.js";
import { DOORWAYS, startRig, type Rig, type Seen } from "./importDoorways.js";
import { FIXTURES, ROWS } from "./importDoorwayFixtures.js";
import { IMPORT_SAMPLES, TAGGED_SAMPLES } from "./importSamples.js";

const limit = { timeout: timeBudget(180_000) };

describe("every doorway refuses the same things", () => {
  let rig: Rig;
  beforeAll(async () => {
    rig = await startRig();
  }, timeBudget(180_000));
  afterAll(() => rig?.stop());

  // A closed case takes no new evidence, whatever the doorway. A refused request says 423 or 400; the
  // drop folder leaves the file where it is.
  it.concurrent.each(DOORWAYS)("%s brings nothing into a closed case", limit, async (doorway) => {
    const fixture = FIXTURES[0];
    const caseId = await rig.open(`shut-${doorway}`, fixture);
    const close = () =>
      fetch(`${rig.server.base}/cases/${caseId}/status`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ status: "closed" }),
      });
    if (doorway === "replay") await rig.see(caseId, await rig.send("upload", caseId, fixture));
    const before = await rig.see(caseId, { status: 200, body: "" });
    await rig.prepare(doorway, caseId);
    expect((await close()).ok).toBe(true);
    const said = await rig.sendClosed(doorway, caseId, fixture);
    const after = await rig.see(caseId, said);
    expect([after.forensic, after.custody]).toEqual([before.forensic, before.custody]);
    // Refused for being closed, not for anything else. The drop folder lists the file as waiting.
    if (doorway === "drop") expect(said.body).toMatch(/Case is closed — 1 file waits/);
    else {
      expect(said.status, said.body).toBeGreaterThanOrEqual(400);
      expect(said.body).toMatch(/closed/i);
    }
  });

  // With the case's AI off, a file only a model can read is kept as evidence and no model is called.
  // A paste starts a chat round (it needs AI), and a replay needs a run an AI-off upload never records.
  it.concurrent.each(DOORWAYS.filter((d) => d !== "paste" && d !== "replay"))(
    "%s calls no model while AI is off",
    limit,
    async (doorway) => {
      const marker = `guardshade${doorway.toLowerCase()}`;
      const text = `colour,shape\n${marker},round\n`;
      const fixture = { name: "modelonly", kind: "csv", file: "sheet.csv", text };
      const caseId = await rig.open(`aioff-${doorway}`, fixture);
      const got = await rig.see(caseId, await rig.send(doorway, caseId, fixture));
      expect(rig.modelCalls(marker)).toBe(0);
      expect(got.forensic).toEqual([]);
      expect(got.custody.length, "the file is stored").toBeGreaterThan(0);
    },
  );

  // Files dropped together are read as one batch (#2540): the case must end as if each came alone.
  it.concurrent("a drop batch leaves what the same files uploaded one by one leave", limit, async () => {
    const files = [0, 1].map((n) => ({
      ...FIXTURES[0],
      file: `process-${n}.json`,
      text: TAGGED_SAMPLES[0].render(ROWS.map((r) => ({ ...r, minute: r.minute + 20 * n }))),
    }));
    const single = await rig.open("one-by-one", FIXTURES[0]);
    for (const f of files) await rig.see(single, await rig.send("upload", single, f));
    const batch = await rig.open("batch", FIXTURES[0]);
    await rig.drop(batch, files);
    const [a, b] = await Promise.all([single, batch].map((c) => rig.see(c, { status: 200, body: "" })));
    const content = (s: Seen) => [s.forensic, s.super, s.iocs, s.tags, [...s.custody].sort(), s.stale];
    expect(a.forensic.length).toBeGreaterThan(0);
    expect(content(b)).toEqual(content(a));
  });

  // The count above proves nothing unless the same file does reach the model with AI on.
  it.concurrent("reaches the stub model when AI is on, so the AI-off count can fail", limit, async () => {
    const text = "colour,shape\nguardtint,round\n";
    const fixture = { name: "modelon", kind: "csv", file: "sheet.csv", text };
    const caseId = await rig.open("aion", fixture, true);
    await rig.see(caseId, await rig.send("upload", caseId, fixture));
    expect(rig.modelCalls("guardtint")).toBeGreaterThan(0);
  });

  // A Velociraptor offline collection is a zip with results inside: three doorways open it.
  it.concurrent(
    "reads a collection zip the same from the Import button, a path and the drop folder",
    limit,
    async () => {
      const zip = {
        name: "zip",
        kind: "",
        file: "Collection-HOST-A.zip",
        text: "",
        bytes: plainCollection(),
      };
      const [upload, ...others] = await Promise.all(
        (["upload", "path", "drop"] as const).map(async (doorway) => {
          const caseId = await rig.open(`zip-${doorway}`, zip);
          return rig.see(caseId, await rig.send(doorway, caseId, zip));
        }),
      );
      const content = (s: Seen) => [s.forensic, s.super, s.iocs, s.tags, s.stale];
      expect(upload.super.length).toBeGreaterThan(0);
      for (const other of others) expect(content(other)).toEqual(content(upload));
    },
  );

  // macfsevent is read by its content, so a tool's output is recognised too.
  it.concurrent("opens the import card for rows that reach only the super-timeline", limit, async () => {
    const sample = IMPORT_SAMPLES.find((s) => s.kind === "macfsevent")!;
    const only = { name: "superonly", kind: sample.kind, file: sample.file, text: sample.render(ROWS) };
    const cards = await Promise.all(
      (["upload", "drop", "push", "toolRun", "toolUpload"] as const).map(async (doorway) => {
        const caseId = await rig.open(`card-${doorway}`, only);
        const seen = await rig.see(caseId, await rig.send(doorway, caseId, only));
        return [doorway, seen.importMeta] as const;
      }),
    );
    const card = [sample.kind, 0, ROWS.length, 0];
    expect(Object.fromEntries(cards)).toEqual({
      ...{ upload: card, drop: card, push: card },
      ...{ toolRun: card, toolUpload: card },
    });
  });
});

// One server with both import limits at their lowest.
describe("what an import limit cut is said on every doorway", () => {
  let low: Rig;
  beforeAll(async () => {
    low = await startRig({ DFIR_MAX_EVENTS: "1", DFIR_LOG_MAX_TEMPLATES: "1" });
  }, timeBudget(180_000));
  afterAll(() => low?.stop());

  // Rows the import row limit cut are in neither timeline, so each doorway has to say so.
  it.concurrent("says that rows were cut, as far as each doorway does", limit, async () => {
    const said = await Promise.all(
      DOORWAYS.map(async (doorway) => {
        const caseId = await low.open(doorway, FIXTURES[0]);
        const seen = await low.see(caseId, await low.send(doorway, caseId, FIXTURES[0]));
        const record = (seen.notices as unknown[])[0] !== null;
        const activity = seen.activity.some((line) => /cut by the row limit/.test(line));
        const message = seen.notified.some((line) => /cut/i.test(line));
        return [doorway, { record, activity, message }] as const;
      }),
    );
    // `upload` is the reference. A paste is answered in the chat: it has no finished message, and it
    // writes no import card.
    const full = { record: true, activity: true, message: true };
    expect(Object.fromEntries(said)).toEqual({
      upload: full,
      text: full,
      path: full,
      dedicated: full,
      drop: full,
      push: full,
      toolRun: full,
      toolUpload: full,
      paste: { record: false, activity: true, message: false },
      replay: full,
    });
  });

  // The log triage notes a hit pattern cap for "the next import of the case" to record.
  it.concurrent("never records one import's pattern cap on another import's card", limit, async () => {
    const text = "cutpattern alpha opened\nsecond shape: beta closed the door\n";
    const log = { name: "cutlog", kind: "log", file: "notes.log", text };
    const cards = await Promise.all(
      (["push", "drop", "upload", "text", "dedicated", "toolRun", "replay"] as const).map(async (doorway) => {
        const caseId = await low.open(doorway, log, true);
        const own = await low.see(caseId, await low.send(doorway, caseId, log));
        const next = await low.see(caseId, await low.send("upload", caseId, FIXTURES[1]));
        const cap = (seen: Seen) => (seen.notices as unknown[])[1] !== null;
        return [doorway, { own: cap(own), next: cap(next) }] as const;
      }),
    );
    expect(low.modelCalls("cutpattern")).toBeGreaterThan(0);
    const own = { own: true, next: false };
    expect(Object.fromEntries(cards)).toEqual({
      ...{ push: own, drop: own, upload: own, text: own, dedicated: own },
      ...{ toolRun: own, replay: own },
    });
  });
});
