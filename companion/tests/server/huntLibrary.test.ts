import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const QUERY = 'host.name="ACME-DC01" AND description contains "alice@acme.example"';

let cases: CaseStore;
let app: ReturnType<typeof createApp>;
let huntId: string;

beforeEach(async () => {
  // Nested: the library sits beside the cases root, so it must not be the shared temp folder.
  const root = join(await mkdtemp(join(tmpdir(), "dfir-hunt-library-routes-")), "cases");
  cases = new CaseStore(root);
  for (const caseId of ["c1", "c2"]) {
    await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
  }
  const stateStore = new StateStore(cases);
  await stateStore.save(emptyState("c1"));
  app = createApp(cases, { stateStore });
  const saved = await request(app)
    .post("/cases/c1/hunt-query/saved")
    .send({ name: "logons on DC", query: QUERY, dataset: "forensic", author: "bob", parameters: {} });
  huntId = saved.body.id;
});

const preview = (body: object = {}) =>
  request(app)
    .post("/cases/c1/hunt-library/preview")
    .send({ huntId, ...body });

async function publishBody(extra: object = {}) {
  const review = (await preview()).body;
  return {
    huntId,
    name: "logons on DC",
    description: "",
    picks: review.marks.map((m: { start: number; suggestedName: string }) => ({
      start: m.start,
      varName: m.suggestedName,
    })),
    keepDefaults: [],
    reviewedHash: review.reviewedHash,
    acknowledged: [],
    ...extra,
  };
}

const publish = async (extra: object = {}) =>
  request(app)
    .post("/cases/c1/hunt-library/publish")
    .send(await publishBody(extra));

const library = async () => (await request(app).get("/hunt-library")).body;

describe("hunt library routes (#4388)", () => {
  it("previews the marks without writing anything", async () => {
    const res = await preview();
    expect(res.status).toBe(200);
    expect(res.body.marks.map((m: { text: string }) => m.text)).toEqual(["ACME-DC01", "alice@acme.example"]);
    expect(await library()).toEqual([]);
  });

  it("publishes the hunt only, and lists it for every case", async () => {
    const res = await publish();
    expect(res.status).toBe(201);
    const [entry] = await library();
    expect(entry.query).toBe("host.name=$host AND description contains $user");
    expect(entry.variables).toEqual([
      { name: "host", default: null },
      { name: "user", default: null },
    ]);
    // The id is random hex, which can hold "c1" by chance.
    const { id, ...shared } = entry;
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    expect(JSON.stringify(shared)).not.toMatch(/ACME-DC01|acme\.example|c1|bob|history/);
  });

  it("refuses a client value the analyst has not seen", async () => {
    const res = await publish({ name: "hunt on ACME-DC01" });
    expect(res.status).toBe(409);
    expect(res.body.review.marks.some((m: { where: string }) => m.where === "name")).toBe(true);
    expect(await library()).toEqual([]);
    const unseen = await publish({ picks: [] });
    expect(unseen.status).toBe(409);
  });

  it("refuses a variable name that is itself a client value", async () => {
    await new StateStore(cases).save({
      ...emptyState("c1"),
      iocs: [{ id: "i1", type: "domain", value: "files.acme.local", firstSeen: "2026-01-01T00:00:00Z" }],
    });
    const body = await publishBody();
    // The internal domain makes its first label a known host name.
    body.picks[0].varName = "files";
    const named = await request(app).post("/cases/c1/hunt-library/publish").send(body);
    expect([named.status, named.body.error]).toEqual([
      400,
      "$files names a client value. Choose another name.",
    ]);
    expect(await library()).toEqual([]);
  });

  it("asks for a new preview when the hunt changed", async () => {
    const body = await publishBody();
    await request(app)
      .put(`/cases/c1/hunt-query/saved/${huntId}`)
      .send({ name: "logons on DC", query: "severity=High", dataset: "forensic", parameters: {} });
    const res = await request(app).post("/cases/c1/hunt-library/publish").send(body);
    expect([res.status, res.body.stale]).toEqual([409, true]);
  });

  it("answers 409 with the entry for a taken name, and replaces only when asked", async () => {
    const first = (await publish()).body;
    const again = await publish();
    expect([again.status, again.body.entryId]).toEqual([409, first.id]);
    const replaced = await request(app)
      .put(`/cases/c1/hunt-library/${first.id}`)
      .send(await publishBody({ description: "newer", revision: again.body.revision }));
    expect(replaced.status).toBe(200);
    expect((await library()).map((e: { description: string }) => e.description)).toEqual(["newer"]);
  });

  it("copies into a case with the typed values, and no later change reaches the copy", async () => {
    const { id } = (await publish()).body;
    const missing = await request(app)
      .post(`/cases/c2/hunt-library/${id}/copy`)
      .send({ values: { host: "ACME-DC01" } });
    expect([missing.status, missing.body.error]).toEqual([400, "Enter a value for $user."]);
    const copy = await request(app)
      .post(`/cases/c2/hunt-library/${id}/copy`)
      .send({ values: { host: "ACME-DC01", user: "007" } });
    expect(copy.status).toBe(201);
    expect(copy.body.parameters).toEqual({ host: "ACME-DC01", user: "007" });
    expect(copy.body.history).toEqual([]);
    await request(app)
      .put(`/cases/c1/hunt-library/${id}`)
      .send(await publishBody({ description: "changed later", revision: 1 }));
    expect((await request(app).get("/cases/c2/hunt-query/saved")).body).toEqual([copy.body]);
    expect((await request(app).delete(`/hunt-library/${id}?revision=2`)).status).toBe(204);
    const kept = (await request(app).get("/cases/c2/hunt-query/saved")).body;
    expect(kept.map((h: { id: string }) => h.id)).toEqual([copy.body.id]);
  });

  it("keeps the entry when the case it came from is deleted", async () => {
    await publish();
    await rm(cases.caseDir("c1"), { recursive: true, force: true });
    expect(await library()).toHaveLength(1);
  });

  it("refuses publish and copy on a closed case, as saving a hunt does", async () => {
    const { id } = (await publish()).body;
    await cases.setCaseStatus("c2", "closed");
    const saved = await request(app)
      .post("/cases/c2/hunt-query/saved")
      .send({ name: "h", query: "severity=High", dataset: "forensic", parameters: {} });
    const copy = await request(app)
      .post(`/cases/c2/hunt-library/${id}/copy`)
      .send({ values: { host: "a", user: "b" } });
    expect([saved.status, copy.status]).toEqual([423, 423]);
  });

  it("exports and imports without overwriting", async () => {
    await publish();
    const exported = await request(app).get("/hunt-library/export");
    expect(exported.headers["content-disposition"]).toContain("hunt-library.json");
    expect(JSON.stringify(exported.body)).not.toMatch(/addedBy|"id"/);
    const same = await request(app).post("/hunt-library/import").send(exported.body);
    expect(same.body.skipped).toEqual(["logons on DC"]);
    const changed = { ...exported.body, hunts: [{ ...exported.body.hunts[0], description: "theirs" }] };
    expect((await request(app).post("/hunt-library/import").send(changed)).body.renamed).toEqual([
      { from: "logons on DC", to: "logons on DC (2)" },
    ]);
    expect((await request(app).post("/hunt-library/import").send({ format: "x" })).status).toBe(400);
    const big = { ...exported.body, pad: "x".repeat(5_000_001) };
    expect((await request(app).post("/hunt-library/import").send(big)).status).toBe(413);
  });

  it("makes the second of two sessions look again before it replaces or deletes", async () => {
    const { id } = (await publish()).body;
    const seen = (await publish()).body; // session two meets the name
    const first = await request(app)
      .put(`/cases/c1/hunt-library/${id}`)
      .send(await publishBody({ description: "session one", revision: seen.revision }));
    expect(first.status).toBe(200);
    const late = await request(app)
      .put(`/cases/c1/hunt-library/${id}`)
      .send(await publishBody({ description: "session two", revision: seen.revision }));
    expect([late.status, late.body.entryId, late.body.revision]).toEqual([409, id, seen.revision + 1]);
    expect(late.body.entry.description).toBe("session one");
    const stale = await request(app).delete(`/hunt-library/${id}?revision=${seen.revision}`);
    expect([stale.status, stale.body.revision]).toEqual([409, seen.revision + 1]);
    expect((await request(app).delete(`/hunt-library/${id}`)).status).toBe(400);
    expect((await library()).map((e: { description: string }) => e.description)).toEqual(["session one"]);
  });

  it("stores the text it scanned: a formatting character cannot hide a host name", async () => {
    const hidden = "seen on ACME-\u200bDC01";
    const shown = await preview({ description: hidden });
    expect(shown.body.description).toBe("seen on ACME-DC01");
    expect(shown.body.marks.map((m: { where: string }) => m.where)).toContain("description");
    const res = await publish({ description: hidden, name: "a\u202eb" });
    expect([res.status, res.body.review.description, res.body.review.name]).toEqual([
      409,
      "seen on ACME-DC01",
      "ab",
    ]);
    expect(await library()).toEqual([]);
  });

  it("checks names and descriptions against a host only the hunt itself names", async () => {
    const saved = await request(app)
      .post("/cases/c1/hunt-query/saved")
      .send({ name: "h", query: 'host.name="WEB-EDGE9"', dataset: "super", parameters: {} });
    huntId = saved.body.id;
    const body = await publishBody({ name: "h" });
    body.picks[0].varName = "web_edge9";
    const named = await request(app).post("/cases/c1/hunt-library/publish").send(body);
    expect([named.status, named.body.error]).toEqual([
      400,
      "$web_edge9 names a client value. Choose another name.",
    ]);
    const typed = await publish({ name: "h", description: "from WEB-EDGE9" });
    expect(typed.status).toBe(409);
  });

  it("imports and exports a library at its largest", async () => {
    const hunts = Array.from({ length: 500 }, (_, i) => ({
      name: `h${i}`,
      description: "é".repeat(2000),
      query: `description="${"q".repeat(5600)}"`,
      dataset: "forensic",
      variables: [],
    }));
    const file = { format: "dfir-companion-hunt-library", version: 1, hunts };
    expect(Buffer.byteLength(JSON.stringify(file))).toBeGreaterThan(4_500_000);
    const imported = await request(app).post("/hunt-library/import").send(file);
    expect([imported.status, imported.body.added.length]).toEqual([200, 500]);
    const exported = await request(app).get("/hunt-library/export");
    const again = await request(app).post("/hunt-library/import").send(exported.body);
    expect([again.status, again.body.skipped.length]).toEqual([200, 500]);
  });

  it("answers 404 for an unknown or malformed id", async () => {
    expect((await request(app).delete("/hunt-library/nope?revision=1")).status).toBe(404);
    expect((await request(app).post("/cases/c2/hunt-library/nope/copy").send({ values: {} })).status).toBe(
      404,
    );
    expect((await preview({ huntId: "00000000-0000-4000-8000-000000000000" })).status).toBe(404);
  });
});
