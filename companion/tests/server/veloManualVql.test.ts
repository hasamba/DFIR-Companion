import { describe, expect, it } from "vitest";
import request from "supertest";
import { listCollectorBuildSecrets } from "../../src/analysis/collectorBuildStore.js";
import { makeApp, makeFake, saveBundle } from "../helpers/veloCollectorHarness.js";
import { stubServerClients } from "../helpers/serverClientsStub.js";

// Copy as VQL: a bundle's hunt or offline collector as a notebook program, for a companion that
// cannot reach the Velociraptor server. Every test runs with NO Velociraptor in the case's set.

const noVelo = () => makeApp(makeFake(), { serverClients: stubServerClients({}) });
const url = (id: string, rest = "manual-vql") => `/cases/c1/velociraptor/bundles/${id}/${rest}`;

describe("Copy as VQL — hunt", () => {
  it("answers the program, steps and notes without any Velociraptor server", async () => {
    const { app, activityLogStore } = await noVelo();
    const id = await saveBundle(app, "auto");
    const res = await request(app)
      .post(url(id))
      .send({ kind: "hunt", expirySeconds: 86_400, includeLabels: "triage, x-y" });
    expect(res.status).toBe(200);
    expect(res.body.vql).toContain("hunt(description='DFIR Companion: Win triage', artifacts=known.name");
    expect(res.body.vql).toContain("expires=now() + 86400");
    expect(res.body.vql).toContain("include_labels=['triage', 'x-y']");
    expect(res.body.steps.join(" ")).toMatch(/Notebooks/);
    expect(res.body.notes.join(" ")).toMatch(/Hunt filters are not applied/);
    expect(res.body.notes.join(" ")).toMatch(/targets the labels and names no OS/);
    expect(JSON.stringify(await activityLogStore.load("c1"))).toContain("copy-bundle-vql");
  });

  // #3791: a label the hunt cannot carry is refused, not rewritten to another label or dropped.
  it("refuses a label the safe charset would change, recording nothing", async () => {
    const { app, activityLogStore } = await noVelo();
    const id = await saveBundle(app, "auto");
    const res = await request(app).post(url(id)).send({ kind: "hunt", includeLabels: "triage, x'y" });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/include label "x'y" cannot be used in a hunt/);
    expect(JSON.stringify(await activityLogStore.load("c1"))).not.toContain("copy-bundle-vql");
  });

  // #3892: a non-text label is a 400 naming its position, never "[object Object]".
  it("refuses a non-text label entry or a non-list label field", async () => {
    const { app } = await noVelo();
    const id = await saveBundle(app, "auto");
    const res = await request(app)
      .post(url(id))
      .send({ kind: "hunt", includeLabels: [{ a: 1 }] });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/include label 1 must be text, got an object/);
    expect(res.body.error).not.toContain("[object Object]");
    const obj = await request(app)
      .post(url(id))
      .send({ kind: "hunt", excludeLabels: { a: 1 } });
    expect(obj.status).toBe(400);
    expect(obj.body.error).toMatch(/excludeLabels must be a list/);
  });

  it("warns that a super-timeline-only bundle's hunt export goes to the forensic timeline", async () => {
    const { app } = await noVelo();
    const made = await request(app)
      .post("/bundles")
      .send({ name: "Super", os: "windows", artifacts: ["Windows.System.Pslist"], superTimelineOnly: true });
    const res = await request(app).post(url(made.body.id)).send({ kind: "hunt" });
    expect(res.status).toBe(200);
    expect(res.body.notes[0]).toMatch(/super-timeline only.*forensic timeline/);
  });

  it("applies a time window only through date parameters saved on the bundle, and says so", async () => {
    const { app } = await noVelo();
    const id = await saveBundle(app, "auto");
    const res = await request(app)
      .post(url(id))
      .send({ kind: "hunt", timeScope: { preset: "7d" } });
    expect(res.status).toBe(200);
    expect(res.body.notes.join(" ")).toMatch(/Time window not applied/);
    const bad = await request(app)
      .post(url(id))
      .send({ kind: "hunt", timeScope: { preset: "nope" } });
    expect(bad.status).toBe(400);
  });

  it("refuses an unknown kind, an unknown bundle and an unknown case", async () => {
    const { app } = await noVelo();
    const id = await saveBundle(app, "auto");
    expect((await request(app).post(url(id)).send({ kind: "x" })).status).toBe(400);
    expect((await request(app).post(url("nope")).send({ kind: "hunt" })).status).toBe(404);
    const other = await request(app)
      .post(`/cases/zz-none/velociraptor/bundles/${id}/manual-vql`)
      .send({ kind: "hunt" });
    expect(other.status).toBe(404);
  });
});

describe("Copy as VQL — offline collector", () => {
  it("records a manual build whose random password the zip import uses, shown once", async () => {
    const { app } = await noVelo();
    const id = await saveBundle(app, "auto");
    const opts = await request(app).get(url(id, "manual-vql-options"));
    expect(opts.status).toBe(200);
    expect(opts.body.arches.map((a: { arch: string }) => a.arch)).toEqual(["amd64", "arm64"]);

    const res = await request(app).post(url(id)).send({ kind: "collector", arch: "amd64" });
    expect(res.status).toBe(200);
    const pw = res.body.password as string;
    expect(pw).toHaveLength(24);
    expect(res.body.vql).toContain("collect_client(client_id='server'");
    const b64 = /base64decode\(string='([^']+)'\)/.exec(res.body.vql)?.[1] ?? "";
    const env = JSON.parse(Buffer.from(b64, "base64").toString("utf8"));
    expect(env.OS).toBe("Windows");
    expect(env.opt_filename_template).toMatch(
      new RegExp(`-c${res.body.buildId.replace(/-/g, "").slice(0, 8)}$`),
    );
    expect(res.body.notes.join(" ")).toMatch(/base64-encoded, not encrypted/);

    const listed = (await request(app).get("/cases/c1/velociraptor/collector-builds")).body;
    expect(listed[0]).toMatchObject({ buildId: res.body.buildId, state: "ready", manual: true });
    expect(JSON.stringify(listed)).not.toContain(pw);
    const secrets = await listCollectorBuildSecrets("c1");
    expect(secrets).toEqual([
      expect.objectContaining({ buildId: res.body.buildId, password: pw, superTimelineOnly: false }),
    ]);
    // nothing to download: the companion never had the file
    const dl = await request(app).get(`/cases/c1/velociraptor/collector-builds/${res.body.buildId}/download`);
    expect(dl.status).not.toBe(200);
  });

  it("builds Generic when asked, and always for macOS", async () => {
    const { app } = await noVelo();
    const win = await saveBundle(app, "none");
    const g = await request(app).post(url(win)).send({ kind: "collector", arch: "amd64", generic: true });
    expect(g.status).toBe(200);
    expect(g.body.password).toBeUndefined();
    expect(g.body.steps.join(" ")).toMatch(/Generic collector/);
    const mac = await saveBundle(app, "none", "macos");
    const m = await request(app).post(url(mac)).send({ kind: "collector", arch: "arm64" });
    const b64 = /base64decode\(string='([^']+)'\)/.exec(m.body.vql)?.[1] ?? "";
    expect(JSON.parse(Buffer.from(b64, "base64").toString("utf8")).OS).toBe("Generic");
  });

  it("refuses a bad CPU type and a missing own password, recording nothing", async () => {
    const { app } = await noVelo();
    const id = await saveBundle(app, "analyst");
    expect((await request(app).post(url(id)).send({ kind: "collector", arch: "mips" })).status).toBe(400);
    expect((await request(app).post(url(id)).send({ kind: "collector", arch: "amd64" })).status).toBe(400);
    expect((await request(app).get("/cases/c1/velociraptor/collector-builds")).body).toEqual([]);
  });
});
