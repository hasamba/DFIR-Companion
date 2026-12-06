import { describe, it, expect, beforeEach, afterEach } from "vitest";
import request from "supertest";
import { collectorJobTiming } from "../../src/routes/veloCollectorJob.js";
import { VeloQueryTimeoutError } from "../../src/integrations/velociraptor/velociraptorApi.js";
import { makeApp, makeFake, saveBundle } from "../helpers/veloCollectorHarness.js";

// #3376: Create collector with the Velociraptor server down. The options answer says so plainly and
// offers no CPU type; Build fails fast after ONE server call and leaves no build record.

const REFUSED =
  'velociraptor: error: query: rpc error: code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 127.0.0.1:8001: connect: connection refused"';
const DEFINITION = "names='Server.Utils.CreateCollector'";

const saved = { ...collectorJobTiming };
beforeEach(() => {
  collectorJobTiming.pollMs = 5;
});
afterEach(() => {
  Object.assign(collectorJobTiming, saved);
});

describe("collector options with the server down (#3376)", () => {
  it("a refused connection is blocked as unreachable, with no CPU types and no raw address", async () => {
    const fake = makeFake();
    fake.throwOn = () => REFUSED;
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const res = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(res.status).toBe(200);
    expect(res.body.arches).toEqual([]);
    expect(res.body.serverUnreachable).toBe(true);
    expect(res.body.blocked).toBe("The Velociraptor server could not be reached (connection refused)");
    expect(JSON.stringify(res.body)).not.toContain("127.0.0.1");
  });

  it("a query that runs past the deadline says how long it waited, in seconds", async () => {
    const fake = makeFake();
    fake.throwOn = () => new VeloQueryTimeoutError(45000);
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const res = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(res.body.blocked).toBe("The Velociraptor server could not be reached (no answer within 45 s)");
    expect(res.body.arches).toEqual([]);
  });

  it("a reachable server without CreateCollector gets its own reason, not 'unreachable'", async () => {
    const fake = makeFake();
    fake.noDefinition = true;
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const res = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(res.body.blocked).toMatch(/has no Server\.Utils\.CreateCollector artifact/);
    expect(res.body.serverUnreachable).toBeUndefined();
    expect(res.body.arches).toEqual([]);
  });

  it("a server whose CreateCollector lacks a required parameter is blocked naming it", async () => {
    const fake = makeFake({ dropParam: "opt_timeout" });
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const res = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(res.body.blocked).toMatch(/"opt_timeout"/);
    expect(res.body.arches).toEqual([]);
  });

  it("an unexpected read error is blocked with its message, never a fallback CPU list", async () => {
    const fake = makeFake();
    fake.throwOn = (p) => (p.includes(DEFINITION) ? "permission denied: COLLECT_SERVER" : undefined);
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const res = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(res.body.arches).toEqual([]);
    expect(res.body.blocked).toMatch(/permission denied/);
    expect(res.body.serverUnreachable).toBeUndefined();
  });
});

describe("Build with the server down (#3376)", () => {
  it("an outage at Build start fails after exactly one server call and leaves no build record", async () => {
    const fake = makeFake();
    const { app, activityLogStore } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    fake.throwOn = () => REFUSED;
    const res = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(res.status).toBe(502);
    expect(res.body.error).toBe("The Velociraptor server could not be reached (connection refused)");
    expect(fake.calls).toHaveLength(1);
    expect(fake.calls[0].program).toContain(DEFINITION);
    fake.throwOn = undefined;
    expect((await request(app).get("/cases/c1/velociraptor/collector-builds")).body).toEqual([]);
    expect(JSON.stringify(await activityLogStore.load("c1"))).not.toContain("collector");
  });

  it("an outage after the definition read stops the pre-flight: no launch, no record", async () => {
    const fake = makeFake();
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    fake.throwOn = (p) => (p.includes(DEFINITION) ? undefined : REFUSED);
    const res = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(res.status).toBe(502);
    expect(res.body.error).toBe("The Velociraptor server could not be reached (connection refused)");
    expect(fake.calls.some((c) => c.program.includes("collect_client("))).toBe(false);
    fake.throwOn = undefined;
    expect((await request(app).get("/cases/c1/velociraptor/collector-builds")).body).toEqual([]);
  });

  it("a healthy build reads the CreateCollector definition once, before the pre-flight", async () => {
    const fake = makeFake();
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "none");
    const res = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(res.status).toBe(202);
    const defReads = fake.calls.filter((c) => c.program.includes(DEFINITION));
    expect(defReads).toHaveLength(1);
    expect(fake.calls[0].program).toContain(DEFINITION);
  });
});

describe("macOS collector options follow the build's Generic OS (#3377 review)", () => {
  it("offers both macOS CPU types when the server accepts Generic, even without MacOS/MacOSArm", async () => {
    const fake = makeFake();
    fake.osChoices = ["Windows", "Linux", "Generic"];
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "none", "macos");
    const res = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(res.body.blocked).toBeUndefined();
    expect(res.body.arches.map((a: { arch: string }) => a.arch)).toEqual(["arm64", "amd64"]);
  });

  it("a server whose CreateCollector lacks Generic blocks macOS with a specific reason", async () => {
    const fake = makeFake();
    fake.osChoices = ["Windows", "WindowsArm64", "Linux", "MacOS", "MacOSArm"];
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "none", "macos");
    const res = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(res.body.arches).toEqual([]);
    expect(res.body.blocked).toMatch(/Generic collector.*macOS/);
  });
});
