import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { AuthStore } from "../../src/auth/authStore.js";
import { TeamAuth } from "../../src/auth/teamAuth.js";
import { resetLimiters } from "../../src/http/rateLimiter.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

/**
 * #3779 — a caller with no role on a case must not learn whether a guessed case id exists.
 * The auth role/token routes answer an unauthenticated caller 401 for every id; New Case and the
 * whole-case imports refuse a taken id with one neutral message for a caller who cannot see it.
 */

const BOOTSTRAP_TOKEN = "test-bootstrap-token-with-enough-entropy";
const PASSWORD = "a different sufficiently long password";

interface Session {
  agent: ReturnType<typeof request.agent>;
  csrf: string;
  identityId: string;
}

describe("case-id existence oracle (#3779)", () => {
  let app: ReturnType<typeof createApp>;
  let stateStore: StateStore;
  let admin: Session;
  let eve: Session;

  async function sessionOf(agent: ReturnType<typeof request.agent>): Promise<Session> {
    const me = await agent.get("/auth/me");
    expect(me.status).toBe(200);
    return { agent, csrf: me.body.csrfToken as string, identityId: me.body.identity.id as string };
  }

  async function createCase(who: Session, caseId: string): Promise<request.Response> {
    return who.agent.post("/cases").set("X-DFIR-CSRF", who.csrf).send({ caseId, name: caseId });
  }

  beforeEach(async () => {
    resetLimiters();
    const root = await mkdtemp(join(tmpdir(), "dfir-case-id-oracle-"));
    const cases = new CaseStore(join(root, "cases"));
    stateStore = new StateStore(cases);
    const auth = new TeamAuth({
      store: new AuthStore(join(root, "auth.sqlite")),
      bootstrapToken: BOOTSTRAP_TOKEN,
      cookieSecure: false,
      sessionTtlMs: 60 * 60_000,
    });
    app = createApp(cases, { teamAuth: auth, stateStore });
    const adminAgent = request.agent(app);
    const boot = await adminAgent.post("/auth/bootstrap").send({
      bootstrapToken: BOOTSTRAP_TOKEN,
      username: "admin",
      password: "correct horse battery staple",
      displayName: "Primary Admin",
    });
    expect(boot.status).toBe(201);
    admin = await sessionOf(adminAgent);
    const created = await admin.agent
      .post("/auth/users")
      .set("X-DFIR-CSRF", admin.csrf)
      .send({ username: "eve", password: PASSWORD, displayName: "EVE" });
    expect(created.status).toBe(201);
    const eveAgent = request.agent(app);
    expect(
      (await eveAgent.post("/auth/local/login").send({ username: "eve", password: PASSWORD })).status,
    ).toBe(200);
    eve = await sessionOf(eveAgent);
    expect((await createCase(admin, "case-a")).status).toBe(201);
  });

  describe("auth role and service-token routes", () => {
    const probes: [string, (id: string) => request.Test][] = [
      ["GET roles", (id) => request(app).get(`/auth/cases/${id}/roles`)],
      ["PUT role", (id) => request(app).put(`/auth/cases/${id}/roles/someone`).send({ role: "reader" })],
      ["DELETE role", (id) => request(app).delete(`/auth/cases/${id}/roles/someone`)],
      [
        "POST case token",
        (id) =>
          request(app)
            .post("/auth/service-tokens")
            .send({ name: "t", scope: "case", caseId: id, permissions: ["read"] }),
      ],
    ];

    it.each(probes)(
      "%s answers an unauthenticated caller 401 for a live and a missing id",
      async (_n, send) => {
        const live = await send("case-a");
        const missing = await send("case-zz");
        expect(live.status).toBe(401);
        expect(missing.status).toBe(401);
        expect(missing.body).toEqual(live.body);
      },
    );

    it("a signed-in caller with no role gets the identical 404 for a live and a missing id", async () => {
      const live = await eve.agent.get("/auth/cases/case-a/roles");
      const missing = await eve.agent.get("/auth/cases/case-zz/roles");
      expect(live.status).toBe(404);
      expect(missing.status).toBe(404);
      expect(missing.body).toEqual(live.body);
    });

    it("a global administrator still gets 404 for a missing id and the roles for a live one", async () => {
      expect((await admin.agent.get("/auth/cases/case-zz/roles")).status).toBe(404);
      expect((await admin.agent.get("/auth/cases/case-a/roles")).status).toBe(200);
    });
  });

  describe("New Case", () => {
    const normalise = (body: { error: string }) => body.error.replace(/INC-\d{4}-\d+/g, "<next>");

    it("refuses a hidden live id and a retired id with one neutral message", async () => {
      const hidden = await createCase(eve, "case-a");
      expect(hidden.status).toBe(409);
      expect(hidden.body.error).not.toMatch(/exist|earlier|used|deleted|stopping/i);

      expect((await createCase(admin, "case-b")).status).toBe(201);
      const closed = await admin.agent
        .patch("/cases/case-b/status")
        .set("X-DFIR-CSRF", admin.csrf)
        .send({ status: "closed" });
      expect(closed.status).toBe(200);
      const del = await admin.agent
        .post("/cases/case-b/delete")
        .set("X-DFIR-CSRF", admin.csrf)
        .send({ archiveFirst: "none" });
      expect(del.body).toMatchObject({ deleted: true });

      const retired = await createCase(eve, "case-b");
      expect(retired.status).toBe(409);
      expect(normalise(retired.body).replace("case-b", "<id>")).toBe(
        normalise(hidden.body).replace("case-a", "<id>"),
      );
    });

    it("still tells a caller who can see the case that it already exists", async () => {
      const res = await createCase(admin, "case-a");
      expect(res.status).toBe(409);
      expect(res.body.error).toMatch(/already exists/);
    });

    it("a free id is still created", async () => {
      expect((await createCase(eve, "case-free")).status).toBe(201);
    });
  });

  describe("whole-case ZIP import", () => {
    it("refuses a hidden target id neutrally and echoes the requested id", async () => {
      expect((await createCase(admin, "SRC")).status).toBe(201);
      await stateStore.save(emptyState("SRC"));
      await admin.agent.patch("/cases/SRC/status").set("X-DFIR-CSRF", admin.csrf).send({ status: "closed" });
      const archived = await admin.agent.post("/cases/SRC/archive").set("X-DFIR-CSRF", admin.csrf).send({});
      expect(archived.status).toBe(200);
      const zip = (await readFile(archived.body.archivePath as string)).toString("base64");

      const refused = await eve.agent
        .post("/cases/import/zip")
        .set("X-DFIR-CSRF", eve.csrf)
        .send({ data: zip, targetCaseId: "case-a" });
      expect(refused.status).toBe(409);
      expect(refused.body.caseId).toBe("case-a");
      expect(refused.body.error).not.toMatch(/exist|earlier|used|deleted|stopping/i);

      const own = await admin.agent
        .post("/cases/import/zip")
        .set("X-DFIR-CSRF", admin.csrf)
        .send({ data: zip, targetCaseId: "case-a" });
      expect(own.status).toBe(409);
      expect(own.body.error).toMatch(/already exists/);
    });
  });
});
