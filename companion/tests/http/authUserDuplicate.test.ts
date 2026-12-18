import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { AuthStore, AuthUsernameTakenError } from "../../src/auth/authStore.js";
import { TeamAuth } from "../../src/auth/teamAuth.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const BOOTSTRAP_TOKEN = "test-bootstrap-token-with-enough-entropy";
const PASSWORD = "a different sufficiently long password";

// #3850: creating a user whose name is already taken (any letter case) answered 400 with raw
// SQLite text that named the table and column. It now answers 409 with a plain message.
describe("POST /auth/users with a taken username (#3850)", () => {
  let authStore: AuthStore;
  let app: ReturnType<typeof createApp>;

  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-auth-dup-"));
    authStore = new AuthStore(join(root, "auth.sqlite"));
    const auth = new TeamAuth({
      store: authStore,
      bootstrapToken: BOOTSTRAP_TOKEN,
      cookieSecure: false,
      sessionTtlMs: 60 * 60_000,
    });
    app = createApp(new CaseStore(join(root, "cases")), { teamAuth: auth });
  });

  async function adminAgent(): Promise<{ agent: ReturnType<typeof request.agent>; csrf: string }> {
    const agent = request.agent(app);
    const res = await agent.post("/auth/bootstrap").send({
      bootstrapToken: BOOTSTRAP_TOKEN,
      username: "admin",
      password: "correct horse battery staple",
      displayName: "Primary Admin",
    });
    expect(res.status).toBe(201);
    const me = await agent.get("/auth/me");
    return { agent, csrf: me.body.csrfToken as string };
  }

  it("answers 409 with a plain message for an exact or case-variant duplicate", async () => {
    const { agent, csrf } = await adminAgent();
    const create = (username: string) =>
      agent
        .post("/auth/users")
        .set("X-DFIR-CSRF", csrf)
        .send({ username, password: PASSWORD, displayName: "Eve" });

    expect((await create("eve")).status).toBe(201);
    for (const username of ["eve", "EVE"]) {
      const dup = await create(username);
      expect(dup.status).toBe(409);
      expect(dup.body.error).toBe("that username is already taken");
      expect(JSON.stringify(dup.body)).not.toMatch(/UNIQUE|auth_identities|username_key/);
    }

    const users = await agent.get("/auth/users");
    const eves = (users.body as Array<{ username?: string }>).filter(
      (identity) => identity.username?.toLowerCase() === "eve",
    );
    expect(eves).toHaveLength(1);
  });

  it("rejects a duplicate at the store with a typed error", async () => {
    const admin = await authStore.bootstrapLocalAdministrator({
      username: "admin",
      password: "correct horse battery staple",
      displayName: "Primary Admin",
    });
    await authStore.createLocalIdentity({ username: "eve", password: PASSWORD, displayName: "Eve" }, admin);
    await expect(
      authStore.createLocalIdentity({ username: "Eve", password: PASSWORD, displayName: "Eve" }, admin),
    ).rejects.toBeInstanceOf(AuthUsernameTakenError);
  });
});
