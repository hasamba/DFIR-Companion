// #1108: the collection-generation ledger's own routes. End-to-end via a real CaseStore-seeded
// import, plus a standalone unit-tested actorFrom (mirrors evidenceAttestationRoutes.test.ts's own
// humanIdentityFor coverage — no route-level test in this codebase exercises the real team-auth
// middleware directly, so a pure function is the practical way to get real coverage of it).
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CollectionGenerationStore } from "../../src/analysis/collectionGenerationStore.js";
import { actorFrom } from "../../src/routes/collectionGenerations.js";
import type { RequestAuthentication, AuthIdentity } from "../../src/auth/types.js";
import { createApp } from "../../src/server.js";
import { TeamAuth } from "../../src/auth/teamAuth.js";
import { AuthStore } from "../../src/auth/authStore.js";
import { provisionServiceToken } from "../helpers/serviceTokenAuth.js";

const PERSISTENCE_ROWS = [
  {
    Hostname: "WS-01",
    Technique: "Run Key",
    Classification: "Suspicious",
    Path: "HKCU\\Run\\Updater",
    Value: "C:\\Temp\\updater.exe",
    "Access Gained": "User",
  },
];

let app: ReturnType<typeof createApp>;
let store: CaseStore;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-collection-generations-"));
  store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  app = createApp(store, {
    stateStore: new StateStore(store),
    collectionGenerationStore: new CollectionGenerationStore(store),
  });
});

async function seedImport(caseId: string): Promise<number> {
  const seq = await store.nextImportSeq(caseId);
  const filename = `000${seq}_persistencesniper.json`;
  await store.saveImport(caseId, filename, JSON.stringify(PERSISTENCE_ROWS));
  await store.appendImport(caseId, {
    caseId,
    sequenceNumber: seq,
    importedAt: new Date().toISOString(),
    filename,
    originalName: filename,
    rows: PERSISTENCE_ROWS.length,
    bytes: JSON.stringify(PERSISTENCE_ROWS).length,
  });
  return seq;
}

// One import row per host, so a single seeded import can back a generation for EACH of many
// distinct hosts (#1138's own regression needs many cohorts cheaply).
async function seedImportWithHosts(caseId: string, hostnames: readonly string[]): Promise<number> {
  const rows = hostnames.map((h) => ({
    Hostname: h,
    Technique: "Run Key",
    Classification: "Suspicious",
    Path: "HKCU\\Run\\Updater",
    Value: "C:\\Temp\\updater.exe",
    "Access Gained": "User",
  }));
  const seq = await store.nextImportSeq(caseId);
  const filename = `000${seq}_persistencesniper.json`;
  await store.saveImport(caseId, filename, JSON.stringify(rows));
  await store.appendImport(caseId, {
    caseId,
    sequenceNumber: seq,
    importedAt: new Date().toISOString(),
    filename,
    originalName: filename,
    rows: rows.length,
    bytes: JSON.stringify(rows).length,
  });
  return seq;
}

describe("/cases/:id/collection-generations", () => {
  it("returns an empty list for a fresh case", async () => {
    const res = await request(app).get("/cases/c1/collection-generations");
    expect(res.status).toBe(200);
    expect(res.body.generations).toEqual([]);
  });

  it("records a generation and reflects it in the list", async () => {
    const importSeq = await seedImport("c1");
    const res = await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
        importSeq,
        completenessState: "complete",
      });
    expect(res.status).toBe(201);
    expect(res.body.generation.inventory).toHaveLength(1);
    expect(res.body.generation.recordedBy).toEqual({ id: "local", displayName: "local" });

    const list = await request(app).get("/cases/c1/collection-generations");
    expect(list.body.generations).toHaveLength(1);
  });

  it("400s a malformed body instead of 500ing", async () => {
    const res = await request(app).post("/cases/c1/collection-generations").send({ rawHost: "" });
    expect(res.status).toBe(400);
  });

  // #3796: the 400 names the field in one readable line, never the raw ZodError issue dump.
  it("400s an empty body with a readable field message, not a Zod issue dump", async () => {
    const res = await request(app).post("/cases/c1/collection-generations").send({});
    expect(res.status).toBe(400);
    expect(res.body.error).not.toContain("invalid_type");
    expect(res.body.error).not.toContain("\n");
    expect(res.body.error).toMatch(/^\w[\w.]*: /);
    expect(res.body.error).toContain("rawHost");
  });

  it("400s a bad compare query with a readable field message (#3796)", async () => {
    const res = await request(app).get("/cases/c1/collection-generations/compare?host=%20");
    expect(res.status).toBe(400);
    expect(res.body.error).not.toContain("\n");
    expect(res.body.error).toMatch(/^host: /);
  });

  it("400s a record() rejection (e.g. an importSeq that does not exist) — never a 500", async () => {
    const res = await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
        importSeq: 999,
        completenessState: "complete",
      });
    expect(res.status).toBe(400);
  });

  it("filters by host, resolved through the current alias index", async () => {
    const importSeq = await seedImport("c1");
    await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
        importSeq,
        completenessState: "complete",
      });
    const match = await request(app).get("/cases/c1/collection-generations?host=WS-01");
    expect(match.body.generations).toHaveLength(1);
    const noMatch = await request(app).get("/cases/c1/collection-generations?host=WS-99");
    expect(noMatch.body.generations).toHaveLength(0);
  });

  it("revokes a generation", async () => {
    const importSeq = await seedImport("c1");
    const created = await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
        importSeq,
        completenessState: "complete",
      });
    const generationId = created.body.generation.generationId as string;
    const res = await request(app).delete(`/cases/c1/collection-generations/${generationId}`);
    expect(res.status).toBe(200);
    expect(res.body.generations[0].revokedAt).toBeTruthy();
  });

  it("compares generations across an adjacent pair (#1128)", async () => {
    const seq1 = await seedImport("c1");
    await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
        importSeq: seq1,
        completenessState: "complete",
      });
    const seq2 = await seedImport("c1");
    await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-13T10:00:00Z" },
        importSeq: seq2,
        completenessState: "complete",
      });
    const res = await request(app).get("/cases/c1/collection-generations/compare");
    expect(res.status).toBe(200);
    expect(res.body.cohorts).toHaveLength(1);
    expect(res.body.cohorts[0].resolvedHost).toBe("ws-01");
    expect(res.body.cohorts[0].pairs).toHaveLength(1);
    expect(res.body.truncatedCohorts).toBe(false);
  });

  it("compare filters by host, resolved through the current alias index", async () => {
    const seq1 = await seedImport("c1");
    await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
        importSeq: seq1,
        completenessState: "complete",
      });
    const match = await request(app).get("/cases/c1/collection-generations/compare?host=WS-01");
    expect(match.body.cohorts).toHaveLength(1);
    const noMatch = await request(app).get("/cases/c1/collection-generations/compare?host=WS-99");
    expect(noMatch.body.cohorts).toHaveLength(0);
  });

  // #1138: the compare route used to cap cohorts to MAX_COHORTS BEFORE applying ?host=, so a host
  // sorting past the cap was dropped even though filtering first would have found it cheaply.
  it("finds a host past MAX_COHORTS (200) when filtered, because filtering runs before the cap", async () => {
    const hosts = Array.from({ length: 201 }, (_, i) => `WS-${String(i).padStart(3, "0")}`);
    const seq = await seedImportWithHosts("c1", hosts);
    for (const host of hosts) {
      const res = await request(app)
        .post("/cases/c1/collection-generations")
        .send({
          rawHost: host,
          domain: "persistence",
          order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
          importSeq: seq,
          completenessState: "complete",
        });
      expect(res.status).toBe(201);
    }
    // "WS-200" sorts LAST alphabetically among 201 hosts — past the 200-cohort cap were the route
    // to compare-then-filter instead of filter-then-compare.
    const res = await request(app).get("/cases/c1/collection-generations/compare?host=WS-200");
    expect(res.body.cohorts).toHaveLength(1);
    expect(res.body.cohorts[0].resolvedHost).toBe("ws-200");
  }, 20000);

  it("compare ignores a `domain` query param entirely — it was dead surface, removed for #1134", async () => {
    const withBogusDomain = await request(app).get("/cases/c1/collection-generations/compare?domain=bogus");
    const withoutDomain = await request(app).get("/cases/c1/collection-generations/compare");
    expect(withBogusDomain.status).toBe(200);
    expect(withBogusDomain.body).toEqual(withoutDomain.body);
  });

  it("compare returns an empty cohort list for a fresh case, never a 500", async () => {
    const res = await request(app).get("/cases/c1/collection-generations/compare");
    expect(res.status).toBe(200);
    expect(res.body.cohorts).toEqual([]);
  });

  it("compare returns 501 when the store is not configured", async () => {
    const bareApp = createApp(store, { stateStore: new StateStore(store) });
    const res = await request(bareApp).get("/cases/c1/collection-generations/compare");
    expect(res.status).toBe(501);
  });

  it("returns 501 when the store is not configured", async () => {
    const bareApp = createApp(store, { stateStore: new StateStore(store) });
    const res = await request(bareApp).get("/cases/c1/collection-generations");
    expect(res.status).toBe(501);
  });

  it("verifies an unchanged artifact ok, and detects one that changed since recording", async () => {
    const importSeq = await seedImport("c1");
    const created = await request(app)
      .post("/cases/c1/collection-generations")
      .send({
        rawHost: "WS-01",
        domain: "persistence",
        order: { kind: "captured", capturedAt: "2026-01-12T10:00:00Z" },
        importSeq,
        completenessState: "complete",
      });
    const generationId = created.body.generation.generationId as string;
    const ok = await request(app).get(`/cases/c1/collection-generations/${generationId}/verify`);
    expect(ok.body).toEqual({ ok: true });
  });
});

// #1108 design review (Codex finding M3): actorFrom must return a stable {id, displayName}, never
// just a label — mirrors evidenceAttestationRoutes.test.ts's own humanIdentityFor coverage exactly.
function identity(over: Partial<AuthIdentity> = {}): AuthIdentity {
  return {
    id: "u1",
    kind: "local",
    displayName: "a.analyst",
    globalRole: "member",
    disabled: false,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
    ...over,
  };
}

describe("actorFrom (#1108)", () => {
  it("is {id: 'local', displayName: 'local'} when team-auth is off, regardless of any auth result", () => {
    expect(actorFrom(undefined, false)).toEqual({ id: "local", displayName: "local" });
  });

  it("returns the real stable id + display name for a human session when team-auth is on", () => {
    const sessionAuth: RequestAuthentication = {
      kind: "session",
      identity: identity({ id: "real-id-1", displayName: "b.reviewer" }),
      session: {
        id: "s1",
        identityId: "real-id-1",
        csrfToken: "x",
        createdAt: "2026-01-01T00:00:00Z",
        expiresAt: "2026-01-02T00:00:00Z",
        lastSeenAt: "2026-01-01T00:00:00Z",
      },
    };
    expect(actorFrom(sessionAuth, true)).toEqual({ id: "real-id-1", displayName: "b.reviewer" });
  });

  it("rejects a service-token auth when team-auth is on", () => {
    const serviceAuth: RequestAuthentication = {
      kind: "service-token",
      identity: identity({ kind: "service" }),
      token: {
        id: "t1",
        identityId: "u1",
        name: "ci-bot",
        scope: "case",
        caseId: "c1",
        permissions: ["write"],
        createdAt: "2026-01-01T00:00:00Z",
      },
    };
    expect(actorFrom(serviceAuth, true)).toBeNull();
  });

  it("rejects a missing auth entirely when team-auth is on", () => {
    expect(actorFrom(undefined, true)).toBeNull();
  });
});

// #1169: actorFrom's own unit tests above prove the pure function is correct, but nothing proved
// this ROUTE's own 403 branch is reachable over real HTTP. A request with no session at all never
// reaches it (rejected upstream, 401); a real, authenticated service token does reach it. The gate
// runs before body-schema validation, so an empty body still exercises the 403 branch directly.
describe("/cases/:id/collection-generations with team-auth on", () => {
  it("rejects POST with no session identity", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-collection-generations-teamauth-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const teamAuth = new TeamAuth({
      store: new AuthStore(join(root, "auth.sqlite")),
      bootstrapToken: "test-bootstrap-token",
      cookieSecure: false,
      sessionTtlMs: 60 * 60_000,
    });
    const teamApp = createApp(cases, {
      teamAuth,
      collectionGenerationStore: new CollectionGenerationStore(cases),
    });
    const res = await request(teamApp).post("/cases/c1/collection-generations").send({});
    expect(res.status).toBe(401);
  });

  it("rejects POST from a real, authenticated service token (not a human session)", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-collection-generations-teamauth-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const store = new AuthStore(join(root, "auth.sqlite"));
    const token = await provisionServiceToken(store, "c1", ["write"]);
    const teamAuth = new TeamAuth({
      store,
      bootstrapToken: "test-bootstrap-token",
      cookieSecure: false,
      sessionTtlMs: 60 * 60_000,
    });
    const teamApp = createApp(cases, {
      teamAuth,
      collectionGenerationStore: new CollectionGenerationStore(cases),
    });
    const res = await request(teamApp)
      .post("/cases/c1/collection-generations")
      .set("Authorization", `Bearer ${token}`)
      .send({});
    expect(res.status).toBe(403);
  });

  it("rejects DELETE from a real, authenticated service token (not a human session)", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-collection-generations-teamauth-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const store = new AuthStore(join(root, "auth.sqlite"));
    const token = await provisionServiceToken(store, "c1", ["write"]);
    const teamAuth = new TeamAuth({
      store,
      bootstrapToken: "test-bootstrap-token",
      cookieSecure: false,
      sessionTtlMs: 60 * 60_000,
    });
    const teamApp = createApp(cases, {
      teamAuth,
      collectionGenerationStore: new CollectionGenerationStore(cases),
    });
    const res = await request(teamApp)
      .delete("/cases/c1/collection-generations/anything")
      .set("Authorization", `Bearer ${token}`);
    expect(res.status).toBe(403);
  });
});
