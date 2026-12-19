import { describe, it, expect } from "vitest";
import { mkdtemp, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { TemplateStore, BUILT_IN_TEMPLATES } from "../../src/analysis/templateStore.js";

// #3868 — POST /templates must refuse wrong-typed fields with 400 and save nothing, instead of
// coercing them to "[object Object]" / "12345" and persisting a garbage template.

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-tpl-body-"));
  const templatesDir = join(root, "templates");
  const app = createApp(new CaseStore(join(root, "cases")), {
    templateStore: new TemplateStore(templatesDir),
  });
  const savedFiles = async (): Promise<string[]> => {
    try {
      return await readdir(templatesDir);
    } catch {
      return [];
    }
  };
  return { app, savedFiles };
}

const BAD_BODIES: Array<[string, unknown]> = [
  ["object name", { name: { a: 1 } }],
  ["number name", { name: 12345 }],
  ["array name", { name: ["x"] }],
  ["blank name", { name: "   " }],
  ["object description", { name: "ok", description: { x: 1 } }],
  ["number id", { name: "ok", id: 42 }],
  ["non-string question", { name: "ok", initialKeyQuestions: ["q", 5] }],
  ["object import", { name: "ok", recommendedImports: [{ a: 1 }] }],
  ["string hunt platforms", { name: "ok", huntPlatforms: "Velociraptor" }],
  ["bogus severity floor", { name: "ok", severityFloor: "bogus" }],
  ["object severity floor", { name: "ok", severityFloor: { a: 1 } }],
  ["next step without action", { name: "ok", initialNextSteps: [{ priority: "High" }] }],
  ["next step not an object", { name: "ok", initialNextSteps: ["do it"] }],
  ["next step number rationale", { name: "ok", initialNextSteps: [{ action: "a", rationale: 3 }] }],
  ["array body", []],
];

describe("POST /templates body validation (#3868)", () => {
  for (const [label, body] of BAD_BODIES) {
    it(`rejects ${label} with 400 and writes nothing`, async () => {
      const { app, savedFiles } = await harness();
      const res = await request(app)
        .post("/templates")
        .send(body as object);
      expect(res.status).toBe(400);
      expect(typeof res.body.error).toBe("string");
      expect(await savedFiles()).toEqual([]);
      const list = await request(app).get("/templates");
      expect(list.body).toHaveLength(BUILT_IN_TEMPLATES.length);
    });
  }

  it("names the offending field in the error", async () => {
    const { app } = await harness();
    const res = await request(app)
      .post("/templates")
      .send({ name: "ok", description: { x: 1 } });
    expect(res.body.error).toMatch(/description/);
  });

  it("rejects a non-JSON string body with 400", async () => {
    const { app, savedFiles } = await harness();
    const res = await request(app).post("/templates").set("Content-Type", "application/json").send('"str"');
    expect(res.status).toBe(400);
    expect(await savedFiles()).toEqual([]);
  });

  it("accepts the dashboard's save-template body and round-trips it unchanged", async () => {
    const { app } = await harness();
    const body = {
      name: "Phishing follow-up",
      description: "From case X",
      initialKeyQuestions: ["Who clicked?", "What ran?"],
      recommendedImports: [],
      huntPlatforms: [],
      severityFloor: null,
    };
    const res = await request(app).post("/templates").send(body);
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject(body);
    const got = await request(app).get(`/templates/${res.body.id}`);
    expect(got.body).toMatchObject(body);
  });

  it("accepts full optional fields with valid types", async () => {
    const { app } = await harness();
    const res = await request(app)
      .post("/templates")
      .send({
        id: "my-tpl",
        name: "Full",
        description: "d",
        recommendedImports: ["thor"],
        initialKeyQuestions: ["q"],
        huntPlatforms: ["Velociraptor"],
        severityFloor: "High",
        initialNextSteps: [{ action: "Collect memory", priority: "High", rationale: "r", pointer: "p" }],
      });
    expect(res.status).toBe(201);
    expect(res.body.id).toBe("my-tpl");
    expect(res.body.severityFloor).toBe("High");
  });
});
