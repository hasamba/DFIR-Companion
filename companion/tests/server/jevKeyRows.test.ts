import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createApp } from "../../src/server.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";
import { printedKey, rowsOf, stateWith } from "../helpers/keyRowFixtures.js";

// #4277: the missed-evidence review reads raw rows, so it hands them to the masker.

const JEV_ENV = [
  "DFIR_JEV_ENABLED",
  "DFIR_JEV_KEY",
  "DFIR_JEV_PROVIDER",
  "DFIR_JEV_BASE_URL",
  "DFIR_JEV_MODEL",
] as const;

describe("key lines in the Jev review", () => {
  const saved: Record<string, string | undefined> = {};
  let jev: ReturnType<typeof createServer>;
  let bodies: string[] = [];

  beforeEach(async () => {
    for (const k of JEV_ENV) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
    bodies = [];
    jev = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        bodies.push(body);
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: "stop here" } }));
      });
    });
    await new Promise<void>((resolve) => jev.listen(0, "127.0.0.1", resolve));
    process.env.DFIR_JEV_ENABLED = "1";
    process.env.DFIR_JEV_KEY = "jev-test-credential-NOTAREALKEY";
    process.env.DFIR_JEV_BASE_URL = `http://127.0.0.1:${(jev.address() as AddressInfo).port}/decisions`;
  });

  afterEach(async () => {
    for (const k of JEV_ENV) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    await new Promise<void>((resolve) => jev.close(() => resolve()));
  });

  it("sends no key line of a raw row", async () => {
    const key = printedKey();
    const [begin, ...body] = rowsOf(key.lines, "k", 0, { severity: "Info" });
    const root = await mkdtemp(join(tmpdir(), "dfir-jev-key-rows-"));
    const cases = new CaseStore(root);
    const stateStore = new StateStore(cases);
    const superTimelineStore = new SuperTimelineStore(cases);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    await enableCaseAi(cases, "c1");
    await stateStore.save(stateWith([begin]));
    await superTimelineStore.append("c1", body);
    const app = createApp(cases, { stateStore, superTimelineStore });

    const preview = await request(app)
      .post("/cases/c1/ai-preview")
      .send({ action: "jev-review", params: {} });
    expect(preview.body.outcome, JSON.stringify(preview.body)).toBe("captured");
    expect(preview.body.call.maskedPrompt).toContain("[REDACTED_SECRET]");
    for (const line of [...key.full, key.last]) expect(preview.body.call.maskedPrompt).not.toContain(line);
    expect(bodies).toEqual([]);

    await request(app).post("/cases/c1/jev/review").send({});

    expect(bodies.length).toBeGreaterThan(0);
    expect(bodies.join("\n")).toContain("[REDACTED_SECRET]");
    for (const line of [...key.full, key.last]) expect(bodies.join("\n")).not.toContain(line);
  });
});
