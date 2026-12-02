import { describe, it, expect, beforeEach, vi } from "vitest";
import { appendFile, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";

// #3194: the dashboard polls GET /cases/:id/captures/count every 5 s per visible tab, and the route
// re-read the whole captures.jsonl each time. It now reads through the case store's cached log tail
// (stat + 4 KB tail check), which follows appends made outside it.

let app: ReturnType<typeof createApp>;
let cases: CaseStore;

const line = (n: number): string => JSON.stringify({ seq: n, url: "http://example.test/" });

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-capturescount-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  app = createApp(cases, {});
});

describe("GET /cases/:id/captures/count (#3194)", () => {
  it("answers 0 when the case has no capture log yet", async () => {
    const res = await request(app).get("/cases/c1/captures/count");
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ count: 0 });
  });

  it("counts non-blank lines and follows a plain append, as appendCapture writes it", async () => {
    const path = cases.capturesLogPath("c1");
    await writeFile(path, `${line(1)}\n${line(2)}\n\n   \n${line(3)}\n`, "utf8");
    expect((await request(app).get("/cases/c1/captures/count")).body).toEqual({ count: 3 });

    await appendFile(path, `${line(4)}\n${line(5)}\n`, "utf8");
    expect((await request(app).get("/cases/c1/captures/count")).body).toEqual({ count: 5 });
  });

  it("reads through the store's cached log tail, not a fresh whole-file read", async () => {
    await writeFile(cases.capturesLogPath("c1"), `${line(1)}\n`, "utf8");
    const tail = vi.spyOn(cases, "auditLogTail");
    const res = await request(app).get("/cases/c1/captures/count");
    expect(res.body).toEqual({ count: 1 });
    expect(tail).toHaveBeenCalledWith("c1", cases.capturesLogPath("c1"));
  });
});
