import { mkdtemp } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import {
  searchSuperTimeline,
  type WatsonRawReader,
} from "../../src/analysis/ai/watson/superTimelineSearch.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SuperQuery } from "../../src/analysis/superTimeline.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { resetLimiters } from "../../src/http/rateLimiter.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";
import {
  at,
  keyLine,
  printedKey,
  row,
  rowsOf,
  stateWith,
  type PrintedKey,
} from "../helpers/keyRowFixtures.js";
import * as tools from "./watson/roundToolsFixtures.js";
import { harness, reply } from "./watson/superPromoteFixtures.js";
import { ctxOf, readerOf, sup } from "./watson/superSearchFixtures.js";

// #4277: a search or filter of the raw record can leave the BEGIN row of a key out while its body rows
// are sent. The masker then reads the rows of the minute before them, and nothing else does.

const RAW = { severity: "Info", asset: "host-a" } as const;
const BODY = { ...RAW, path: "/var/log/body.log" } as const;

/** The BEGIN row, then the body rows, which alone carry the path the filters ask for. */
function keyCase(key: PrintedKey = printedKey()): { key: PrintedKey; all: ForensicEvent[] } {
  const [begin, ...rest] = key.lines;
  return { key, all: [row("b0", begin, 0, RAW), ...rowsOf(rest, "k", 1, BODY)] };
}

/** 64 random characters each, with no key around them: a certificate, say. */
const certificate = (lines: readonly string[]) => rowsOf(lines, "c", 1, BODY);

const secretsOf = (key: PrintedKey) => [...key.full, key.last];
function expectHidden(sent: string, key: PrintedKey): void {
  expect(sent).toContain("[REDACTED_SECRET]");
  for (const line of secretsOf(key)) expect(sent).not.toContain(line);
}

/** The requests a Watson round sends the provider after a super-timeline search (the hop path). */
async function watsonHop(raw: ForensicEvent[], lookup: Record<string, unknown>): Promise<string> {
  const h = await harness([reply({ lookup: { source: "supertimeline", ...lookup } })], { raw });
  const anon = h.ctx.opts.anonStore!;
  await anon.save("c1", { ...(await anon.load("c1")), enabled: true });
  await h.run();
  expect(h.provider.sent.length).toBeGreaterThan(1);
  return h.provider.sent.map((r) => r.userPrompt).join("\n");
}

describe("Watson's super-timeline search and a BEGIN row it did not find", () => {
  it("hides the key lines when a text filter leaves the BEGIN row out", async () => {
    const { key, all } = keyCase();
    expectHidden(await watsonHop(all, { text: "body.log" }), key);
  });

  it("hides them when the time window starts after the BEGIN row", async () => {
    const { key, all } = keyCase();
    expectHidden(await watsonHop(all, { from: at(1), to: at(30) }), key);
  });

  // A guard, not a new behaviour: the masker reads every fetched row, not only the 100 shown.
  it("keeps them hidden when the BEGIN row matches but is past the 100 rows shown", async () => {
    const key = printedKey();
    const [begin, ...rest] = key.lines;
    const older = Array.from({ length: 98 }, (_, i) => row(`f${i}`, `body.log filler ${i}`, i - 200, BODY));
    const sameSecond = [...rest.map((line, i) => row(`k${i}`, line, 0, BODY)), row("z0", begin, 0, BODY)];
    const sent = await watsonHop([...older, ...sameSecond], { text: "body.log" });
    expect(sent).not.toContain("BEGIN");
    expect(sent).toContain("[REDACTED_SECRET]");
    for (const line of rest.slice(0, 2)) expect(sent).not.toContain(line);
  });

  it("hides them in a tool-mode search too", async () => {
    const { key, all } = keyCase();
    const p = new tools.Scripted([tools.calls(tools.superSearch({ text: "body.log" })), tools.final()]);
    const h = await tools.toolHarness(p, { raw: all, anonymize: true });
    await h.run();
    expectHidden(JSON.stringify(tools.resultsIn(p.sent[1])), key);
  });

  it("leaves base64 with no private-key BEGIN near it readable", async () => {
    const lines = [keyLine(64), keyLine(64)];
    const sent = await watsonHop(certificate(lines), { text: "body.log" });
    for (const line of lines) expect(sent).toContain(line);
  });
});

/** The real filters of `readerOf`, counting; `broken` fails or cuts short every read after the first. */
function counting(all: ForensicEvent[], broken?: "throws" | "short") {
  const base = readerOf(all);
  const reader: WatsonRawReader = {
    meta: (id) => base.meta(id),
    async query(id, q: SuperQuery) {
      const first = base.calls.length === 0;
      const page = await base.query(id, q);
      if (first || !broken) return page;
      if (broken === "throws") throw new Error("read failed");
      return { events: page.events.slice(0, 1), total: 9_999 };
    },
  };
  return { reader, calls: base.calls };
}

async function search(
  all: ForensicEvent[],
  q: Parameters<typeof sup>[0],
  o: { broken?: "throws" | "short"; redact?: boolean } = {},
) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-key-lookback-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const anonStore = new AnonControlStore(cases);
  await anonStore.save("c1", {
    ...(await anonStore.load("c1")),
    enabled: true,
    redactSecrets: o.redact ?? true,
  });
  const { reader, calls } = counting(all, o.broken);
  const out = await searchSuperTimeline(ctxOf({}, { anonStore }), reader, "c1", stateWith([]), sup(q));
  return { out, calls };
}

describe("the extra read", () => {
  it("is not made when no found row holds a key-shaped run", async () => {
    const { calls } = await search([row("r1", "user logged on", 0, BODY)], { text: "body.log" });
    expect(calls).toHaveLength(1);
  });

  it("is not made with secret redaction off, and the lines stay", async () => {
    const { key, all } = keyCase();
    const { out, calls } = await search(all, { text: "body.log" }, { redact: false });
    expect(calls).toHaveLength(1);
    expect(out.excerpt.text).toContain(key.full[0]);
  });

  it("asks only for the minute before the rows, and adds nothing the AI can see", async () => {
    const { all } = keyCase();
    const { out, calls } = await search(all, { text: "body.log" });
    expect(calls[1]).toMatchObject({ from: at(-59), limit: 5_000 });
    expect(Date.parse(calls[1].to!)).toBeLessThanOrEqual(Date.parse(at(5)));
    expect(out.shown.map((e) => e.id)).not.toContain("b0");
    expect(out.lookedUp).toMatchObject({ shown: all.length - 1, matched: all.length - 1 });
    expect(out.excerpt.text).not.toContain("BEGIN");
  });

  it.each(["throws", "short"] as const)("hides the key-shaped runs when the read %s", async (broken) => {
    const lines = [keyLine(64), keyLine(64)];
    const { out } = await search(certificate(lines), { text: "body.log" }, { broken });
    for (const line of lines) expect(out.excerpt.text).not.toContain(line);
    expect(out.shown).toHaveLength(2);
  });

  it("covers undated body rows with the undated BEGIN row of their computer", async () => {
    const { key, all } = keyCase();
    const undated = all.map((e) => ({ ...e, timestamp: "" }));
    const { out } = await search(undated, { text: "body.log" });
    for (const line of secretsOf(key)) expect(out.excerpt.text).not.toContain(line);
  });
});

describe("the read of undated rows on the real store", () => {
  it("finds the undated BEGIN row", async () => {
    const { key, all } = keyCase();
    const s = await stores(all.map((e) => ({ ...e, timestamp: "" })));
    const out = await searchSuperTimeline(
      ctxOf({}, { anonStore: s.anonStore }),
      s.superTimelineStore,
      "c1",
      stateWith([]),
      sup({ text: "body.log" }),
    );
    expect(out.shown).toHaveLength(all.length - 1);
    for (const line of secretsOf(key)) expect(out.excerpt.text).not.toContain(line);
  });
});

class Capture implements AIProvider {
  name = "capturing";
  model = "test";
  readonly requests: AnalyzeRequest[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.requests.push(req);
    return { rawText: JSON.stringify({ markdown: "# R" }) };
  }
}

async function stores(raw: ForensicEvent[]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-key-lookback-app-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await enableCaseAi(cases, "c1");
  const stateStore = new StateStore(cases);
  await stateStore.save(emptyState("c1"));
  const superTimelineStore = new SuperTimelineStore(cases);
  await superTimelineStore.append("c1", raw);
  const anonStore = new AnonControlStore(cases);
  await anonStore.save("c1", { ...(await anonStore.load("c1")), enabled: true });
  return { cases, stateStore, superTimelineStore, anonStore };
}

describe("the view summary and a BEGIN row its filter left out", () => {
  it.each([{ search: "body.log" }, { from: at(1), to: at(30) }])("hides the key lines for %o", async (f) => {
    const { key, all } = keyCase();
    const s = await stores(all);
    const provider = new Capture();
    const pipeline = new AnalysisPipeline({
      provider,
      synthesisProvider: provider,
      stateStore: s.stateStore,
      superTimelineStore: s.superTimelineStore,
      anonStore: s.anonStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    await pipeline.viewSummary("c1", f);
    expectHidden(provider.requests[0].userPrompt, key);
    expect(provider.requests[0].userPrompt).not.toContain("BEGIN");
    expect(provider.requests[0]).not.toHaveProperty("maskRows");
    expect(provider.requests[0]).not.toHaveProperty("maskKeyLines");
  });
});

describe("the Jev review and a BEGIN row its filter left out", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    resetLimiters();
  });

  it("hides the key lines", async () => {
    const bodies: string[] = [];
    const jev = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        bodies.push(body);
        res.writeHead(401, { "content-type": "application/json" });
        res.end("{}");
      });
    });
    await new Promise<void>((resolve) => jev.listen(0, "127.0.0.1", resolve));
    try {
      vi.stubEnv("DFIR_JEV_ENABLED", "1");
      vi.stubEnv("DFIR_JEV_KEY", ["jev", "test", "value"].join("-"));
      vi.stubEnv("DFIR_JEV_BASE_URL", `http://127.0.0.1:${(jev.address() as AddressInfo).port}/d`);
      const { key, all } = keyCase();
      const s = await stores(all);
      const app = createApp(s.cases, s);
      await request(app)
        .post("/cases/c1/jev/review")
        .send({ filters: { search: "body.log" } });
      expect(bodies.length).toBeGreaterThan(0);
      expectHidden(bodies.join("\n"), key);
    } finally {
      await new Promise<void>((resolve) => jev.close(() => resolve()));
    }
  });
});
