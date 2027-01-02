// GUARDRAIL: what the analyst cleared, scoped out, excluded or folded away is gone from every surface,
// as it is from the report.
//
// The case holds one uniquely named item per decision. Every surface is rendered, the decisions are
// taken through their routes, and every surface is rendered again: every GET route of a case, every
// push and export (what it answers and what it sends), every AI action's prompt (the "Preview what the
// AI will see" route) and every file in the reports folder. All four are read from the code, so a new
// surface is judged the day it lands. A surface that still shows an item is listed in KEEPS with why;
// an entry that no longer holds fails.
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { FILTERED_STATE_SIDE_FILES } from "../../src/reports/filteredState.js";
import { ROUTE_AI_PREVIEW_ACTIONS } from "../../src/routes/aiPreview.js";
import { AI_PREVIEW_ACTIONS } from "../../src/routes/aiPreviewActions.js";
import { pollFor, timeBudget } from "../helpers/poll.js";
import { CASE, DECISIONS, seedDecisionCase } from "./decisionCase.js";
import { KEEPS, LABELLED, NOT_A_REMOVAL, NOTHING_TO_PREVIEW, UNLABELLED } from "./decisionKeeps.js";
import { startExitServer, startStub, type ExitServer, type Stub } from "./exitHarness.js";
import { caseRoutes } from "./routeInputHarness.js";

const SRC = join(dirname(fileURLToPath(import.meta.url)), "../../src");
/** The store, the two file lists, and the demo seeder, which only writes. */
const NAMES_THE_MARKS_FILES = [
  "analysis/falsePositive.ts",
  "analysis/investigationStateFiles.ts",
  "analysis/seedDemoCase.ts",
  "reports/filteredState.ts",
];
const IDS = [
  "fpevent",
  "fpfinding",
  "fpioc",
  "scope",
  "excluded",
  "echo",
  "foxtrot",
  "golf",
  "kept",
  "zsevcap",
  "zoutcome",
  "zdismissed",
  "zclaimed",
];
/** One body for every push and export: each route takes the fields it knows. */
const BODY = {
  findingId: "f-kept",
  findingIds: IDS.map((id) => `f-${id}`),
};
const PARAMS = {
  eventId: "e-kept",
  findingId: "f-kept",
  kind: "finding",
  ref: "f-kept",
  anchorId: "f-kept",
  techniqueId: "T1059",
  request: "find logons",
  description: "process creation",
  message: "what happened",
  text: "time,host\n2026-05-14T10:00:00Z,ACME-WKS-tango\n",
};
const ACTIONS = [...Object.keys(AI_PREVIEW_ACTIONS), ...Object.keys(ROUTE_AI_PREVIEW_ACTIONS)];
// The encrypted export is among them, but no text can be read in it.
const SENDS = /\/(push|export)(\/|$)/;

/** How far from the item its label may stand: one row or one record. */
const NEAR = 600;
const occurrences = (body: string, item: string): number[] => {
  const at: number[] = [];
  for (let i = body.indexOf(item); i >= 0; i = body.indexOf(item, i + 1)) at.push(i);
  return at;
};

const ask = (server: ExitServer, path: string) => server.ask("get", `/cases/${CASE}${path}`);
const get = (path: string): string =>
  path
    .replace("/cases/:id", "")
    .replace(":file", "report.md")
    .replace(".:fmt(csv|md)", ".csv")
    .replace(/:[A-Za-z]+(\([^)]*\))?/g, "p1");

interface Rendered {
  surfaces: Map<string, string>;
  captured: Set<string>;
}

/** Every surface of the case, as lower-cased text. */
async function render(server: ExitServer, stub: Stub): Promise<Rendered> {
  const surfaces = new Map<string, string>();
  const put = (name: string, body: string) => surfaces.set(name, body.toLowerCase());
  await server.ask("post", `/cases/${CASE}/report`, {});
  for (const { method, path } of caseRoutes()) {
    if (method !== "get") continue;
    const answer = await ask(server, get(path));
    if (answer.status === 200) put(`GET ${path}`, answer.text);
  }
  put("GET report.html", (await ask(server, "/report/report.html")).text);
  for (const { method, path } of caseRoutes()) {
    if (method !== "post" || !SENDS.test(path)) continue;
    const [before, refused] = [stub.sent.length, server.elsewhere().length];
    const answer = await server.ask("post", path.replace(":id", CASE), BODY);
    const sent = [...stub.sent.slice(before), ...server.elsewhere().slice(refused)];
    put(`SEND ${path}`, `${answer.text}\n${sent.map((s) => s.body).join("\n")}`);
  }
  await askWatson(server, stub, put);
  const captured = new Set<string>();
  const sessions = (await ask(server, "/sessions")).text;
  const sessionId = /"id":"([^"]+)"/.exec(sessions)?.[1] ?? "";
  for (const action of ACTIONS) {
    const answer = await server.ask("post", `/cases/${CASE}/ai-preview`, {
      action,
      params: { ...PARAMS, sessionId },
    });
    if (process.env.DEBUG_PREVIEW) console.log(action, answer.status, answer.text.slice(0, 220));
    if (answer.status !== 200 || !answer.text.includes('"outcome":"captured"')) continue;
    captured.add(action);
    put(`AI ${action}`, answer.text);
  }
  for (const file of server.written()) {
    const name = /reports[\\/]([^\\/]+)$/.exec(file.file)?.[1];
    if (name) put(`FILE ${name}`, file.text);
  }
  put(
    "SEND notifications",
    stub.sent
      .filter((s) => s.url.startsWith("/notify"))
      .map((s) => s.body)
      .join("\n"),
  );
  return { surfaces, captured };
}

/** Watson has no preview: ask it and read what the model was sent. */
async function askWatson(server: ExitServer, stub: Stub, put: (name: string, body: string) => void) {
  // Watson refuses a case with AI off; on only for the question, so nothing synthesizes after it.
  const aiSwitch = (enabled: boolean) => server.ask("post", `/cases/${CASE}/ai-control`, { enabled });
  await aiSwitch(true);
  await server.ask("post", `/cases/${CASE}/watson/new-thread`, {});
  const before = stub.sent.length;
  const answer = await server.ask("post", `/cases/${CASE}/watson/message`, { text: "what happened" });
  if (answer.status >= 300) throw new Error(`watson: ${answer.status} ${answer.text}`);
  const prompt = await pollFor("Watson's prompt", async () => {
    const sent = stub.sent.slice(before).find((s) => s.body.includes("FINDINGS:"));
    return sent ? sent.body : null;
  });
  await aiSwitch(false);
  put("SEND watson", prompt);
}

const showing = (r: Rendered, decision: string): string[] =>
  [...r.surfaces].filter(([, body]) => DECISIONS[decision].shows(body)).map(([name]) => name);

describe("an analyst's decision holds on every surface", () => {
  let server: ExitServer;
  let stub: Stub;
  let before: Rendered;
  let after: Rendered;

  beforeAll(async () => {
    // Timesketch reads a token from its login page before it sends anything.
    stub = await startStub((sent) =>
      sent.url.startsWith("/login/") && !sent.body
        ? { status: 200, type: "text/html", body: '<input name="csrf_token" value="t0k3n">' }
        : {
            status: 200,
            body: JSON.stringify({
              id: "1",
              key: "IR-1",
              status: "success",
              data: { case_id: 1, id: 1, cases: [] },
              Event: { id: "1" },
              result: { sys_id: "1" },
              results: [],
              objects: [],
              meta: {},
            }),
          },
    );
    const env: Record<string, string> = {
      DFIR_OCR_SEARCH: "off",
      DFIR_JEV_ENABLED: "1",
      DFIR_JEV_KEY: "stub",
      DFIR_JEV_BASE_URL: `${stub.origin}/jev`,
      DFIR_JIRA_PROJECT_KEY: "IR",
      DFIR_NOTION_PARENT_PAGE_ID: "0".repeat(32),
      DFIR_CLICKUP_LIST_ID: "1",
    };
    for (const service of ["MISP", "IRIS", "TIMESKETCH", "JIRA", "SERVICENOW", "NOTION", "CLICKUP"])
      for (const key of ["KEY", "TOKEN", "PASSWORD", "USER", "API_KEY"])
        env[`DFIR_${service}_${key}`] ??= "alice";
    for (const service of ["MISP", "IRIS", "TIMESKETCH", "JIRA", "SERVICENOW"])
      env[`DFIR_${service}_URL`] = stub.origin;
    for (const role of ["AI", "AI_SYNTH", "VISION", "AI_SECOND_OPINION", "AI_WATSON"])
      Object.assign(env, {
        [`DFIR_${role}_PROVIDER`]: "openai",
        [`DFIR_${role}_BASE_URL`]: `${stub.origin}/v1`,
        [`DFIR_${role}_KEY`]: "stub",
        [`DFIR_${role}_MODEL`]: "stub",
      });
    server = await startExitServer(env, stub.origin);
    await seedDecisionCase(server);
    const channel = await server.ask("post", "/notifications", {
      type: "slack",
      minSeverity: "Info",
      webhookUrl: `${stub.origin}/notify`,
    });
    if (channel.status >= 300) throw new Error(`channel: ${channel.status} ${channel.text}`);
    before = await render(server, stub);
    for (const [name, decision] of Object.entries(DECISIONS))
      for (const [method, path, body] of decision.take) {
        const answer = await server.ask(method, `/cases/${CASE}${path}`, body);
        if (answer.status >= 300) throw new Error(`${name}: ${answer.status} ${answer.text}`);
      }
    after = await render(server, stub);
  }, timeBudget(120_000));
  afterAll(async () => {
    await server?.stop();
    await stub?.close();
  });

  it("shows every item before its decision, on the report above all", () => {
    for (const decision of Object.keys(DECISIONS)) {
      const names = showing(before, decision);
      expect(names.length, decision).toBeGreaterThan(2);
      // The report prints no bare indicator list; iocs.csv, written with it, does.
      expect(
        names.some((n) => n === "FILE report.md" || n === "FILE iocs.csv"),
        decision,
      ).toBe(true);
    }
    // Without these the decisions would be judged on a handful of screens.
    const all = Object.keys(DECISIONS).flatMap((d) => showing(before, d));
    expect(new Set(all).size).toBeGreaterThan(25);
    expect([...new Set(all)].filter((n) => n.startsWith("AI ")).length).toBeGreaterThan(6);
    expect([...new Set(all)].filter((n) => n.startsWith("SEND ")).length).toBeGreaterThan(1);
    // A channel is configured, so what leaves as a notification is judged with the other surfaces.
    expect(before.surfaces.get("SEND notifications")).toContain("report generated");
  });

  it("removes it from every surface, or says why not", () => {
    const kept: string[] = [];
    for (const decision of Object.keys(DECISIONS))
      for (const name of showing(after, decision))
        if (!KEEPS[name]?.decisions.includes(decision)) kept.push(`${name} :: ${decision}`);
    expect(kept).toEqual([]);
  });

  it("lists no exception that no longer holds", () => {
    const stale = Object.entries(KEEPS).flatMap(([name, { decisions }]) =>
      decisions.filter((d) => !showing(after, d).includes(name)).map((d) => `${name} :: ${d}`),
    );
    expect(stale).toEqual([]);
  });

  it("gives a cleared finding no task once the playbook is rebuilt", async () => {
    const rebuilt = await server.ask("post", `/cases/${CASE}/playbook/sync`, {});
    expect(rebuilt.status).toBe(200);
    expect(rebuilt.text).toContain("marker-kept");
    expect(rebuilt.text).not.toContain("marker-fpfinding");
    expect(rebuilt.text).not.toContain("marker-oldfinding");
  });

  it("says what is not live or not observed wherever it shows it, or says why not", () => {
    const bare: string[] = [];
    for (const [what, { item, label }] of Object.entries(LABELLED))
      for (const [name, body] of after.surfaces) {
        const at = occurrences(body, item);
        const unlabelled = at.some((i) => !label.test(body.slice(Math.max(0, i - NEAR), i + NEAR)));
        if (at.length && unlabelled) bare.push(`${name} :: ${what}`);
      }
    const listed = Object.entries(UNLABELLED).flatMap(([what, groups]) =>
      groups.flatMap((g) => g.surfaces.map((name) => `${name} :: ${what}`)),
    );
    expect(bare.filter((b) => !listed.includes(b)).sort()).toEqual([]);
    expect(listed.filter((l) => !bare.includes(l)).sort()).toEqual([]);
    for (const { item } of Object.values(LABELLED))
      expect([...after.surfaces.values()].filter((b) => b.includes(item)).length).toBeGreaterThan(3);
  });

  it("reads the prompt of every AI action, or says why not", () => {
    const missed = ACTIONS.filter((a) => !before.captured.has(a) && !NOTHING_TO_PREVIEW[a]);
    expect(missed).toEqual([]);
    const stale = Object.keys(NOTHING_TO_PREVIEW).filter(
      (a) => before.captured.has(a) || !ACTIONS.includes(a),
    );
    expect(stale).toEqual([]);
  });

  // "legitimate" is the marks' old name: the store reads it when the new file is absent. A surface
  // that opened a marks file itself would miss that case.
  it("reads the marks only through their store, so a case marked under the old name holds too", () => {
    const named = readdirSync(SRC, { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".ts"))
      .filter((f) => /"(legitimate|false-positive)\.json"/.test(readFileSync(join(SRC, f), "utf8")))
      .map((f) => f.replaceAll("\\", "/"));
    expect(named.sort()).toEqual([...NAMES_THE_MARKS_FILES].sort());
  });

  it("has a decision for every side file the report projection reads", () => {
    const decided = new Set(Object.values(DECISIONS).map((d) => d.file));
    const unclaimed = FILTERED_STATE_SIDE_FILES.filter((f) => !decided.has(f) && !NOT_A_REMOVAL[f]);
    expect(unclaimed, "add a decision in decisionCase.ts, or say why it hides nothing").toEqual([]);
    const stale = Object.keys(NOT_A_REMOVAL).filter(
      (f) => decided.has(f) || !FILTERED_STATE_SIDE_FILES.includes(f),
    );
    expect(stale).toEqual([]);
  });
});
