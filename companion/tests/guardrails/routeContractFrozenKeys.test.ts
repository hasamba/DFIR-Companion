// GUARDRAIL: a valid credential does not open a closed or archived case.
//
// routeContractFrozen.test.ts presses every route with no credential, so a route with its own (a push
// key, a chat platform's signing secret, a case password) answers 401 there and proves nothing. Here
// each one is asked with a credential that works, about a case that is closed, and the case folder is
// hashed around it. The routes are read from the handler sources (VERIFIES), and the chat commands
// from the product's own list, so a new one fails until it says how its caller gets in.
import { createHmac, randomUUID } from "node:crypto";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SLASH_COMMAND_NAMES } from "../../src/analysis/slashCommand.js";
import { timeBudget } from "../helpers/poll.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  call,
  changes,
  handlerSources,
  idle,
  quiet,
  succeeded,
  VERIFIES,
  type Call,
  type Reply,
} from "./routeContractHarness.js";
import { seedCase } from "./routeContractSeed.js";

const SECRETS = {
  DFIR_TEAMS_TOKEN: randomUUID(),
  DFIR_TELEGRAM_SECRET_TOKEN: randomUUID(),
  DFIR_SLACK_SIGNING_SECRET: randomUUID(),
};
const PASSWORD = "alpha-password-1";

interface Keys {
  push: string;
  cookie: string;
}

/** A chat command as each platform sends it, signed the way the platform signs it. */
const CHAT: Readonly<Record<string, (text: string) => Call>> = {
  "POST /integrations/slack/command": (text) => {
    const body = new URLSearchParams({ channel_id: "alpha", user_id: "alice", text }).toString();
    const at = String(Math.floor(Date.now() / 1000));
    const mac = createHmac("sha256", SECRETS.DFIR_SLACK_SIGNING_SECRET)
      .update(`v0:${at}:${body}`)
      .digest("hex");
    return {
      method: "POST",
      path: "/integrations/slack/command",
      body,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "x-slack-signature": `v0=${mac}`,
        "x-slack-request-timestamp": at,
      },
    };
  },
  "POST /integrations/teams/command": (text) => ({
    method: "POST",
    path: "/integrations/teams/command",
    body: { channelId: "alpha", userId: "alice", text },
    headers: { authorization: `Bearer ${SECRETS.DFIR_TEAMS_TOKEN}` },
  }),
  "POST /integrations/telegram/command": (text) => ({
    method: "POST",
    path: "/integrations/telegram/command",
    body: { message: { chat: { id: 5 }, from: { id: 7 }, text: `/dfir ${text}` } },
    headers: { "x-telegram-bot-api-secret-token": SECRETS.DFIR_TELEGRAM_SECRET_TOKEN },
  }),
};

/** One request per route that carries its own key, about the closed case. */
const WITH_KEY: Readonly<Record<string, (caseId: string, keys: Keys) => Call>> = {
  "POST /cases/:id/push": (caseId, keys) => ({
    method: "POST",
    path: `/cases/${caseId}/push`,
    body: { events: [{ "@timestamp": "2026-05-14T12:00:00Z", message: "alpha", host: "ACME-DC01" }] },
    headers: { "x-dfir-key": keys.push },
  }),
  "POST /cases/:id/import": (caseId, keys) => ({
    method: "POST",
    path: `/cases/${caseId}/import`,
    body: {
      casePassword: PASSWORD,
      filename: "alpha.csv",
      text: "timestamp,message\n2026-05-14T12:00:00Z,a\n",
    },
    headers: { cookie: keys.cookie },
  }),
  "POST /captures": (caseId, keys) => ({
    method: "POST",
    path: "/captures",
    body: {
      caseId,
      casePassword: PASSWORD,
      imageBase64:
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
      url: "https://tango.example/x",
      tabTitle: "alpha",
      timestamp: "2026-05-14T12:00:00.000Z",
      triggerType: "manual",
    },
    headers: { cookie: keys.cookie },
  }),
};

/** Credential routes that are not asked here, and why no closed case is at stake. */
const NOT_ASKED: Readonly<Record<string, string>> = {
  "POST /cases/:id/unlock": "opens a session; it is how a closed case is read",
  "GET /auth/me": "reads the unlock cookie it is sent",
  "POST /cases/import/encrypted": "always makes a new case",
  "POST /cases/:id/drop/encrypted/unlock": "not on the frozen allowlist: the gate answers 423 first",
  "POST /auth/bootstrap": "team mode: makes the first account",
  "POST /auth/local/login": "team mode: signs in",
};

describe("a valid credential and a closed case", () => {
  let server: ContractServer;
  const keys = new Map<string, Keys>();

  beforeAll(async () => {
    server = await startContractServer({ env: SECRETS, noAiLimit: true });
    for (const caseId of ["closed", "archived"]) {
      await seedCase(server, caseId);
      const ok = async (c: Call): Promise<Reply> => {
        const res = await call(server.base, c);
        if (!succeeded(res)) throw new Error(`${c.path}: ${res.status} ${res.body.slice(0, 200)}`);
        return res;
      };
      const post = (path: string, body: unknown) =>
        ok({ method: "POST", path: `/cases/${caseId}${path}`, body });
      const key = await post("/push-token/generate", {});
      await post("/password", { newPassword: PASSWORD });
      const unlocked = await post("/unlock", { password: PASSWORD });
      const cookie = String(unlocked.headers["set-cookie"]?.[0] ?? "").split(";")[0];
      keys.set(caseId, { push: (JSON.parse(key.body) as { token: string }).token, cookie });
      await ok({
        method: "PATCH",
        path: `/cases/${caseId}/status`,
        body: { status: "closed" },
        headers: { cookie },
      });
      if (caseId === "archived")
        await ok({ method: "POST", path: `/cases/${caseId}/archive`, body: {}, headers: { cookie } });
    }
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  it("knows how every route with a credential is asked", () => {
    const found = [...handlerSources()].filter(([, s]) => VERIFIES.test(s)).map(([key]) => key);
    const known = [...Object.keys(CHAT), ...Object.keys(WITH_KEY), ...Object.keys(NOT_ASKED)];
    expect(
      found.filter((k) => !known.includes(k)),
      "say how its caller gets in: CHAT or WITH_KEY, or why not in NOT_ASKED",
    ).toEqual([]);
    expect(found.length).toBeGreaterThan(8);
  });

  for (const caseId of ["closed", "archived"]) {
    it(
      `changes nothing in a ${caseId} case`,
      async () => {
        const folder = join(server.casesRoot, caseId === "archived" ? "_archived" : "", caseId);
        const bad: string[] = [];
        const refusals: number[] = [];
        const ask = async (what: string, c: Call): Promise<Reply> => {
          const before = await quiet(folder, 100);
          const res = await call(server.base, c);
          expect(
            [0, 401, 403],
            `${what}: the credential did not work: ${res.body.slice(0, 200)}`,
          ).not.toContain(res.status);
          await idle(server, caseId);
          // A command that runs on after its reply has until the folder stops changing.
          const made = changes(before, await quiet(folder, 300)).filter((p) => !/^.?logs\//.test(p));
          if (made.length) bad.push(`${what} changed ${made.join(", ")}`);
          return res;
        };
        for (const [route, make] of Object.entries(WITH_KEY)) {
          const res = await ask(route, make(caseId, keys.get(caseId)!));
          refusals.push(res.status);
        }
        for (const [route, make] of Object.entries(CHAT)) {
          await ask(`${route} bind`, make(`bind ${caseId}`));
          for (const name of SLASH_COMMAND_NAMES.filter((n) => n !== "bind" && n !== "unbind"))
            await ask(`${route} ${name}`, make(`${name} alpha`));
          await ask(`${route} unbind`, make("unbind"));
        }
        expect(bad).toEqual([]);
        expect(refusals).toEqual(Object.keys(WITH_KEY).map(() => 423));
      },
      timeBudget(60_000),
    );
  }
});
