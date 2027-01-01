// GUARDRAIL: every route that checks a password, token or shared secret stops a caller who keeps
// guessing, with a 429 that says when to come back.
//
// Which routes check one is read two ways: a handler whose source calls a verifier, and a case
// route whose answer on a locked case changes when a password is put in the body (a gate in front of
// the handler). A new one fails here until it has a way to be flooded, or a reason not to be.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  allRoutes,
  call,
  handlerSources,
  isCaseRoute,
  succeeded,
  type Call,
} from "./routeContractHarness.js";
import { concrete } from "./routeContractSeed.js";

const VERIFIES =
  /(verify|check|authorize|resolve)\w*(Password|Credentials?|Token|Signature|Secret|PushAuth)\w*\(|\bpassphrase\b|importEncryptedCase|port\.unlock\(|safeStringEqual|timingSafeEqual|TokenMatches/;
const GUESSES = 45;

const post = (path: string, body: unknown, headers?: Record<string, string>): Call => ({
  method: "POST",
  path,
  body,
  headers,
});
const wrong = () => `wrong-${randomUUID()}`;

/** One wrong guess at each credential-checking route. `team` routes exist in team mode only. */
const GUESS: Readonly<Record<string, { team?: boolean; make: () => Call }>> = {
  "POST /cases/:id/unlock": { make: () => post("/cases/unlock-me/unlock", { password: wrong() }) },
  "POST /cases/:id/import": {
    make: () => post("/cases/import-me/import", { casePassword: wrong(), text: "a", filename: "a.csv" }),
  },
  "POST /captures": {
    make: () =>
      post("/captures", {
        caseId: "capture-me",
        casePassword: wrong(),
        imageBase64: "YWxwaGE=",
        url: "https://tango.example/x",
        title: "alpha",
        capturedAt: "2026-05-14T12:00:00.000Z",
        trigger: "manual",
      }),
  },
  "POST /cases/:id/push": {
    make: () => post("/cases/push-me/push", { events: [] }, { "x-dfir-key": wrong() }),
  },
  "POST /cases/import/encrypted": {
    make: () => post("/cases/import/encrypted", { data: "YWxwaGE=", password: wrong() }),
  },
  "POST /cases/:id/drop/encrypted/unlock": {
    make: () =>
      post("/cases/unlock-me-not/drop/encrypted/unlock", { rel: "_encrypted/a.zip", password: wrong() }),
  },
  "POST /integrations/slack/command": {
    make: () =>
      post(
        "/integrations/slack/command",
        { text: "a" },
        {
          "x-slack-signature": "v0=00",
          "x-slack-request-timestamp": String(Math.floor(Date.now() / 1000)),
        },
      ),
  },
  "POST /integrations/teams/command": {
    make: () => post("/integrations/teams/command", { text: "a" }, { authorization: `Bearer ${wrong()}` }),
  },
  "POST /integrations/telegram/command": {
    make: () => post("/integrations/telegram/command", {}, { "x-telegram-bot-api-secret-token": wrong() }),
  },
  "POST /auth/bootstrap": { team: true, make: () => post("/auth/bootstrap", { bootstrapToken: wrong() }) },
  "POST /auth/local/login": {
    team: true,
    make: () => post("/auth/local/login", { username: "alice", password: wrong() }),
  },
};

/** Verifiers that read a credential without being something a caller can guess at. */
const NOT_A_GUESS: Readonly<Record<string, string>> = {
  "GET /auth/me": "reads the unlock cookie it is sent",
};

/** Routes that answer every guess today. Each is a gap or a reason; the list must stay exact. */
const NEVER_429: Readonly<Record<string, string>> = {
  "POST /cases/:id/push":
    "gap: no limiter on a wrong X-DFIR-Key (a generated key is random; DFIR_PUSH_TOKEN is typed by a person)",
  "POST /cases/:id/drop/encrypted/unlock": "gap: no limiter on a wrong collection password",
  "POST /integrations/slack/command":
    "an HMAC of the request under Slack's own signing secret: nothing to guess",
};

describe("guessing at a credential", () => {
  let single: ContractServer;
  let team: ContractServer;

  beforeAll(async () => {
    single = await startContractServer({
      env: {
        DFIR_TEAMS_TOKEN: randomUUID(),
        DFIR_TELEGRAM_SECRET_TOKEN: randomUUID(),
        DFIR_SLACK_SIGNING_SECRET: randomUUID(),
      },
    });
    team = await startContractServer({
      env: {
        DFIR_AUTH_MODE: "team",
        DFIR_AUTH_BOOTSTRAP_TOKEN: randomUUID(),
        DFIR_AUTH_COOKIE_SECURE: "false",
        DFIR_HTTPS: "off",
      },
    });
    for (const caseId of ["unlock-me", "unlock-me-not", "import-me", "capture-me", "push-me", "probe"]) {
      await single.createCase(caseId);
      if (caseId === "push-me") continue;
      if (caseId === "unlock-me-not") continue;
      const res = await call(single.base, post(`/cases/${caseId}/password`, { newPassword: randomUUID() }));
      if (!succeeded(res)) throw new Error(`password: ${res.status} ${res.body}`);
    }
    const key = await call(single.base, post("/cases/push-me/push-token/generate", {}));
    if (!succeeded(key)) throw new Error(`push key: ${key.status} ${key.body}`);
  }, timeBudget(60_000));
  afterAll(async () => {
    await single?.stop();
    await team?.stop();
  });

  it(
    "knows every route that checks one",
    async () => {
      const found = new Set([...handlerSources()].filter(([, s]) => VERIFIES.test(s)).map(([key]) => key));
      // Case routes where a gate reads a password from the body, ahead of the handler.
      let probed = 0;
      for (const route of allRoutes().filter((r) => isCaseRoute(r) && r.method !== "GET")) {
        probed++;
        const path = concrete(route, "probe", {});
        const without = await call(single.base, { method: route.method, path, body: {} });
        const guessed = await call(single.base, {
          method: route.method,
          path,
          body: { casePassword: wrong() },
        });
        if (without.status !== guessed.status) found.add(route.key);
      }
      expect(probed).toBeGreaterThan(280);
      const listed = [...Object.keys(GUESS), ...Object.keys(NOT_A_GUESS)];
      expect(
        [...found].filter((k) => !listed.includes(k)),
        "say how to guess at these, in GUESS",
      ).toEqual([]);
      expect(Object.keys(NOT_A_GUESS).filter((k) => !found.has(k))).toEqual([]);
      expect(found.size).toBeGreaterThan(9);
    },
    timeBudget(60_000),
  );

  it(
    "answers 429 with Retry-After to a caller who keeps guessing",
    async () => {
      const never: string[] = [];
      const silent: string[] = [];
      for (const [key, guess] of Object.entries(GUESS)) {
        const server = guess.team ? team : single;
        let limited = false;
        for (let i = 0; i < GUESSES && !limited; i++) {
          const res = await call(server.base, guess.make());
          expect(succeeded(res), `${key} accepted a wrong guess: ${res.status}`).toBe(false);
          if (res.status !== 429) continue;
          limited = true;
          if (!(Number(res.headers["retry-after"]) >= 1)) silent.push(key);
        }
        if (!limited) never.push(key);
      }
      expect(silent, "429 with no Retry-After").toEqual([]);
      expect(never.sort()).toEqual(Object.keys(NEVER_429).sort());
    },
    timeBudget(60_000),
  );
});
