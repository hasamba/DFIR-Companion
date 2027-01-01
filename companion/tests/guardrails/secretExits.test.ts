// GUARDRAIL: an API key or password from the settings never appears in a response, a log, a file, a URL
// or an error message.
//
// Every *_KEY, *_TOKEN, *_SECRET and *_PASSWORD setting of .env.example gets its own canary, each
// service's URL points at a stub, and every route is asked. The calls fail in the two ways that carry text
// back: a 401 whose body echoes the whole request, and a refused connection. A key that no request ever
// carried was not tested, so it must be listed.
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { CASE, askEveryRoute, seedCase } from "./exitCase.js";
import { closedOrigin, startExitServer, startStub, type ExitServer, type Stub } from "./exitHarness.js";

const ENV_EXAMPLE = readFileSync(new URL("../../.env.example", import.meta.url), "utf8");
const NAMES = [
  ...new Set(
    [...ENV_EXAMPLE.matchAll(/^#?\s*(DFIR_[A-Z0-9_]*_(?:KEY|TOKEN|SECRET|PASSWORD))=/gm)].map((m) => m[1]),
  ),
].sort();

/** Settings with a secret's name that hold no secret. */
const NOT_SECRET: Readonly<Record<string, string>> = {
  DFIR_HTTPS_KEY: "the path of the TLS key file, not the key",
  DFIR_JIRA_PROJECT_KEY: "the short name of a Jira project, e.g. IR",
};
const SECRETS = NAMES.filter((n) => !NOT_SECRET[n]);
// At least 32 characters: the server refuses a shorter chat-platform secret.
const canary = (name: string) =>
  `zzsecret${name.slice(5).replace(/_/g, "").toLowerCase()}9q7`.padEnd(36, "z");

/** Keys no request carried in the drive, each with why. One that is sent fails: delete its line. */
const INBOUND = "checks requests that come in; it is never sent";
const NOT_SENT: Readonly<Record<string, string>> = {
  DFIR_AUTH_BOOTSTRAP_TOKEN: INBOUND,
  DFIR_PUSH_TOKEN: INBOUND,
  DFIR_SLACK_SIGNING_SECRET: INBOUND,
  DFIR_TEAMS_TOKEN: INBOUND,
  DFIR_TELEGRAM_SECRET_TOKEN: INBOUND,
  DFIR_AUTH_OIDC_CLIENT_SECRET: "sent only during a single sign-on login, which the drive does not run",
  DFIR_AI_RECONCILE_KEY: "no AI call succeeds here, so there is no second-opinion result to reconcile",
  DFIR_AI_SECOND_OPINION_KEY: "no AI call succeeds here, so there is no synthesis to ask a second opinion on",
  DFIR_AI_SYNTH_FALLBACK_KEY: "used only after a safety refusal of the first model",
  DFIR_CROWDSTRIKE_SIEM_CLIENT_SECRET: "the NG-SIEM client accepts https only and the stub is http",
  DFIR_MB_KEY: "the legacy name of the key; DFIR_HUNTINGCH_KEY wins when both are set",
};

/** Keys the service only takes in the URL, so a query string is where they belong. */
const IN_URL: Readonly<Record<string, string>> = {
  DFIR_SHODAN_KEY: "the Shodan API takes its key only as ?key=",
  DFIR_GEOIP_KEY: "documented: fills {key} in the URL, else is appended as ?token=",
  DFIR_TELEGRAM_BOT_TOKEN: "the Telegram Bot API takes the token in the URL path",
};

/** The settings that make a key usable: where its service is, and who logs in. */
function settings(origin: string): Record<string, string> {
  const env: Record<string, string> = {
    DFIR_OCR_SEARCH: "off",
    DFIR_LOG_LEVEL: "debug",
    DFIR_ENRICH_RETRIES: "0",
    DFIR_ENRICH_DELAY_MS: "0",
    DFIR_JEV_ENABLED: "1",
    DFIR_JEV_BASE_URL: `${origin}/jev`,
    DFIR_CROWDSTRIKE_CLIENT_ID: "client",
    DFIR_CROWDSTRIKE_SIEM_CLIENT_ID: "client",
    DFIR_CROWDSTRIKE_SIEM_REPOSITORY: "all",
    DFIR_TIMESKETCH_USER: "alice",
    DFIR_JIRA_USER: "alice@acme.example",
    DFIR_JIRA_PROJECT_KEY: "IR",
    DFIR_SERVICENOW_USER: "alice",
    DFIR_NOTION_PARENT_PAGE_ID: "0".repeat(32),
    DFIR_CLICKUP_LIST_ID: "1",
    DFIR_TELEGRAM_CHAT_ID: "1",
    DFIR_TELEGRAM_POLL: "on",
    DFIR_SLACK_SOCKET_MODE: "on",
  };
  for (const service of [
    "CROWDSTRIKE",
    "CROWDSTRIKE_SIEM",
    "MISP",
    "YETI",
    "OPENCTI",
    "NETAPI",
    "IRIS",
    "TIMESKETCH",
    "JIRA",
    "SERVICENOW",
  ])
    env[`DFIR_${service}_${service.startsWith("CROWDSTRIKE") ? "BASE_URL" : "URL"}`] = origin;
  env.DFIR_DEHASHED_BASE_URL = origin;
  env.DFIR_TELEGRAM_API_BASE = origin;
  env.DFIR_GEOIP_URL = `${origin}/geoip/{ip}`;
  env.DFIR_RDAP_URL = origin;
  env.DFIR_HASHLOOKUP_URL = origin;
  for (const role of [
    "AI",
    "AI_SYNTH",
    "AI_SYNTH_FALLBACK",
    "VISION",
    "AI_SECOND_OPINION",
    "AI_RECONCILE",
    "AI_LIGHT",
  ])
    Object.assign(env, {
      [`DFIR_${role}_PROVIDER`]: "openai",
      [`DFIR_${role}_BASE_URL`]: `${origin}/v1`,
      [`DFIR_${role}_MODEL`]: "stub",
    });
  // The providers pace themselves for a real free tier; nothing here needs it.
  for (const m of ENV_EXAMPLE.matchAll(/DFIR_ENRICH_DELAY_MS_[A-Z_]+/g)) env[m[0]] = "0";
  for (const name of SECRETS) env[name] = canary(name);
  return env;
}

const INDICATORS = [
  ["ip", "203.0.113.9"],
  ["domain", "c2.evil.example"],
  ["url", "http://c2.evil.example/a.exe"],
  ["hash", "a".repeat(64)],
  ["process", "rundll32.exe"],
  ["other", "alice@acme.example"],
] as const;

interface Run {
  server: ExitServer;
  stub: Stub;
}

async function drive(failure: "echo" | "refused"): Promise<Run> {
  const stub = await startStub((sent) =>
    // Timesketch reads a token from its login page before it sends the password.
    sent.url.startsWith("/login/") && !sent.body
      ? { status: 200, type: "text/html", body: '<input name="csrf_token" value="t0k3n">' }
      : {
          status: 401,
          body: JSON.stringify({
            error: { message: `refused ${sent.url} ${JSON.stringify(sent.headers)} ${sent.body}` },
          }),
        },
  );
  const origin = failure === "echo" ? stub.origin : await closedOrigin();
  const server = await startExitServer(settings(origin), origin);
  await seedCase(server);
  // Public indicators of every kind: the seeded case holds internal ones, which no lookup is asked about.
  for (const [type, value] of INDICATORS) await server.ask("post", `/cases/${CASE}/iocs`, { type, value });
  const targets = { domains: ["acme.example"], emails: ["alice@acme.example"] };
  await server.ask("put", `/cases/${CASE}/customer-exposure/targets`, targets);
  await server.ask("post", `/cases/${CASE}/customer-exposure/check`, {});
  await server.ask("post", `/cases/${CASE}/enrich-control`, { enabled: true });
  await server.ask("post", `/cases/${CASE}/enrich`, { force: true });
  await server.idle(CASE);
  await askEveryRoute(server, stub, 8);
  return { server, stub };
}

/** A request's text, with a Basic credential read as its service reads it. */
function requestText(s: { url: string; headers: object; body: string }): string {
  const headers = JSON.stringify(s.headers);
  const basic = [...headers.matchAll(/Basic ([A-Za-z0-9+/=]+)/g)].map((m) =>
    Buffer.from(m[1], "base64").toString(),
  );
  return `${s.url}\n${headers}\n${s.body}\n${basic.join("\n")}`;
}

/** Each secret found in the text, plain, URL-encoded or in base64. */
function found(text: string): string[] {
  const lower = text.toLowerCase();
  return SECRETS.filter((name) => {
    const value = canary(name);
    const b64 = Buffer.from(value).toString("base64").replace(/=+$/, "");
    return lower.includes(value) || text.includes(b64);
  });
}

const where = (items: readonly { at: string; text: string }[]) =>
  items.flatMap(({ at, text }) =>
    found(text).map((name) => {
      const i = text.toLowerCase().indexOf(canary(name));
      return `${name} in ${at}: ${text.slice(Math.max(0, i - 160), i + 60)}`;
    }),
  );

describe("no key from the settings comes back out", () => {
  let echo: Run;
  let refused: Run;
  beforeAll(async () => {
    [echo, refused] = await Promise.all([drive("echo"), drive("refused")]);
  }, timeBudget(180_000));
  afterAll(async () => {
    for (const run of [echo, refused]) {
      await run?.server.stop();
      await run?.stub.close();
    }
  });

  const runs = () => [echo, refused];

  it("reads the secret settings from .env.example", () => {
    expect(SECRETS.length).toBeGreaterThan(30);
    expect(Object.keys(NOT_SECRET).filter((n) => !NAMES.includes(n))).toEqual([]);
  });

  it("sends every key to its service, or says why not", () => {
    const carried = new Set(
      runs().flatMap((r) => [...r.stub.sent, ...r.server.elsewhere()].flatMap((s) => found(requestText(s)))),
    );
    expect(SECRETS.filter((n) => !carried.has(n) && !NOT_SENT[n])).toEqual([]);
    expect(Object.keys(NOT_SENT).filter((n) => carried.has(n) || !SECRETS.includes(n))).toEqual([]);
  });

  it("puts no key in a URL", () => {
    const urls = runs().flatMap((r) => [...r.stub.sent, ...r.server.elsewhere()].map((s) => s.url));
    expect(
      urls.flatMap((url) =>
        found(url)
          .filter((n) => !IN_URL[n])
          .map((n) => `${n}: ${url}`),
      ),
    ).toEqual([]);
  });

  it("puts no key in any answer", () => {
    const answers = runs().flatMap((r) => r.server.answers);
    // An answer that never came was not checked. Only a live stream may have none.
    const missing = answers.filter((x) => x.status === 0 && !/stream that stays open/.test(x.text));
    expect(missing.map((x) => `${x.method} ${x.path}: ${x.text}`)).toEqual([]);
    expect(answers.some((a) => a.path === "/settings/env" && a.status === 200)).toBe(true);
    expect(where(answers.map((a) => ({ at: `${a.method} ${a.path} ${a.status}`, text: a.text })))).toEqual(
      [],
    );
  });

  it("writes no key to the console, a log or any file", () => {
    const files = runs().flatMap((r) => r.server.written());
    expect(files.some((f) => /\.log$/.test(f.file) && f.text.length > 1000)).toBe(true);
    expect(where(files.map((f) => ({ at: f.file, text: f.text })))).toEqual([]);
  });
});
