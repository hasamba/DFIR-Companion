// GUARDRAIL: in team mode, nobody changes or configures anything they were not given.
//
// Three callers press every route in the inventory and every /auth route: a stranger with no
// session, a signed-in member with no role, and a member who may only read one case. Both members
// send a valid CSRF token, so a refusal is the authorization and not the CSRF check. What each may
// do is written out here and not derived from auth/policy.ts: widening the policy must not widen the
// expectation. teamModeUnauthenticatedSweep.test.ts covers the stranger on the built app.
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { pollFor, timeBudget } from "../helpers/poll.js";
import { IMPORT_SAMPLES } from "./importSamples.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  allRoutes,
  call,
  changes,
  quiet,
  handlerSources,
  isCaseRoute,
  succeeded,
  tree,
  type Route,
} from "./routeContractHarness.js";
import { concrete } from "./routeContractSeed.js";

const CASE_ID = "team-case";
const STATIC = /^\/(js|css|vendor|geo-tiles)(\/|$)/;
type Actor = "stranger" | "outsider" | "reader";

// Each entry is "route status". Any other route, or another status, fails.
const ANYONE_WRITES = [
  "POST /auth/bootstrap 409", // token-gated, and refused once an administrator exists
];
const MEMBER_WRITES = [
  ...ANYONE_WRITES,
  "POST /cases 400", // any member may open a case
  "POST /cases/import/encrypted 400", // and bring one in, with its passphrase
  "POST /cases/import/zip 400",
  "DELETE /cloud-accounts/:accountId 404", // the route answers only for accounts of cases they write
  "POST /cloud-accounts/delete 400",
];
const MAY_WRITE: Readonly<Record<Actor, readonly string[]>> = {
  stranger: ANYONE_WRITES,
  outsider: MEMBER_WRITES,
  reader: [
    ...MEMBER_WRITES,
    "POST /cases/:id/export/encrypted 400", // reading includes taking a copy out
    "POST /cases/:id/report 200",
    "POST /cases/:id/lock 200", // forgets this browser's own unlock
    "POST /cases/:id/unlock 200",
  ],
};
/** What writing a report leaves behind. */
const A_READER_EXPORT = /^[+-]?(reports|state\/report-versions|state\/analysis-runs|metadata\/activity)/;
const PUBLIC_READS = [
  "GET /admin 302",
  "GET /auth/me 200",
  "GET /auth/oidc/callback 404", // not set up
  "GET /auth/oidc/start 404",
  "GET /health 200",
  "GET /login 200",
];
/** What any signed-in member may read: their own session, shared catalogues, and lists cut to their cases. */
const MEMBER_READS: readonly string[] = [
  ...PUBLIC_READS.filter((r) => !r.startsWith("GET /admin")),
  "GET / 302",
  "GET /admin 200",
  "GET /ai-agent/rules 200",
  "GET /ai-agent/sweeps 200",
  "GET /api/jobs 200",
  "GET /api/next-case-id 200",
  "GET /attack/matrix 200",
  "GET /auth/directory 200",
  "GET /auth/service-tokens 200",
  "GET /auth/sessions 200",
  "GET /bundles 200",
  "GET /captures/recent 200",
  "GET /cases 200",
  "GET /client-profiles 200",
  "GET /cloud-accounts 200",
  "GET /dashboard 200",
  "GET /dashboard-views 200",
  "GET /dashboard-views/:id 404",
  "GET /enrich-health 200",
  "GET /global/iocs 404",
  "GET /hunt-library 200",
  "GET /hunt-library/export 200",
  "GET /incident-types 200",
  "GET /incident-types/:id 404",
  "GET /manifest.webmanifest 200",
  "GET /mobile 200",
  "GET /report-templates 200",
  "GET /report-templates/:id 404",
  "GET /server-sets 200",
  "GET /sw.js 200",
  "GET /templates 200",
  "GET /templates/:id 404",
  "GET /tools/status 200",
];
const MAY_READ: Readonly<Record<Actor, readonly string[]>> = {
  stranger: PUBLIC_READS,
  outsider: MEMBER_READS,
  reader: [...MEMBER_READS, "GET /api/jobs/:id 200"],
};

describe("team mode", () => {
  let server: ContractServer;
  const headers: Record<Actor, Record<string, string>> = { stranger: {}, outsider: {}, reader: {} };
  const known = new Set(allRoutes().map((r) => r.key));
  const routes: Route[] = [
    ...allRoutes(),
    ...[...handlerSources().keys()]
      .filter((key) => /^\w+ \/(auth|admin|login)(\/|$)/.test(key) && !known.has(key))
      .map((key) => ({ key, method: key.split(" ")[0], path: key.split(" ")[1] })),
  ].filter((r) => !STATIC.test(r.path));

  /** Real ids for the walk: an unknown one answers 404 before any rule is asked. */
  const ids: Record<string, string> = {};
  /** Answers that named a case to a member who has no role on it. */
  const named = new Set<string>();

  async function signIn(username: string, password: string, path = "/auth/local/login", extra = {}) {
    const res = await call(server.base, { method: "POST", path, body: { username, password, ...extra } });
    if (!succeeded(res)) throw new Error(`${username}: ${res.status} ${res.body}`);
    const cookie = [res.headers["set-cookie"] ?? []].flat().map((c) => c.split(";")[0]);
    const { csrfToken } = JSON.parse(res.body) as { csrfToken: string };
    return { cookie: cookie.join("; "), "x-dfir-csrf": csrfToken };
  }

  beforeAll(async () => {
    const bootstrapToken = randomUUID();
    server = await startContractServer({
      env: {
        DFIR_AUTH_MODE: "team",
        DFIR_AUTH_BOOTSTRAP_TOKEN: bootstrapToken,
        DFIR_AUTH_COOKIE_SECURE: "false",
        DFIR_HTTPS: "off",
      },
    });
    const secret = randomUUID();
    const admin = await signIn("alice", secret, "/auth/bootstrap", { bootstrapToken, displayName: "A" });
    const send = async (method: string, path: string, body: unknown) => {
      const res = await call(server.base, { method, path, body, headers: admin });
      if (!succeeded(res)) throw new Error(`${path}: ${res.status} ${res.body}`);
      return res.body;
    };
    await send("POST", "/cases", { caseId: CASE_ID, name: "n", investigator: "alice", aiProvider: null });
    const token = { scope: "case", caseId: CASE_ID, name: "n", permissions: ["read"] };
    ids.tokenId = (JSON.parse(await send("POST", "/auth/service-tokens", token)) as { id: string }).id;
    const sample = IMPORT_SAMPLES.find((x) => x.kind === "siem")!;
    const text = sample.render([{ host: "ALPHA-DC01", addr: "203.0.113.7", minute: 0 }]);
    await send("POST", `/cases/${CASE_ID}/import`, { filename: sample.file, text });
    ids.jobId = await pollFor("the import job", async () => {
      const res = await call(server.base, {
        method: "GET",
        path: `/api/jobs?caseId=${CASE_ID}`,
        headers: admin,
      });
      const { jobs } = JSON.parse(res.body) as { jobs: { id: string; status: string }[] };
      return jobs.some((j) => /queued|running|waiting/.test(j.status)) ? null : (jobs[0]?.id ?? null);
    });
    await quiet(join(server.casesRoot, CASE_ID), 1_000);
    for (const [actor, username] of [
      ["outsider", "bob"],
      ["reader", "carol"],
    ] as const) {
      const made = await send("POST", "/auth/users", {
        username,
        password: secret,
        displayName: username,
        globalRole: "member",
      });
      if (actor === "reader") {
        const { identityId, user, identity } = JSON.parse(made);
        const id = identityId ?? user?.identityId ?? identity?.identityId ?? JSON.parse(made).id ?? user?.id;
        await send("PUT", `/auth/cases/${CASE_ID}/roles/${id}`, { role: "reader" });
        // The role routes are asked about the reader's own role on the case they can read.
        Object.assign(ids, { caseId: CASE_ID, identityId: id });
      }
      headers[actor] = await signIn(username, secret);
    }
    const mine = await call(server.base, {
      method: "GET",
      path: `/cases/${CASE_ID}/lock-status`,
      headers: headers.reader,
    });
    if (!succeeded(mine)) throw new Error(`the reader cannot read the case: ${mine.status} ${mine.body}`);
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  /** The routes among `which` that did not answer this caller 401 or 403. */
  async function letIn(actor: Actor, which: readonly Route[]): Promise<string[]> {
    const open: string[] = [];
    for (const route of which) {
      const path = route.path.startsWith("/api/jobs/:id")
        ? route.path.replace(":id", ids.jobId)
        : concrete(route, CASE_ID, ids);
      const res = await call(server.base, {
        method: route.method,
        path,
        body: route.method === "GET" ? undefined : {},
        // Signing out would end the session the rest of the walk stands on.
        headers:
          route.path === "/auth/logout" || route.path === "/auth/sessions/others" ? {} : headers[actor],
      });
      // A case the caller has no role on is answered as if it did not exist.
      const hidden = res.status === 404 && /case not found or access denied|unknown job/.test(res.body);
      if (actor === "outsider" && succeeded(res) && res.body.includes(CASE_ID)) named.add(route.key);
      if (res.status !== 401 && res.status !== 403 && !hidden) open.push(`${route.key} ${res.status}`);
    }
    return open.sort();
  }

  const writes = routes.filter((r) => r.method !== "GET");
  const reads = routes.filter((r) => r.method === "GET");

  for (const actor of ["stranger", "outsider", "reader"] as const) {
    it(
      `lets a ${actor} change only what is written out for them`,
      async () => {
        const folder = join(server.casesRoot, CASE_ID);
        const before = tree(folder);
        expect(await letIn(actor, writes)).toEqual([...MAY_WRITE[actor]].sort());
        const changed = changes(before, tree(folder));
        expect(actor === "reader" ? changed.filter((c) => !A_READER_EXPORT.test(c)) : changed).toEqual([]);
        expect(writes.length).toBeGreaterThan(420);
      },
      timeBudget(60_000),
    );

    it(
      `shows a ${actor} no setting or case beyond what is written out for them`,
      async () => {
        // A reader may read their one case; its routes are not listed one by one.
        const asked = actor === "reader" ? reads.filter((r) => !isCaseRoute(r)) : reads;
        expect(await letIn(actor, asked)).toEqual([...MAY_READ[actor]].sort());
        expect(asked.length).toBeGreaterThan(actor === "reader" ? 70 : 270);
        expect([...named]).toEqual([]);
      },
      timeBudget(60_000),
    );
  }
});
