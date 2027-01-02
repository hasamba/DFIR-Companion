// Requests a route needs that no field name leads to: a body with a shape of its own, an id of
// something the case does not hold yet, or a path outside the case. A route that still gets no 2xx
// stays in the ledger's unjudged list.
import { join } from "node:path";
import { pollFor } from "../helpers/poll.js";
import type { Call } from "./routeContractHarness.js";
import { MARKER, type Ids } from "./routeContractSeed.js";

/** A reply, read only for the id the next request needs. */
interface Reply {
  id?: string;
  boundary?: Reply;
  location?: Reply;
  hunt?: Reply;
  saved?: Reply;
  checkpoint?: Reply;
  profile?: Reply;
  [field: string]: unknown;
}

/** One request of the setup, answered with its parsed JSON ({} when it is not JSON). */
export type Send = (method: string, path: string, body?: unknown) => Promise<Reply>;
type Extra = (ids: Ids, send: Send) => Call | Promise<Call>;

const WHEN = "2026-05-14T12:10:00.000Z";
const CASE = "/cases/:id";
const call = (method: string, path: string, body?: unknown): Call => ({ method, path, body });
const HUNT = 'severity = "High"';
const first = (value: unknown): Reply | undefined =>
  (Array.isArray(value) ? value : (Object.values(value as object).find(Array.isArray) as unknown[]))?.[0] as
    Reply | undefined;

const boundary = async (send: Send): Promise<string | undefined> => {
  const made = await send("POST", `${CASE}/remediation`, {
    host: MARKER,
    artifact: { kind: "domain", value: "evil.example" },
    remediatedAt: WHEN,
  });
  return made.id ?? made.boundary?.id ?? first(await send("GET", `${CASE}/remediation`))?.id;
};
const location = (send: Send, kind: string, body: object) =>
  send("POST", `${CASE}/${kind}`, { host: MARKER, ...body }).then(
    async (made) => made.id ?? first(await send("GET", `${CASE}/${kind}`))?.id,
  );
const saved = async (send: Send): Promise<string | undefined> => {
  const made = await send("POST", `${CASE}/hunt-query/saved`, {
    name: "alpha",
    query: HUNT,
    dataset: "forensic",
  });
  return made.id ?? made.hunt?.id ?? made.saved?.id;
};
const items = (ids: Ids) => [{ kind: "event", ref: ids.eventId, reason: "other", note: "alpha" }];
const builtin = async (send: Send, list: string): Promise<string | undefined> =>
  first(await send("GET", list))?.id;
const sigma = {
  yaml: "title: alpha\nlogsource:\n  product: windows\ndetection:\n  s:\n    EventID: 4625\n  condition: s\n",
};
const handoff = async (send: Send): Promise<string | undefined> => {
  const made = await send("POST", `${CASE}/handoff/checkpoints`, { note: "alpha", author: "alice" });
  return made.id ?? made.checkpoint?.id ?? first(await send("GET", `${CASE}/handoff/checkpoints`))?.id;
};

export const EXTRA: Readonly<Record<string, Extra>> = {
  "GET /templates/:id": async (_, send) => call("GET", `/templates/${await builtin(send, "/templates")}`),
  "GET /report-templates/:id": async (_, send) =>
    call("GET", `/report-templates/${await builtin(send, "/report-templates")}`),
  "GET /dashboard-views/:id": async (_, send) =>
    call("GET", `/dashboard-views/${await builtin(send, "/dashboard-views")}`),
  "GET /incident-types/:id": async (_, send) =>
    call("GET", `/incident-types/${await builtin(send, "/incident-types")}`),
  [`POST ${CASE}/incident-type`]: async (_, send) =>
    call("POST", `${CASE}/incident-type`, { typeId: await builtin(send, "/incident-types") }),
  "GET /global/iocs": () => call("GET", "/global/iocs?q=evil.example"),
  "GET /client-profiles/:pid": async (_, send) => {
    const made = await send("POST", "/client-profiles", { name: "alpha", domains: ["tango.example"] });
    return call("GET", `/client-profiles/${made.id ?? made.profile?.id}`);
  },
  [`GET ${CASE}/report/:file`]: () => call("GET", `${CASE}/report/report.md`),
  [`GET ${CASE}/report-versions/diff`]: (ids) =>
    call("GET", `${CASE}/report-versions/diff?from=${ids.versionId}&to=${ids.versionId}`),
  [`GET ${CASE}/analysis-runs/compare`]: (ids) =>
    call("GET", `${CASE}/analysis-runs/compare?from=${ids.runId}&to=${ids.runId}`),
  [`GET ${CASE}/ioc-attribution/impact`]: () =>
    call("GET", `${CASE}/ioc-attribution/impact?value=evil.example&label=none`),
  [`GET ${CASE}/super-timeline.csv`]: () => call("GET", `${CASE}/super-timeline.csv?columns=description`),
  [`GET ${CASE}/indicator-check/rows`]: async (_, send) => {
    await send("POST", `${CASE}/indicator-check`, { list: "evil.example" });
    // The check runs as a job, and its rows answer once it has ended.
    await pollFor("the indicator check to end", async () => {
      const rows = await send("GET", `${CASE}/indicator-check/rows?value=0`);
      return rows.error ? null : true;
    });
    return call("GET", `${CASE}/indicator-check/rows?value=0`);
  },
  [`POST ${CASE}/indicator-check`]: () => call("POST", `${CASE}/indicator-check`, { list: "evil.example" }),
  [`POST ${CASE}/super-timeline/label`]: async (_, send) => {
    const page = await send("GET", `${CASE}/super-timeline`);
    return call("POST", `${CASE}/super-timeline/label`, { eventId: first(page)?.id, labels: [] });
  },
  [`POST ${CASE}/super-timeline/promote`]: async (_, send) => {
    const page = await send("GET", `${CASE}/super-timeline`);
    return call("POST", `${CASE}/super-timeline/promote`, { eventIds: [first(page)?.id] });
  },
  [`POST ${CASE}/lateral-path-dismissals`]: () =>
    call("POST", `${CASE}/lateral-path-dismissals`, { hostIds: [MARKER, "ZULU-VICTOR-DC08"] }),
  [`POST ${CASE}/false-positive/batch`]: (ids) =>
    call("POST", `${CASE}/false-positive/batch`, { items: items(ids) }),
  [`POST ${CASE}/false-positive/preview`]: (ids) =>
    call("POST", `${CASE}/false-positive/preview`, { items: items(ids) }),
  [`PATCH ${CASE}/findings/:findingId/outcome`]: () =>
    call("PATCH", `${CASE}/findings/f1/outcome`, { execution: "observed" }),
  [`POST ${CASE}/remediation`]: () =>
    call("POST", `${CASE}/remediation`, {
      host: MARKER,
      artifact: { kind: "domain", value: "evil.example" },
      remediatedAt: WHEN,
    }),
  [`DELETE ${CASE}/remediation/:bid`]: async (_, send) =>
    call("DELETE", `${CASE}/remediation/${await boundary(send)}`),
  [`POST ${CASE}/remediation/:bid/verify`]: async (_, send) =>
    call("POST", `${CASE}/remediation/${await boundary(send)}/verify`, {}),
  [`PATCH ${CASE}/remediation/:bid/status`]: async (_, send) =>
    call("PATCH", `${CASE}/remediation/${await boundary(send)}/status`, { status: "unreviewed" }),
  [`DELETE ${CASE}/sensitive-locations/:lid`]: async (_, send) =>
    call(
      "DELETE",
      `${CASE}/sensitive-locations/${await location(send, "sensitive-locations", { kind: "file", path: "C:\\alpha" })}`,
    ),
  [`POST ${CASE}/sensitive-locations`]: () =>
    call("POST", `${CASE}/sensitive-locations`, { host: MARKER, kind: "file", path: "C:\\bravo" }),
  [`DELETE ${CASE}/served-locations/:lid`]: async (_, send) =>
    call(
      "DELETE",
      `${CASE}/served-locations/${await location(send, "served-locations", { urlPrefix: "/bravo", localRoot: "/srv/bravo" })}`,
    ),
  [`POST ${CASE}/custody`]: () =>
    call("POST", `${CASE}/custody`, {
      event: "accessed",
      artifactPath: join(import.meta.dirname, "routeBudgetExtra.ts"),
    }),
  [`POST ${CASE}/hunt-outcomes/report`]: () =>
    call("POST", `${CASE}/hunt-outcomes/report`, { query: "alpha", outcome: "nothing" }),
  [`POST ${CASE}/sigma/compile`]: () => call("POST", `${CASE}/sigma/compile`, sigma),
  [`POST ${CASE}/sigma/dry-run`]: () => call("POST", `${CASE}/sigma/dry-run`, sigma),
  [`POST ${CASE}/hunt-query/validate`]: () =>
    call("POST", `${CASE}/hunt-query/validate`, { query: HUNT, dataset: "forensic" }),
  [`POST ${CASE}/hunt-query/execute`]: () =>
    call("POST", `${CASE}/hunt-query/execute`, { query: HUNT, dataset: "forensic" }),
  [`POST ${CASE}/hunt-query/saved`]: () =>
    call("POST", `${CASE}/hunt-query/saved`, { name: "bravo", query: HUNT, dataset: "forensic" }),
  [`PUT ${CASE}/hunt-query/saved/:huntId`]: async (_, send) =>
    call("PUT", `${CASE}/hunt-query/saved/${await saved(send)}`, {
      name: "bravo",
      query: HUNT,
      dataset: "forensic",
    }),
  [`DELETE ${CASE}/hunt-query/saved/:huntId`]: async (_, send) =>
    call("DELETE", `${CASE}/hunt-query/saved/${await saved(send)}`),
  [`POST ${CASE}/containment`]: () =>
    call("POST", `${CASE}/containment`, {
      kind: "host",
      name: MARKER,
      to: "network-isolated",
      at: WHEN,
      note: "alpha",
    }),
  [`POST ${CASE}/attribution-assertions`]: () =>
    call("POST", `${CASE}/attribution-assertions`, {
      tier: "cluster",
      label: "alpha",
      sources: "alpha",
      alternatives: "bravo",
      analystAssessment: "alpha",
    }),
  [`GET ${CASE}/handoff/checkpoints/:cid`]: async (_, send) =>
    call("GET", `${CASE}/handoff/checkpoints/${await handoff(send)}`),
};
