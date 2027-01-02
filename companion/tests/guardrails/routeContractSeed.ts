// A case with something in it to change, the ids of what it holds, and a body each route accepts.
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { IMPORT_SAMPLES } from "./importSamples.js";
import type { GuardServer } from "./guardServer.js";
import { call, idle, quiet, succeeded, type Route } from "./routeContractHarness.js";

/** In the evidence of every seeded case and nowhere else: an answer that holds it shows the case. */
export const MARKER = "ZULU-VICTOR-DC07";

export type Ids = Readonly<Record<string, string>>;

export async function seedCase(server: GuardServer, caseId: string): Promise<Ids> {
  await server.createCase(caseId);
  const winlog = IMPORT_SAMPLES.find((s) => s.kind === "siem")!;
  const rows = [0, 1, 2].map((minute) => ({ host: MARKER, addr: `203.0.113.${minute + 5}`, minute }));
  await server.importText(caseId, winlog, winlog.render(rows));
  const post = async (path: string, body: unknown): Promise<string> => {
    let res = await call(server.base, { method: "POST", path: `/cases/${caseId}${path}`, body });
    // 499: the run an import starts by itself came later and replaced this one. Ask again.
    for (let i = 0; i < 5 && res.status === 499; i++)
      res = await call(server.base, { method: "POST", path: `/cases/${caseId}${path}`, body });
    if (!succeeded(res)) throw new Error(`seed ${path}: ${res.status} ${res.body.slice(0, 200)}`);
    const made = JSON.parse(res.body) as { id?: string };
    return made.id ?? "p1";
  };
  const when = "2026-05-14T12:10:00.000Z";
  const ids: Record<string, string> = {
    eventId: await post("/events", { timestamp: when, description: `logon on ${MARKER}`, severity: "High" }),
    iocId: await post("/iocs", { type: "domain", value: "evil.example", description: MARKER }),
    entryId: await post("/notebook", { text: `${MARKER} note` }),
    commentId: await post("/comments", { targetType: "case", targetId: caseId, text: `${MARKER} comment` }),
  };
  // A finding, a second opinion on it, and one of each thing a route addresses by id.
  await call(server.base, { method: "POST", path: `/cases/${caseId}/ai-control`, body: { enabled: true } });
  await idle(server, caseId);
  await post("/synthesize", {});
  ids.findingId = "f1";
  ids.eid = ids.eventId;
  ids.stepId = "edr";
  ids.class = "execution";
  await post("/tags", { targetType: "event", targetId: ids.eventId, label: "starred" });
  ids.tagId = await post("/tags", { targetType: "finding", targetId: "f1", label: "alpha" });
  ids.hid = await post("/hypotheses", { title: "alpha" });
  ids.taskId = await post("/playbook", { title: "alpha" });
  ids.windowId = await post("/dwell-windows", {
    label: "alpha",
    start: when,
    end: "2026-05-14T13:00:00.000Z",
  });
  await post("/second-opinion", {});
  await post("/report", {});
  const get = async (path: string): Promise<unknown> =>
    JSON.parse((await call(server.base, { method: "GET", path: `/cases/${caseId}${path}` })).body);
  const first = (value: unknown): string => {
    const list = Array.isArray(value) ? value : Object.values(value as object).find(Array.isArray);
    return (list as { id?: string; versionId?: string; runId?: string }[] | undefined)?.[0]?.id ?? "p1";
  };
  ids.versionId = first(await get("/report-versions"));
  ids.runId = first(await get("/analysis-runs"));
  ids.sid = first(await get("/sessions"));
  await idle(server, caseId);
  await call(server.base, { method: "POST", path: `/cases/${caseId}/ai-control`, body: { enabled: false } });
  await new Promise((done) => setTimeout(done, 600)); // the deferred run has fired
  await quiet(join(server.casesRoot, caseId), 300);
  await writeFile(join(server.casesRoot, caseId, "imports", "marker.txt"), MARKER);
  await mkdir(join(server.casesRoot, caseId, "reports"), { recursive: true });
  return ids;
}

const WHEN = "2026-05-14T12:00:00.000Z";

/** A plausible value for a field, judged by its name alone, so a new field gets one too. */
export function plausible(field: string, ids: Ids): unknown {
  const named = ids[field];
  if (named) return named;
  if (/^(ids|eventIds|findingIds|iocIds|entityIds|linkedEntityIds)$/.test(field))
    return [ids.eventId ?? "p1"];
  if (/(^|[a-z])(Ids|List|Names|Paths|Hosts|Tags|Items|Rows|Values|Fields|Domains|Labels)$/.test(field))
    return ["alpha"];
  if (
    /^(ids|tags|hosts|items|rows|values|artifacts|clients|steps|marks|entries|sources|kinds|order)$/.test(
      field,
    )
  )
    return ["alpha"];
  if (
    /^(enabled|force|confirm|remember|ai|apply|include|dryRun|all|unmasked|acknowledge)|^include|^is[A-Z]/.test(
      field,
    )
  )
    return true;
  if (
    /(limit|offset|count|minutes|hours|days|port|max|min|revision|page|size|interval|seconds|Ms)$/i.test(
      field,
    )
  )
    return 5;
  if (/^(from|to|start|end|since|until|timestamp|time|at)$|(At|Time|Date)$/.test(field)) return WHEN;
  if (/^severity$/i.test(field)) return "High";
  if (/^status$/.test(field)) return "open";
  if (/^ip$|Ip$/.test(field)) return "203.0.113.5";
  if (/url$/i.test(field)) return "https://tango.example/x";
  if (/^(text|csv|content|log)$/.test(field)) return "timestamp,message\n2026-05-14T12:00:00Z,alpha\n";
  if (/^filename$|FileName$|Filename$/.test(field)) return "alpha.csv";
  if (/base64$|^data$/i.test(field)) return "YWxwaGE=";
  if (/^password$/i.test(field)) return "alpha-password-1";
  if (/eventId/i.test(field)) return ids.eventId ?? "p1";
  if (/iocId/i.test(field)) return ids.iocId ?? "p1";
  return "alpha";
}

/** The fields a handler's own source reads from the request. */
export function fieldsOf(source: string): string[] {
  const names = new Set<string>();
  for (const m of source.matchAll(/\b(?:body|query|b|q)\??\.([a-zA-Z]\w*)/g)) names.add(m[1]);
  for (const m of source.matchAll(/\b([a-zA-Z]\w*)\?: unknown/g)) names.add(m[1]);
  return [...names];
}

const bodyFrom = (fields: readonly string[], ids: Ids): Record<string, unknown> =>
  Object.fromEntries(fields.map((f) => [f, plausible(f, ids)]));

export const concrete = (route: Route, caseId: string, ids: Ids): string =>
  route.path
    .replace(/:id(?=\/|\.|$)/, caseId)
    .replace(/:([A-Za-z]+)(\([^)]*\))?\??/g, (_, name: string) => ids[name] ?? "p1");

const query = (body: Record<string, unknown>): string => {
  const pairs = Object.entries(body).map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`);
  return pairs.length ? `?${pairs.join("&")}` : "";
};

/** One request to a route: a read carries the fields in its query, a write in its body. */
export function request(route: Route, caseId: string, ids: Ids, body: Record<string, unknown>) {
  const path = concrete(route, caseId, ids);
  return route.method === "GET"
    ? { method: "GET", path: path + query(body) }
    : { method: route.method, path, body };
}

/** The bodies to try, the likeliest first. `all` is every field any handler reads. */
export function candidates(
  route: Route,
  sources: Map<string, string>,
  all: readonly string[],
  ids: Ids,
  extra: Record<string, unknown> = {},
): Record<string, unknown>[] {
  const own = bodyFrom(fieldsOf(sources.get(route.key) ?? ""), ids);
  const hint = HINTS[route.key]?.(ids);
  // Every import route takes a file's text and name; the text is read elsewhere than the handler.
  const file = { text: plausible("text", ids), filename: "alpha.csv" };
  // assetHost is refused by all but two import routes, and would hide the rest of the body.
  const rest = bodyFrom(
    all.filter((f) => f !== "assetHost"),
    ids,
  );
  const list = [...(hint ? [hint] : []), own, {}, file, rest];
  // A route that reads no field has the same body several times over; send it once.
  return [...new Map(list.map((b) => ({ ...b, ...extra })).map((b) => [JSON.stringify(b), b])).values()];
}

const when = { from: "2026-05-14T11:00:00.000Z", to: WHEN };
const hosts = { canonical: MARKER, other: "ZULU-VICTOR-DC08" };
const event = { timestamp: WHEN, description: "alpha" };

/**
 * Bodies the field names alone do not give. A route that refuses every candidate body is not judged;
 * add its body here. The AI test fails until a new POST route is judged or listed there.
 */
export const HINTS: Readonly<Record<string, (ids: Ids) => Record<string, unknown>>> = {
  // The browser extension's upload: the one write outside /cases/:id that names its case in the body.
  "POST /captures": () => ({
    imageBase64:
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
    url: "https://tango.example/x",
    tabTitle: "alpha",
    timestamp: "2026-05-14T12:00:00.000Z",
    triggerType: "manual",
  }),
  "POST /cases/:id/events": () => event,
  "POST /cases/:id/ioc-exclude": () => ({ match: "exact", pattern: "evil.example", value: "evil.example" }),
  "POST /cases/:id/presidio-pending/suppress": () => ({ value: "alpha" }),
  "POST /cases/:id/false-positive/suggest": (ids) => ({ kind: "event", ref: ids.eventId, ai: true }),
  "POST /cases/:id/false-positive/preview": (ids) => ({ items: [{ kind: "event", ref: ids.eventId }] }),
  "PATCH /cases/:id/findings/:findingId/workflow": () => ({ status: "in_progress" }),
  "PUT /cases/:id/main-source": () => ({ override: "velociraptor" }),
  "POST /cases/:id/simulation-override": () => ({ treatAsReal: true }),
  "PUT /cases/:id/ioc-attribution": () => ({ value: "evil.example", label: "attacker" }),
  "POST /cases/:id/remediation": () => ({
    host: MARKER,
    artifact: { kind: "domain", value: "evil.example" },
    at: WHEN,
  }),
  "POST /cases/:id/served-locations": () => ({ host: MARKER, urlPrefix: "/alpha", localRoot: "/srv/alpha" }),
  "POST /cases/:id/sensitive-locations": () => ({ host: MARKER, path: "C:\\alpha" }),
  "POST /cases/:id/intel-retirement/:findingId": () => ({ decision: "keep" }),
  "PUT /cases/:id/playbook/control": () => ({ useTemplates: true }),
  "PATCH /cases/:id/hypotheses/:hid": () => ({ title: "bravo" }),
  "POST /cases/:id/hypotheses/:hid/exclusions": (ids) => ({ eventId: ids.eventId, reason: "alpha" }),
  "POST /cases/:id/adversary-hints/hunt-technique": () => ({ techniqueId: "T1110" }),
  "POST /cases/:id/watson/mode": () => ({ mode: "auto" }),
  "POST /cases/:id/ai-preview": () => ({ action: "synthesize" }),
  "POST /cases/:id/deep-pass": () => ({ minSeverity: "Low" }),
  "PUT /cases/:id/narrative": () => ({ narrativeTimeline: "alpha" }),
  "PUT /cases/:id/attack-path": () => ({ attackerPath: "alpha" }),
  "PUT /cases/:id/questions/:qid/answer": () => ({ answer: "alpha", status: "answered" }),
  "POST /cases/:id/host-scope/:host": () => ({ to: "suspected", reason: "alpha" }),
  "POST /cases/:id/containment": () => ({ kind: "host", name: MARKER, at: WHEN, action: "isolated" }),
  "PUT /cases/:id/collection-plan/:stepId": () => ({ state: "collected" }),
  "POST /cases/:id/host-duplicates/merge": () => hosts,
  "POST /cases/:id/host-duplicates/dismiss": () => hosts,
  "DELETE /cases/:id/host-duplicates/dismiss": () => hosts,
  "POST /cases/:id/cloud-collect": () => ({ ...when, accountId: "p1" }),
  "POST /cases/:id/starred-report": () => ({}),
  "POST /cases/:id/jev/promote": (ids) => ({ rows: [{ id: ids.eventId }] }),
  "DELETE /cases/:id/asset-overrides/links": () => ({}),
  "POST /cases/:id/asset-overrides/assets": () => ({ type: "host", name: MARKER }),
  "POST /cases/:id/anon-control": () => ({ enabled: true }),
  "POST /cases/:id/iocs": () => ({ type: "domain", value: "tango.example" }),
};

/** Every field name that names a case, harvested from what the handlers read. */
export const caseIdFields = (all: readonly string[]): string[] => all.filter((f) => /case_?ids?$/i.test(f));

/** True when the route's own source reads which case to act on from the request. */
export const namesACase = (source: string): boolean =>
  fieldsOf(source).some((f) => /case_?ids?$/i.test(f)) ||
  /\b(requestVelo|requestServerSet|namedCaseVeloOrNull|namesCase|requireBodyCaseUnlocked)\b/.test(source);
