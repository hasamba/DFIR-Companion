// A case open, closed and archived, each with the same contents, and what one request of each changed.
import { join } from "node:path";
import { timeBudget } from "../helpers/poll.js";
import { requestFieldNames } from "./routeInputHarness.js";
import type { GuardOptions } from "./guardServer.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  allRoutes,
  call,
  changes,
  handlerSources,
  idle,
  isCaseRoute,
  quiet,
  succeeded,
  tree,
  type Route,
} from "./routeContractHarness.js";
import { candidates, caseIdFields, namesACase, request, seedCase, type Ids } from "./routeContractSeed.js";

/** The only files a request may change on a case it leaves frozen, or on a read. */
export const ALLOWED_WRITES: Readonly<Record<string, { files: RegExp; why: string }>> = {
  "POST /cases/:id/report": {
    files: /^(reports\/|state\/(report-versions|analysis-runs)\/|metadata\/activity\.jsonl$)/,
    why: "an export: writes the report, its version and run record",
  },
  "POST /cases/:id/export/encrypted": { files: /^metadata\/custody/, why: "an export is a custody event" },
  "GET /cases/:id/export/redacted": { files: /^metadata\/custody/, why: "an export is a custody event" },
  "DELETE /cases/:id/push-token": { files: /^state\/push-token\.json$/, why: "revoking a push key" },
  "GET /cases/:id/custody/verify": { files: /^metadata\/activity\.jsonl$/, why: "the check is logged" },
};

export function frozenCases() {
  let server: ContractServer;
  const sources = handlerSources();
  const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
  const cases = new Map<string, Ids>();
  // An archived case lives under _archived/; a route that moved it back shows as the whole tree lost.
  const moved = new Set<string>();
  const home = (caseId: string) =>
    moved.has(caseId) ? join(server.casesRoot, "_archived", caseId) : join(server.casesRoot, caseId);
  // Anything written where the case used to be is a change too: a ghost folder beside the archive.
  const ghost = (caseId: string, files: Map<string, string>) => {
    if (moved.has(caseId))
      for (const [path, hash] of tree(join(server.casesRoot, caseId))) files.set(`ghost/${path}`, hash);
    return files;
  };
  const folder = (caseId: string) => ghost(caseId, tree(home(caseId)));
  const settled = async (caseId: string) => ghost(caseId, await quiet(home(caseId), 40));

  async function start(caseIds: readonly ("open" | "closed" | "archived")[], options: GuardOptions = {}) {
    server = await startContractServer(options);
    for (const caseId of caseIds) cases.set(caseId, await seedCase(server, caseId));
    const status = async (method: string, path: string, body: unknown) => {
      const res = await call(server.base, { method, path, body });
      if (!succeeded(res)) throw new Error(`${path}: ${res.status} ${res.body.slice(0, 200)}`);
    };
    for (const caseId of caseIds.filter((c) => c !== "open"))
      await status("PATCH", `/cases/${caseId}/status`, { status: "closed" });
    // Without removeFromList the archive is only a zip, and the case stays a merely closed one.
    if (caseIds.includes("archived")) {
      // The seeded case's runs first: a run still at work holds files, and the move needs none held.
      await idle(server, "archived");
      const res = await call(server.base, {
        method: "POST",
        path: "/cases/archived/archive",
        body: { removeFromList: true },
      });
      // The archive answers 200 when only the move failed, so the status alone proves nothing.
      const { removedFromList, removeFromListError } = JSON.parse(res.body) as Record<string, unknown>;
      if (removedFromList !== true)
        throw new Error(`the case was not moved: ${res.status} ${String(removeFromListError)}`);
      moved.add("archived");
    }
    for (const caseId of caseIds) await idle(server, caseId);
  }

  /** Every request the walk makes of one route about one case. */
  function asking(route: Route, caseId: string) {
    const ids = cases.get(caseId)!;
    if (isCaseRoute(route))
      return candidates(route, sources, all, ids).map((b) => request(route, caseId, ids, b));
    const named = Object.fromEntries(caseIdFields(all).map((f) => [f, caseId]));
    const query = `?${caseIdFields(all)
      .map((f) => `${f}=${caseId}`)
      .join("&")}`;
    return candidates(route, sources, all, ids, named).map((b) => {
      const c = request(route, caseId, ids, b);
      return route.method === "GET" ? c : { ...c, path: c.path + query };
    });
  }

  /** The part of `made` that no allowance covers. */
  function unexplained(key: string, made: string[]): string[] {
    const allowed = ALLOWED_WRITES[key];
    return allowed ? made.filter((p) => !allowed.files.test(p.replace(/^[+-]/, ""))) : made;
  }

  return {
    start,
    timeout: timeBudget(60_000),
    stop: () => server?.stop(),
    server: () => server,
    routes: allRoutes(),
    aboutACase: (r: Route) => isCaseRoute(r) || namesACase(sources.get(r.key) ?? ""),
    asking,
    folder,
    settled,
    changed: (caseId: string, before: Map<string, string>) => changes(before, folder(caseId)),
    unexplained,
  };
}
