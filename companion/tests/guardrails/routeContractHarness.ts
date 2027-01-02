// What the route-contract tests share: every recorded route, one way to call it, a body it accepts,
// and what a case folder holds. routeContract*.test.ts judge each route by what it DID.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { join, relative, sep } from "node:path";
import { timeBudget, pollBudget, pollFor } from "../helpers/poll.js";
import type { GuardServer } from "./guardServer.js";

export interface Route {
  readonly method: string;
  readonly path: string;
  readonly key: string;
}

const INVENTORY = new URL("../architecture/route-inventory.json", import.meta.url);
const SRC = join(import.meta.dirname, "..", "..", "src");

/** Every route of the recorded table, which routeInventory.test.ts keeps equal to the live router. */
export function allRoutes(): Route[] {
  const { stack } = JSON.parse(readFileSync(INVENTORY, "utf8")) as { stack: string[] };
  const routes = stack.flatMap((entry) => {
    const [, method, paths] = /^ROUTE ([A-Z]+) (.+)$/.exec(entry) ?? [];
    if (!method || method === "_ALL" || method === "HEAD") return [];
    return paths.split(",").map((path) => ({ method, path, key: `${method} ${path}` }));
  });
  // A guard mounted on a list of paths is a line of its own; each route is walked once.
  return [...new Map(routes.map((r) => [r.key, r])).values()];
}
export const isCaseRoute = (r: Route): boolean => r.path.startsWith("/cases/:id");
export const isRead = (r: Route): boolean => r.method === "GET";

const sources = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) return sources(full);
    return name.endsWith(".ts") ? [readFileSync(full, "utf8")] : [];
  });

/** The source text of each registration, from `app.<verb>("path"` to the next registration. */
export function handlerSources(): Map<string, string> {
  const out = new Map<string, string>();
  const re = /\b(?:app|router)\.(get|post|put|patch|delete)\(\s*(["'`])(\/[^"'`]*)\2/g;
  for (const text of sources(SRC)) {
    const found = [...text.matchAll(re)];
    found.forEach((m, i) => {
      const end = found[i + 1]?.index ?? text.length;
      out.set(`${m[1].toUpperCase()} ${m[3]}`, text.slice(m.index, end));
    });
  }
  return out;
}

export interface Reply {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}
export interface Call {
  method: string;
  path: string;
  body?: unknown;
  headers?: Record<string, string>;
  /** For a request that is known to be slow. 8 seconds unless given. */
  timeoutMs?: number;
}

/** node:http, not fetch: fetch rewrites "../" in a path before it is sent. */
export function call(base: string, c: Call): Promise<Reply> {
  const url = new URL(base);
  // A string with its own content type (a signed form) is sent as it is.
  const text =
    typeof c.body === "string" && c.headers?.["content-type"]
      ? c.body
      : c.body === undefined
        ? undefined
        : JSON.stringify(c.body);
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: url.hostname,
        port: url.port,
        method: c.method,
        path: c.path,
        headers: {
          ...(text === undefined
            ? {}
            : { "content-type": "application/json", "content-length": Buffer.byteLength(text) }),
          ...c.headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        const done = () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString(),
          });
        res.on("data", (d: Buffer) => {
          chunks.push(d);
          // A stream that never ends (server-sent events) is judged by its first chunk.
          if (String(res.headers["content-type"]).includes("event-stream")) {
            done();
            req.destroy();
          }
        });
        res.on("end", done);
        res.on("error", reject);
      },
    );
    req.setTimeout(timeBudget(c.timeoutMs ?? 8_000), () => {
      req.destroy();
      resolve({ status: 0, headers: {}, body: "no answer" });
    });
    req.on("error", reject);
    req.end(text);
  });
}

/** Wait until the case has no queued or running job, so a write made after the answer is seen. */
export async function idle(server: GuardServer, caseId: string): Promise<void> {
  await pollFor(
    `the jobs of ${caseId} to end`,
    async () => {
      const res = await call(server.base, { method: "GET", path: `/api/jobs?caseId=${caseId}` });
      if (res.status !== 200) return true; // a locked case answers 401: nothing new can start there
      const { jobs } = JSON.parse(res.body) as { jobs: { status: string }[] };
      return jobs.some((j) => /queued|running/.test(j.status)) ? null : true;
    },
    { timeoutMs: pollBudget(20_000) },
  );
}

/** The folder once nothing has written it for `forMs`: a journal line can land after the answer. */
export async function quiet(dir: string, forMs: number): Promise<Map<string, string>> {
  let last = tree(dir);
  return pollFor(
    `${dir} to stop changing`,
    async () => {
      const next = tree(dir);
      const same = !changes(last, next).length;
      last = next;
      return same ? next : null;
    },
    { intervalMs: forMs, timeoutMs: pollBudget(20_000) },
  );
}

/** SQLite's shared-memory and log files change when a database is only read. */
const NOT_CONTENT = /-(shm|wal|journal)$/;

/** Every file and folder under `dir`, each file with a hash of its bytes. */
export function tree(dir: string, skip: RegExp = /(?!)/): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (at: string): void => {
    let names: string[];
    try {
      names = readdirSync(at);
    } catch {
      return;
    }
    for (const name of names) {
      const full = join(at, name);
      const rel = relative(dir, full).split(sep).join("/");
      if (NOT_CONTENT.test(name) || skip.test(rel)) continue;
      try {
        if (statSync(full).isDirectory()) {
          out.set(`${rel}/`, "dir");
          walk(full);
        } else out.set(rel, createHash("sha256").update(readFileSync(full)).digest("hex"));
      } catch {
        // gone between the listing and the read
      }
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
}

/** The paths that appeared, changed or went away. */
export function changes(before: Map<string, string>, after: Map<string, string>): string[] {
  const out: string[] = [];
  for (const [path, hash] of after)
    if (before.get(path) !== hash) out.push(before.has(path) ? path : `+${path}`);
  for (const path of before.keys()) if (!after.has(path)) out.push(`-${path}`);
  return out.sort();
}

export const succeeded = (r: Reply): boolean => r.status >= 200 && r.status < 300;

/** A handler whose source matches this checks a password, token or shared secret of its caller. */
export const VERIFIES =
  /(verify|check|authorize|resolve)\w*(Password|Credentials?|Token|Signature|Secret|PushAuth)\w*\(|\bpassphrase\b|importEncryptedCase|port\.unlock\(|safeStringEqual|timingSafeEqual|TokenMatches/;
