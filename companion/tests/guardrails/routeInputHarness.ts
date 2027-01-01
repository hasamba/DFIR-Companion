// The running app, its live route table, and junk request bodies, for routeInput.test.ts.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

export type Method = "get" | "post" | "put" | "patch" | "delete";
export interface CaseRoute {
  readonly method: Method;
  readonly path: string;
}

/** A throwaway root with cases/ inside it, so every store the server makes beside it is temporary too. */
export async function tempCasesRoot(): Promise<string> {
  const casesRoot = join(await mkdtemp(join(tmpdir(), "dfir-guard-")), "cases");
  await mkdir(casesRoot);
  return casesRoot;
}

const INVENTORY = new URL("../architecture/route-inventory.json", import.meta.url);

/** Every route under /cases/:id/, from the recorded table routeInventory.test.ts pins to the live router. */
export function caseRoutes(): CaseRoute[] {
  const { stack } = JSON.parse(readFileSync(INVENTORY, "utf8")) as { stack: string[] };
  return stack.flatMap((entry) => {
    const [, verb, paths] = /^ROUTE ([A-Z]+) (.+)$/.exec(entry) ?? [];
    if (!verb || verb === "_ALL" || verb === "HEAD") return [];
    const method = verb.toLowerCase() as Method;
    return paths
      .split(",")
      .filter((path) => path.startsWith("/cases/:id/"))
      .map((path) => ({ method, path }));
  });
}

/**
 * Every field name a handler reads from a request: `body.x`, `req.query.x`, and the keys of a
 * `as { x?: unknown }` narrowing. Read from the source so a new field is sent junk without being listed.
 */
export function requestFieldNames(srcDir: string): string[] {
  const names = new Set<string>();
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (name.endsWith(".ts")) collect(readFileSync(full, "utf8"));
    }
  };
  const collect = (text: string): void => {
    for (const m of text.matchAll(/\b(?:body|query|b|q)\??\.([a-zA-Z]\w*)/g)) names.add(m[1]);
    for (const m of text.matchAll(/\b([a-zA-Z]\w*)\?: unknown/g)) names.add(m[1]);
  };
  walk(srcDir);
  return [...names].sort();
}

/** One value of each wrong type. `{}` catches String(x) → "[object Object]"; the rest, unguarded calls. */
export const JUNK: Readonly<Record<string, unknown>> = {
  number: 42,
  object: { nested: { x: 1 } },
  array: [{}, null, 7, ["x"]],
  "long string": "A".repeat(5000),
  "odd string": "\u0000../..\\%00'\"<b>\n__proto__",
};

export const junkBody = (fields: readonly string[], value: unknown): Record<string, unknown> =>
  Object.fromEntries(fields.map((f) => [f, value]));
