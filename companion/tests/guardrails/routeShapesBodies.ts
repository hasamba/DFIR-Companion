// Which body a route accepts, and which wrong bodies it is then asked with. See routeShapes.ts.
import { call, type Reply, type Route } from "./routeContractHarness.js";
import { candidates, caseIdFields, fieldsOf, type Ids } from "./routeContractSeed.js";
import { shapeHint } from "./routeShapesHints.js";

export type Body = Record<string, unknown>;

/** Longer than this, a body is the "every field any handler reads" one: its unread fields go in groups. */
const MANY = 20;
const GROUP_BYTES = 500_000;
const REPAIRS = 8;

const accepted = (res: Reply): boolean => res.status < 300;

/** The words of a refusal that name fields of the refused body: what to leave out and try again. */
const named = (res: Reply, body: Body): string[] =>
  [...new Set(res.body.match(/[A-Za-z_]\w*/g) ?? [])].filter((word) => Object.hasOwn(body, word));

interface Where {
  base: string;
  route: Route;
  path: string;
}

/**
 * A body the route accepts: a wrong field in a refused body never gets past the first check. A refused
 * candidate is asked again without the fields its refusal names.
 */
export async function acceptedBody(
  at: Where,
  sources: Map<string, string>,
  all: readonly string[],
  ids: Ids,
  caseId: string,
  pastChecks: (res: Reply) => boolean,
): Promise<{ body: Body; accepted: boolean; modelOnly?: boolean }> {
  const plain = candidates(at.route, sources, all, ids);
  const cases = Object.fromEntries(caseIdFields(all).map((f) => [f, caseId]));
  const naming = candidates(at.route, sources, all, ids, cases);
  const hint = shapeHint(at.route.key, ids);
  for (const candidate of [...(hint ? [hint] : []), ...plain, ...naming]) {
    let body = candidate;
    for (let i = 0; i <= REPAIRS; i++) {
      const res = await call(at.base, { method: at.route.method, path: at.path, body });
      if (accepted(res)) return { body, accepted: true };
      // The body passed every check and the stand-in model's reply failed the action: no better body exists.
      if (pastChecks(res)) return { body, accepted: false, modelOnly: true };
      const drop = new Set(res.status === 400 ? named(res, body) : []);
      if (!drop.size || drop.size >= Object.keys(body).length) break;
      body = Object.fromEntries(Object.entries(body).filter(([k]) => !drop.has(k)));
    }
  }
  return { body: hint ?? plain[0] ?? {}, accepted: false };
}

/** The fields asked one at a time, and those no source line of the route reads, asked in groups. */
export function split(base: Body, source: string): { single: string[]; grouped: string[] } {
  const read = fieldsOf(source);
  const keys = Object.keys(base);
  const many = keys.length > MANY;
  return {
    single: [...new Set([...(many ? [] : keys), ...read])],
    grouped: many ? keys.filter((k) => !read.includes(k)) : [],
  };
}

export const groupsOf = (names: readonly string[], value: unknown): string[][] => {
  const size = Math.max(1, Math.floor(GROUP_BYTES / JSON.stringify(value).length));
  return Array.from({ length: Math.ceil(names.length / size) }, (_, i) =>
    names.slice(i * size, (i + 1) * size),
  );
};

/**
 * Ask with every field of `names` set to `value` at once. A group that is refused or answers badly is
 * halved until each field was either accepted in a group or asked alone, so no field hides behind
 * another one's refusal. Returns the first bad answer, naming its fields.
 */
export async function askGroup(
  at: Where,
  base: Body,
  names: readonly string[],
  value: unknown,
  problemOf: (res: Reply) => string | null,
): Promise<string | null> {
  const send = (body: Body) => call(at.base, { method: at.route.method, path: at.path, body });
  const res = await send({ ...base, ...Object.fromEntries(names.map((n) => [n, value])) });
  const problem = problemOf(res);
  // A route that no longer accepts its base (state moved on) refuses every half alike.
  const refused = !accepted(res) && accepted(await send(base));
  if (names.length > 1 && (problem || refused)) {
    const half = Math.ceil(names.length / 2);
    return (
      (await askGroup(at, base, names.slice(0, half), value, problemOf)) ??
      (await askGroup(at, base, names.slice(half), value, problemOf))
    );
  }
  return problem && `${names.join(", ")}: ${problem}`;
}
