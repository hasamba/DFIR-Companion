// #3460: a Hunt Workbench `ioc = "<value>"` also matches the events a case IOC with that value
// records it was extracted from (its importer-set `extractedFrom` ids). An importer can scrape an
// indicator from text the saved event does not keep — a SIEM message cut to the 600-character
// description, a column the description does not render — so the event itself no longer names it.
//
// Links count for EQUALITY only (`=`, also under `or` / `not`): `!=`, `contains`, `matches` and
// `exists` keep reading the event's own values, so adding a linked value can never make
// `ioc != "x"` or `ioc contains "y"` true. The link set is read once per hunt (read-only).
import type { HuntExpression, HuntValue } from "./huntQueryTypes.js";

/** Value -> ids of the events case IOCs with exactly that value were extracted from. */
export type HuntIocLinks = ReadonlyMap<string, ReadonlySet<string>>;

export const NO_IOC_LINKS: HuntIocLinks = new Map();

/** Every string value an `ioc = ...` leaf of the filter compares against, parameters resolved. */
export function iocEqualityValues(
  expression: HuntExpression,
  resolve: (value: HuntValue | undefined) => unknown,
): string[] {
  const out = new Set<string>();
  const walk = (node: HuntExpression): void => {
    if (node.kind === "boolean") {
      walk(node.left);
      walk(node.right);
    } else if (node.kind === "not") {
      walk(node.operand);
    } else if (node.field === "ioc" && node.operator === "=") {
      const value = resolve(node.value);
      if (typeof value === "string" && value) out.add(value);
    }
  };
  walk(expression);
  return [...out];
}

/** Whether `ioc = expected` holds for this event through an IOC's extractedFrom link. */
export function iocLinkMatches(links: HuntIocLinks, expected: unknown, eventId: string | undefined): boolean {
  return typeof expected === "string" && !!eventId && (links.get(expected)?.has(eventId) ?? false);
}

/** The worker's plain-object answer as the executor's lookup. */
export function toHuntIocLinks(raw: Record<string, readonly string[]> | undefined): HuntIocLinks {
  const out = new Map<string, ReadonlySet<string>>();
  for (const [value, ids] of Object.entries(raw ?? {})) {
    if (Array.isArray(ids) && ids.length) out.set(value, new Set(ids));
  }
  return out;
}
