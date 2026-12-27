// The envelope block that joins a gateway's file-transfer row to the web server's rows of the same
// requests (#4172). Azure Application Gateway sends its request ID to the server behind it and writes the
// same ID to its own access log, so when IIS logs that header the two records of one request can be paired
// exactly. The importers stamp the IDs here from the raw records, never from a row's text, and
// webTransferFold.ts pairs them. It is bookkeeping: no AI prompt and no analyst text shows it.
//
// `complete` is what a fold rests on: every request of the row is listed. A row that cannot list one (no
// ID, an ID two requests carry, a limit passed) says so and is never folded.
// Kept beside canonicalEvent.ts so the envelope schema stays within its size bound.

import { z } from "zod";

/** Request IDs one row lists, over all its servers. */
export const WEB_JOIN_IDS_MAX = 2048;
/** Server addresses one row lists; also the computers a gateway row can name. */
export const WEB_JOIN_SERVERS_MAX = 16;
const NAME_MAX = 128;

const ids = z.array(z.string().regex(/^[0-9a-f]{32}$/)).max(WEB_JOIN_IDS_MAX);

/** How many IDs `keys` lists. */
export const webJoinIdCount = (keys: Readonly<Record<string, readonly string[]>>): number =>
  Object.values(keys).reduce((n, list) => n + list.length, 0);

const byName = z
  .record(z.string().max(NAME_MAX), ids)
  .refine((k) => Object.keys(k).length <= WEB_JOIN_SERVERS_MAX, {
    message: `at most ${WEB_JOIN_SERVERS_MAX} names`,
  });

export const webTransferJoinBlockSchema = z.object({
  side: z.enum(["gateway", "server"]),
  /** Upper case; a row has one. */
  method: z.string().max(24),
  /** "<server address>:<port>" → the IDs of the requests that server answered. */
  keys: byName.refine((k) => webJoinIdCount(k) <= WEB_JOIN_IDS_MAX, {
    message: `at most ${WEB_JOIN_IDS_MAX} request IDs`,
  }),
  /** Every request of the row, with or without an ID. */
  total: z.number().int().nonnegative(),
  /** Every one of `total` is listed in `keys`. */
  complete: z.boolean(),
  /**
   * Gateway side only: the web server's computer name ("" when its log has none) → the IDs of `keys` that
   * rows folded into the case's gateway rows also listed.
   */
  seenBy: byName.optional(),
});

export type WebTransferJoinBlock = z.infer<typeof webTransferJoinBlockSchema>;

/** A bounded collector of IDs per server; `add` is false when the ID did not fit. */
export function webJoinKeySet(): {
  add(server: string, id: string): boolean;
  keys(): Record<string, string[]>;
} {
  const byServer = new Map<string, Set<string>>();
  let size = 0;
  return {
    add(server, id) {
      const held = byServer.get(server);
      if (held?.has(id)) return true;
      if (size >= WEB_JOIN_IDS_MAX || (!held && byServer.size >= WEB_JOIN_SERVERS_MAX)) return false;
      size += 1;
      if (held) held.add(id);
      else byServer.set(server, new Set([id]));
      return true;
    },
    keys: () => Object.fromEntries([...byServer].map(([server, list]) => [server, [...list]])),
  };
}

/** `seen` by computer in name order, each list in the order of `keys` and only what `keys` lists. */
export function webJoinSeenBy(
  keys: Readonly<Record<string, readonly string[]>>,
  seen: ReadonlyMap<string, ReadonlySet<string>>,
): Record<string, string[]> | undefined {
  const listed = [...new Set(Object.values(keys).flat())];
  const out = [...seen]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([name, held]): [string, string[]] => [name, listed.filter((id) => held.has(id))])
    .filter(([, list]) => list.length > 0)
    .slice(0, WEB_JOIN_SERVERS_MAX);
  return out.length ? Object.fromEntries(out) : undefined;
}

/** The computers and IDs both blocks name. */
export function webJoinSeenMap(
  ...blocks: readonly Pick<WebTransferJoinBlock, "seenBy">[]
): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const { seenBy } of blocks)
    for (const [name, list] of Object.entries(seenBy ?? {}))
      out.set(name, new Set([...(out.get(name) ?? []), ...list]));
  return out;
}

interface Pointer {
  source: string;
  locator: string;
  server?: string;
}

/**
 * Whether two record pointers cite one record. A web server row's pointer can name its server ("<s-ip>:<port>",
 * set by the fold) because line 4 of two servers' logs is two records (#4298). One with no server matches any.
 */
export function sameRecordPointer(a: Pointer, b: Pointer): boolean {
  if (a.source !== b.source || a.locator !== b.locator) return false;
  return a.server === undefined || b.server === undefined || a.server === b.server;
}

interface TransferEnvelope {
  event?: { type?: string | null };
  webTransferJoin?: WebTransferJoinBlock;
}

const isTransfer = (e: TransferEnvelope): boolean => !!e.event?.type?.startsWith("web-file-transfer");

/**
 * The block of two envelopes that merge, or undefined to leave it to the general rule. A file-transfer row
 * without a block (its log has no ID, or an older version wrote it) can hold a request nobody listed, so
 * the other row's block is no longer complete.
 */
export function mergedWebTransferJoin(
  a: TransferEnvelope,
  b: TransferEnvelope,
): WebTransferJoinBlock | undefined {
  if (a.webTransferJoin && b.webTransferJoin)
    return unionWebTransferJoin(a.webTransferJoin, b.webTransferJoin);
  const one = a.webTransferJoin ?? b.webTransferJoin;
  return one && isTransfer(a) && isTransfer(b) ? { ...one, complete: false } : undefined;
}

/**
 * Two readings of one row (an import repeated, or two rows correlation joined) as one block. Two complete
 * readings list every request, so together they still do; else the larger count stands. A row of the other
 * side or of another method is not a reading of this one: the first block stays. Idempotent.
 */
export function unionWebTransferJoin(a: WebTransferJoinBlock, b: WebTransferJoinBlock): WebTransferJoinBlock {
  if (a.side !== b.side || a.method !== b.method) return a;
  const set = webJoinKeySet();
  let whole = true;
  for (const block of [a, b])
    for (const [server, list] of Object.entries(block.keys))
      for (const id of list) whole = set.add(server, id) && whole;
  const keys = set.keys();
  const listed = webJoinIdCount(keys);
  const complete = a.complete && b.complete && whole;
  const seenBy = webJoinSeenBy(keys, webJoinSeenMap(a, b));
  return {
    side: a.side,
    method: a.method,
    keys,
    total: complete ? listed : Math.max(a.total, b.total, listed),
    complete,
    ...(seenBy ? { seenBy } : {}),
  };
}
