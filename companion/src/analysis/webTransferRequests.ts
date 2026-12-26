// The requests behind a file-transfer row, for the gateway ↔ web server join (#4172). webFileTransfers.ts
// holds only the first, last and largest request for a file in a few minutes, which is all a row shows. A
// join must know EVERY request: one left out could be the one the other log does not have.
//
// So each accepted request is held here once, with its ID, and given to one row at the end: its own when the
// file list keeps it, else the row of the latest kept request for one of its files at or before it.

import { webJoinIdCount, webJoinKeySet, type WebTransferJoinBlock } from "./canonicalWebTransferJoin.js";
import type { WebRequestRef } from "./webRequestRef.js";

/** IDs one import remembers to find one that two requests carry; an ID first met past it is not used. */
export const REQUEST_IDS_SEEN_MAX = 2_000_000;

/** One request a page took, and its place in the log. */
export interface HeldRequest {
  time: number;
  seq: number;
  /** The files it names, as the file list keys them. */
  files: readonly string[];
  ref?: WebRequestRef;
}

/** A request the file list keeps, for one file. */
export interface KeptRequest {
  time: number;
  seq: number;
  key: string;
}

const before = (a: { time: number; seq: number }, b: { time: number; seq: number }): number =>
  a.time - b.time || a.seq - b.seq;

/** The IDs of one import, and which of them more than one request carries. */
export interface RequestIds {
  see(ref: WebRequestRef | undefined): void;
  /** The request's ID when it can stand for this request alone. */
  usable(ref: WebRequestRef | undefined): string | undefined;
}

// 52 bits of an ID, as a number: a fraction of the string's memory. Two IDs that share them count as one
// ID twice, so neither is used: a missed fold, never a wrong one.
const short = (id: string): number => Number.parseInt(id.slice(0, 13), 16);

export function createRequestIds(max: number = REQUEST_IDS_SEEN_MAX): RequestIds {
  const seen = new Set<number>();
  const repeated = new Set<number>();
  return {
    see(ref) {
      if (!ref) return;
      const id = short(ref.id);
      if (seen.has(id)) repeated.add(id);
      else if (seen.size < max) seen.add(id);
    },
    usable(ref) {
      if (!ref) return undefined;
      const id = short(ref.id);
      return seen.has(id) && !repeated.has(id) ? ref.id : undefined;
    },
  };
}

/** Each held request with the kept request whose row it belongs to; `kept` are one page's, in any order. */
export function requestsByKept<K extends KeptRequest>(
  held: readonly HeldRequest[],
  kept: readonly K[],
): Map<K, HeldRequest[]> {
  const queue = [...kept].sort(before);
  const latest = new Map<string, K>();
  const out = new Map<K, HeldRequest[]>();
  let next = 0;
  for (const request of [...held].sort(before)) {
    for (; next < queue.length && before(queue[next], request) <= 0; next += 1)
      latest.set(queue[next].key, queue[next]);
    const owners = request.files.flatMap((f) => latest.get(f) ?? []);
    if (!owners.length) continue;
    const owner = owners.reduce((a, b) => (before(b, a) > 0 ? b : a));
    const list = out.get(owner);
    if (list) list.push(request);
    else out.set(owner, [request]);
  }
  return out;
}

/** The block of one row, or undefined when it can list no request. `uncounted`: requests past the bound. */
export function webTransferJoinBlock(input: {
  side: WebTransferJoinBlock["side"];
  method: string;
  requests: readonly HeldRequest[];
  uncounted: number;
  /** The import held every request; false: no row of it is complete. */
  whole: boolean;
  ids: RequestIds;
}): WebTransferJoinBlock | undefined {
  const { side, method, requests, uncounted, whole, ids } = input;
  const set = webJoinKeySet();
  let listed = whole;
  for (const { ref } of [...requests].sort(before)) {
    const id = ids.usable(ref);
    listed = !!id && !!ref?.server && set.add(ref.server, id) && listed;
  }
  const keys = set.keys();
  if (!webJoinIdCount(keys)) return undefined;
  return { side, method, keys, total: requests.length + uncounted, complete: listed };
}
