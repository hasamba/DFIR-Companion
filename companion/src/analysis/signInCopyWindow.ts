// One sign-in exported twice (Entra, Unified Audit Log, Defender) must count once (#4386). Rows are
// held for the copy span; a row from another export of the same account and address joins the oldest
// one that does not yet have its provider. Joining and expiry are amortised constant time: the waiting
// rows of one account and address are queued by the set of providers they already have. Pure.

import type { PersonSignIn, PersonSignInProvider } from "./personSignInRow.js";

const COPY_BITS: Partial<Record<PersonSignInProvider, number>> = { entra: 1, mde: 2, "m365-ual": 4 };
const MASKS = 8;

export interface WaitingSignIn {
  row: PersonSignIn;
  ms: number;
  seq: number;
  providers: number;
  gone: boolean;
}

/** First in, first out; the head moves, so taking one costs no copy of the rest. */
class Queue<T> {
  private items: T[] = [];
  private head = 0;

  push(item: T): void {
    this.items.push(item);
  }

  peek(): T | undefined {
    return this.items[this.head];
  }

  shift(): void {
    this.head++;
    if (this.head < 1_024 || this.head * 2 < this.items.length) return;
    this.items = this.items.slice(this.head);
    this.head = 0;
  }
}

interface Group {
  byProviders: Array<Queue<WaitingSignIn> | undefined>;
  waiting: number;
}

const keyOf = (row: PersonSignIn): string => `${row.account.toLowerCase()}|${row.ip}`;
const orderOf = (w: WaitingSignIn): string => `${keyOf(w.row)}|${w.row.provider}`;
const rank = (r: PersonSignIn): number =>
  (r.lat !== undefined ? 4 : 0) + (r.country ? 2 : 0) + (r.provider === "entra" ? 1 : 0);

/** The oldest row still queued under `providers`; rows that left or moved on are dropped here. */
function headOf(group: Group, providers: number): WaitingSignIn | undefined {
  const queue = group.byProviders[providers];
  let head = queue?.peek();
  while (head && (head.gone || head.providers !== providers)) {
    queue!.shift();
    head = queue!.peek();
  }
  return head;
}

function oldestWithout(group: Group, bit: number): WaitingSignIn | undefined {
  let best: WaitingSignIn | undefined;
  for (let providers = 1; providers < MASKS; providers++) {
    if (providers & bit) continue;
    const head = headOf(group, providers);
    if (head && (!best || head.seq < best.seq)) best = head;
  }
  return best;
}

export class CopyWindow {
  private readonly pending = new Queue<WaitingSignIn>();
  private readonly groups = new Map<string, Group>();
  private seq = 0;

  /** Rows arrive oldest first. */
  add(row: PersonSignIn, ms: number): void {
    const bit = COPY_BITS[row.provider] ?? 0;
    const group = bit ? this.groupOf(keyOf(row)) : undefined;
    const same = group && oldestWithout(group, bit);
    if (group && same) {
      same.providers |= bit;
      (group.byProviders[same.providers] ??= new Queue()).push(same);
      if (rank(row) > rank(same.row)) same.row = row; // the copy with a place is kept
      return;
    }
    const entry = { row, ms, seq: this.seq++, providers: bit, gone: false };
    this.pending.push(entry);
    if (!group) return;
    (group.byProviders[bit] ??= new Queue()).push(entry);
    group.waiting++;
  }

  private groupOf(key: string): Group {
    let group = this.groups.get(key);
    if (!group) this.groups.set(key, (group = { byProviders: [], waiting: 0 }));
    return group;
  }

  private leave(entry: WaitingSignIn): void {
    entry.gone = true;
    if (!entry.providers) return;
    const key = keyOf(entry.row);
    const group = this.groups.get(key);
    if (!group) return;
    headOf(group, entry.providers); // frees the rows that have left the head of this queue
    if (--group.waiting === 0) this.groups.delete(key);
  }

  /** The rows older than `before`, in an order that does not depend on how they arrived. */
  expire(before: number): WaitingSignIn[] {
    const ready: WaitingSignIn[] = [];
    let head = this.pending.peek();
    while (head && head.ms < before) {
      this.leave(head);
      ready.push(head);
      this.pending.shift();
      head = this.pending.peek();
    }
    return ready.sort((a, b) => a.ms - b.ms || orderOf(a).localeCompare(orderOf(b)));
  }
}
