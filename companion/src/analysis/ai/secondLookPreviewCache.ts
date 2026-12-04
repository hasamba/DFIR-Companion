// #3351: keep the last second-look preview, keyed on everything the sweep reads.
//
// The dashboard measures the preview by itself — on case connect, on reload, on reveal, from a
// second dashboard — and since #3290 each measure reads the whole active window (up to 100k raw
// rows, about 4 s). This keeps the answer so a repeat with nothing changed reads nothing.
//
// THE KEY covers every input of the sweep:
//
//   - the case's exact read revision (reports/reportLiteCache.ts caseReadRevision: the pool's write
//     sequence plus the identity of the database, case.json and the side files). It covers the
//     forensic timeline, the IOCs, the key questions, the super-timeline rows (same database), the
//     scope, the false-positive markers and the host-duplicate dismissals. A deleted and re-created
//     case has a different database and case.json identity, so it never hits.
//   - a hash of the BUILT requests, the window and the distinct bare hosts. Hypotheses, the model's
//     evidence requests (synth-meta), asset overrides and the fleet inventory are not in the
//     revision; each reaches the sweep only through the requests, so the hash covers them.
//
// The caller takes the revision BEFORE it reads any input and again after the sweep, and stores the
// answer only when both match: a write that raced the sweep is never kept. No revision (a legacy case
// with no database yet, a failed stat) means no caching. An aborted or failed sweep stores nothing.
//
// Only the PREVIEW uses this. The run always sweeps fresh: it writes to the forensic record and must
// plan from what is there now.
//
// Bounded: one case, dropped after REPORT_LITE_IDLE_MS without a hit or store, and when the case is
// deleted (onCaseForgotten). The write sequence is per process, so a second server process on the
// same cases root is covered only by file identity — the same limit the case-open cache accepts.
// The sweep makes no AI call, and a cached count promotes nothing (CLAUDE.md §7).

import { createHash } from "node:crypto";
import { onCaseForgotten } from "../../storage/caseKeyedState.js";
import type { SecondLookRequest } from "../secondLook.js";

/** How long a preview is kept without a hit. The same idle bound as the case-open state cache. */
export const SECOND_LOOK_PREVIEW_IDLE_MS = 5 * 60 * 1000;

/** What the sweep resolves, besides what the revision covers. */
export interface SecondLookPreviewKeyInput {
  requests: readonly SecondLookRequest[];
  window: { from?: string; to?: string };
  distinctBareHosts?: ReadonlySet<string>;
}

/** The cache key: revision + a hash of the built requests, the window and the distinct bare hosts. */
export function secondLookPreviewKey(revision: string, input: SecondLookPreviewKeyInput): string {
  const digest = createHash("sha256")
    .update(
      JSON.stringify({
        requests: input.requests,
        window: { from: input.window.from ?? null, to: input.window.to ?? null },
        bareHosts: [...(input.distinctBareHosts ?? [])].sort(),
      }),
    )
    .digest("hex");
  return `${revision}\0${digest}`;
}

interface Entry<T> {
  caseId: string;
  key: string;
  value: T;
}

/** One case's last preview. `get` and `set` are synchronous; the caller owns the revision checks. */
export class SecondLookPreviewCache<T> {
  private entry: Entry<T> | null = null;
  private timer: NodeJS.Timeout | null = null;

  constructor(private readonly idleMs: number = SECOND_LOOK_PREVIEW_IDLE_MS) {}

  get size(): number {
    return this.entry ? 1 : 0;
  }

  get(caseId: string, key: string): T | undefined {
    const held = this.entry;
    if (!held || held.caseId !== caseId || held.key !== key) return undefined;
    this.touch();
    return held.value;
  }

  set(caseId: string, key: string, value: T): void {
    this.entry = { caseId, key, value };
    this.touch();
  }

  /** Drops the kept preview if it is `caseId`'s. */
  forget(caseId: string): void {
    if (this.entry?.caseId === caseId) this.clear();
  }

  clear(): void {
    this.entry = null;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private touch(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => this.clear(), this.idleMs);
    this.timer.unref();
  }
}

// One cache per owner (the pipeline's super-timeline store; production has one). Weak, so a test's
// store and its cache go together. The key embeds the database path, so two stores never collide.
const caches = new WeakMap<object, SecondLookPreviewCache<unknown>>();

/** The preview cache of `owner`, made on first use; a deleted case's entry is dropped at once. */
export function secondLookPreviewCacheFor<T>(owner: object): SecondLookPreviewCache<T> {
  const held = caches.get(owner);
  if (held) return held as SecondLookPreviewCache<T>;
  const cache = new SecondLookPreviewCache<T>();
  caches.set(owner, cache);
  const ref = new WeakRef(cache);
  const stop = onCaseForgotten((_root, caseId) => {
    const live = ref.deref();
    if (!live) return stop();
    live.forget(caseId);
  });
  return cache;
}
