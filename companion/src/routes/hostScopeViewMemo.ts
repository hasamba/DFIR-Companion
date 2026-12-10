// #3479: the Host Scope view, kept once for both of its GET readers — the Scope & Clearance panel
// and the Now cockpit's story (#3469). The cockpit is fetched on every state push, job refresh,
// handoff publish and scope decision, and each fetch used to rebuild the whole ledger just to learn
// which hosts are out of scope.
//
// THE KEY covers every input of loadHostScopeView (analysis/hostScopeLoad.ts):
//
//   - the case's exact read revision (caseOpenState readRevision: the write sequence plus the
//     identity of the database, case.json and the side files). It covers the forensic state, the
//     scope window, the false-positive marks and the duplicate dismissals.
//   - the super-timeline's content version, which the host evidence scan is keyed on (#1881).
//   - the asset overrides' in-process write count, so a merge undone while a build ran (same
//     content, two writes) still moves the key.
//   - a hash of the three inputs the revision does NOT cover, as their stores return them: the
//     host-scope decisions (host-scope.json), the asset overrides (asset-overrides.json) and the
//     case's fleet inventory (clients-<setId>.json, outside the case folder). Hashing what the stores
//     read, not a file's mtime, means two writes in the same clock tick, a reused inode, or a case
//     relinked to another server set can never keep a stale view.
//
// The key is taken BEFORE the build and again after it; the view is kept only when both match and
// the request was not aborted, so a write that raced the build is never kept (the pattern of
// secondLookPreviewCache.ts). No revision (no database yet, a failed stat) or a key that cannot be
// read means a plain build, never a hit. A decision also drops the kept view at once (forget).
//
// GET readers only. The decision POST reads its basis fresh (#3419, #3448) and never comes here.
//
// Bounded: one case, dropped after HOST_SCOPE_VIEW_IDLE_MS without use, and when the case is
// deleted (onCaseForgotten). The kept view is shared by both routes and must not be modified; under
// the test runner it is deep-frozen, so a write into it fails loudly.

import { createHash } from "node:crypto";
import { onCaseForgotten } from "../storage/caseKeyedState.js";
import { deepFreezeShared } from "./caseOpenState.js";

/** How long a view is kept without use. The same idle bound as the case-open state cache. */
export const HOST_SCOPE_VIEW_IDLE_MS = 5 * 60 * 1000;

/** What the key is built from. `revision` null means the case cannot be keyed: no caching. */
export interface HostScopeViewKeyParts {
  revision: string | null;
  superTimelineVersion: string;
  decisions: unknown;
  assetOverrides: unknown;
  /** Writes started or finished on the asset overrides: a merge-then-undo restores the content but
   * not this count, so a view built in between is never kept (#3479). */
  assetOverridesWrites: number;
  fleet: unknown;
}

/** The memo key, or null when the revision is unknown. */
export function hostScopeViewKey(parts: HostScopeViewKeyParts): string | null {
  if (parts.revision === null) return null;
  const digest = createHash("sha256")
    .update(
      JSON.stringify({
        decisions: parts.decisions ?? null,
        assetOverrides: parts.assetOverrides ?? null,
        assetOverridesWrites: parts.assetOverridesWrites,
        fleet: parts.fleet ?? null,
      }),
    )
    .digest("hex");
  return `${parts.revision}\0${parts.superTimelineVersion}\0${digest}`;
}

interface Entry<T> {
  caseId: string;
  key: string;
  value: T;
}

/** One case's last view. The caller supplies the key reader and the build. */
export class HostScopeViewMemo<T> {
  private entry: Entry<T> | null = null;
  private timer: NodeJS.Timeout | null = null;

  constructor(private readonly idleMs: number = HOST_SCOPE_VIEW_IDLE_MS) {}

  get size(): number {
    return this.entry ? 1 : 0;
  }

  /**
   * The kept view when `key` still matches, else a fresh build that is kept only when the key did
   * not move while it ran and `signal` was not aborted.
   */
  async read(
    caseId: string,
    key: () => Promise<string | null>,
    build: () => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    const before = await keyOrNull(key);
    if (before === null) return build();
    const held = this.entry;
    if (held && held.caseId === caseId && held.key === before) {
      this.touch();
      return held.value;
    }
    const value = await build();
    if (signal?.aborted) return value;
    const after = await keyOrNull(key);
    if (after !== before) return value;
    const shared = deepFreezeShared(value);
    this.entry = { caseId, key: before, value: shared };
    this.touch();
    return shared;
  }

  /** Drops the kept view if it is `caseId`'s. */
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

/** A key that cannot be read (an unreadable store file) means no caching; the build reports it. */
async function keyOrNull(key: () => Promise<string | null>): Promise<string | null> {
  try {
    return await key();
  } catch {
    return null;
  }
}

// One memo per owner (the app's state store; both routes share it). Weak, so a test's store and its
// memo go together.
const memos = new WeakMap<object, HostScopeViewMemo<unknown>>();

/** The memo of `owner`, made on first use; a deleted case's view is dropped at once. */
export function hostScopeViewMemoFor<T>(owner: object): HostScopeViewMemo<T> {
  const held = memos.get(owner);
  if (held) return held as HostScopeViewMemo<T>;
  const memo = new HostScopeViewMemo<T>();
  memos.set(owner, memo);
  const ref = new WeakRef(memo);
  const stop = onCaseForgotten((_root, caseId) => {
    const live = ref.deref();
    if (!live) return stop();
    live.forget(caseId);
  });
  return memo;
}
