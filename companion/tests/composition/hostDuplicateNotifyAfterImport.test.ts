// The "Analysis on hold" push waits until the case's import is over, and a set of duplicate-host
// pairs is pushed once, not after every burst of imports. The dashboard is still refreshed on the
// usual schedule during the import, so the panel shows the pairs while files are landing. An
// analyst importing for hours got the identical two-pair message over and over.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { runInCaseScope } from "../../src/storage/caseIncarnation.js";
import {
  createHostDuplicateNotifier,
  HOST_DUPLICATE_NOTIFY_IMPORT_MAX_HOLD_MS,
  HOST_DUPLICATE_NOTIFY_IMPORT_POLL_MS,
  HOST_DUPLICATE_NOTIFY_IMPORT_SETTLE_MS,
} from "../../src/composition/hostDuplicateNotify.js";
import type { NotificationEvent } from "../../src/analysis/notifications.js";

const QUIET = 2_000;
const MAX_WAIT = 60_000;
const POLL = 5_000;
const SETTLE = 15_000;
const MAX_HOLD = 600_000;
const PAIR_A = "• a and a.example.test";
const PAIR_B = "• b and b.example.test";

let root: string;

function event(caseId: string, lines: string[]): NotificationEvent {
  return { kind: "milestone", caseId, title: "hold", severity: "Info", lines, at: "t" };
}

function notifier(
  check: (caseId: string) => Promise<NotificationEvent | null>,
  importing: () => boolean,
  deliver = vi.fn(),
) {
  const n = createHostDuplicateNotifier({
    casesRoot: () => root,
    check,
    deliver,
    importing: () => importing(),
    quietMs: QUIET,
    maxWaitMs: MAX_WAIT,
    importPollMs: POLL,
    importSettleMs: SETTLE,
    importMaxHoldMs: MAX_HOLD,
  });
  const kick = (caseId: string) => runInCaseScope(root, caseId, () => n.kick(caseId));
  const pushes = () => deliver.mock.calls.filter((c) => c[1]?.push).length;
  return { n, kick, deliver, pushes };
}

beforeEach(async () => {
  vi.useFakeTimers();
  root = await mkdtemp(join(tmpdir(), "dfir-hostdup-after-import-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("host-duplicate hold push waits for the import to finish", () => {
  it("defaults: poll every 5 s, settle 15 s, hold at most 6 h", () => {
    expect(HOST_DUPLICATE_NOTIFY_IMPORT_POLL_MS).toBe(5_000);
    expect(HOST_DUPLICATE_NOTIFY_IMPORT_SETTLE_MS).toBe(15_000);
    expect(HOST_DUPLICATE_NOTIFY_IMPORT_MAX_HOLD_MS).toBe(6 * 60 * 60 * 1000);
  });

  it("refreshes the dashboard during a long import but pushes once, after it", async () => {
    let importing = true;
    const check = vi.fn(async (caseId: string) => event(caseId, [PAIR_A]));
    const { kick, deliver, pushes } = notifier(check, () => importing);
    for (let elapsed = 0; elapsed < 3 * MAX_WAIT; elapsed += 4_000) {
      kick("c1");
      await vi.advanceTimersByTimeAsync(4_000); // one file every 4 s
    }
    expect(deliver.mock.calls.length).toBeGreaterThan(0); // the panel is kept current
    expect(pushes()).toBe(0);

    importing = false; // the last file landed; no further kick arrives
    await vi.advanceTimersByTimeAsync(SETTLE - POLL);
    expect(pushes()).toBe(0); // still inside the settle window
    await vi.advanceTimersByTimeAsync(2 * POLL);
    expect(pushes()).toBe(1);
    await vi.advanceTimersByTimeAsync(10 * POLL);
    expect(pushes()).toBe(1);
  });

  // An Import-button upload is one job per file: between two uploads the case briefly has none, and
  // the poll may never have seen the first job running.
  it("a gap between two import jobs no poll saw does not let the push out", async () => {
    let importing = false;
    const check = vi.fn(async (caseId: string) => event(caseId, [PAIR_A]));
    const { kick, pushes } = notifier(check, () => importing);
    kick("c1"); // file 1 landed and its job already ended
    await vi.advanceTimersByTimeAsync(QUIET + POLL); // file 2 still uploading
    expect(pushes()).toBe(0);
    importing = true;
    await vi.advanceTimersByTimeAsync(POLL);
    importing = false;
    kick("c1"); // file 2 landed
    await vi.advanceTimersByTimeAsync(SETTLE - POLL);
    expect(pushes()).toBe(0);
    await vi.advanceTimersByTimeAsync(2 * POLL);
    expect(pushes()).toBe(1);
  });

  it("pushes an unchanged pair set once, and a changed one again", async () => {
    let lines = [PAIR_A, PAIR_B];
    const check = vi.fn(async (caseId: string) => event(caseId, lines));
    const { kick, pushes } = notifier(check, () => false);
    const settleAfterKick = () => vi.advanceTimersByTimeAsync(SETTLE + 2 * POLL);

    kick("c1");
    await settleAfterKick();
    expect(pushes()).toBe(1);
    kick("c1");
    await settleAfterKick();
    lines = [...lines].reverse(); // same pairs, other order
    kick("c1");
    await settleAfterKick();
    expect(pushes()).toBe(1);
    lines = [...lines, "• c and c.example.test"];
    kick("c1");
    await settleAfterKick();
    expect(pushes()).toBe(2);
  });

  it("pushes the same pairs again once they were resolved and came back", async () => {
    let result: NotificationEvent | null = event("c1", [PAIR_A]);
    const { kick, pushes } = notifier(
      async () => result,
      () => false,
    );
    kick("c1");
    await vi.advanceTimersByTimeAsync(SETTLE + 2 * POLL);
    result = null; // the analyst resolved them
    kick("c1");
    await vi.advanceTimersByTimeAsync(SETTLE + 2 * POLL);
    result = event("c1", [PAIR_A]);
    kick("c1");
    await vi.advanceTimersByTimeAsync(SETTLE + 2 * POLL);
    expect(pushes()).toBe(2);
  });

  it("a delivery that threw is pushed again by a later check", async () => {
    let failed = false;
    const deliver = vi.fn((_e: NotificationEvent, d: { push: boolean }) => {
      if (d.push && !failed) {
        failed = true;
        throw new Error("channel down");
      }
    });
    const { kick, pushes } = notifier(
      async (caseId) => event(caseId, [PAIR_A]),
      () => false,
      deliver,
    );
    kick("c1");
    await vi.advanceTimersByTimeAsync(SETTLE + 2 * POLL);
    kick("c1");
    await vi.advanceTimersByTimeAsync(SETTLE + 2 * POLL);
    expect(pushes()).toBe(2); // the failed one, then the retry
  });

  it("a job stuck running cannot hold the push past the maximum hold", async () => {
    const { kick, pushes } = notifier(
      async (caseId) => event(caseId, [PAIR_A]),
      () => true,
    );
    kick("c1");
    await vi.advanceTimersByTimeAsync(MAX_HOLD - POLL);
    expect(pushes()).toBe(0);
    await vi.advanceTimersByTimeAsync(3 * POLL);
    expect(pushes()).toBe(1);
  });

  it("waiting for an import does not re-run the check on every poll", async () => {
    const check = vi.fn(async (caseId: string) => event(caseId, [PAIR_A]));
    const { kick } = notifier(check, () => true);
    kick("c1");
    await vi.advanceTimersByTimeAsync(QUIET);
    expect(check).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(20 * POLL);
    expect(check).toHaveBeenCalledTimes(1); // only the cheap job probe ran
  });
});
