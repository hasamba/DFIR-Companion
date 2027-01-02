// Runs inside the guardrail server: parks whoever asks for a case's state lock until the test lets
// them in, so a test can close a case while a request waits, with no timing involved.
//
// The state lock is one StateLock among many. It is the instance server.ts reaches through
// runStateExclusive, so it is recognised by that caller; seeding a case goes through it first.
import { StateLock } from "../../src/analysis/stateLock.js";

export type HoldOrder = { hold: string } | { release: true };
export type HoldNews = { holding: true } | { queued: number };

export function installStateLockHold(): void {
  const original = StateLock.prototype.runExclusive;
  let stateLock: StateLock | undefined;
  let holding: string | undefined;
  const gates: (() => void)[] = [];
  const tell = (news: HoldNews): void => {
    process.send?.(news);
  };
  StateLock.prototype.runExclusive = function <T>(
    this: StateLock,
    caseId: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    if (!stateLock && new Error().stack?.includes("runStateExclusive")) stateLock = this;
    if (this !== stateLock || caseId !== holding) return original.call(this, caseId, fn) as Promise<T>;
    const gate = new Promise<void>((open) => gates.push(open));
    tell({ queued: gates.length });
    return original.call(this, caseId, async () => {
      await gate;
      return fn();
    }) as Promise<T>;
  };
  process.on("message", (order: HoldOrder) => {
    if ("hold" in order) {
      holding = order.hold;
      tell({ holding: true });
      return;
    }
    holding = undefined;
    for (const open of gates.splice(0)) open();
  });
}
