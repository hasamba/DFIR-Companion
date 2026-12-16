/**
 * Per-case ordering for playbook rebuilds (#3494).
 *
 * A rebuild reads the case, derives the tasks and saves them. The playbook store's lock covers only
 * the save, so two overlapping rebuilds could save in the wrong order: the one that read the OLDER
 * case could land last. This queue runs one rebuild per case at a time, in order. A request that
 * arrives while another is already WAITING joins that one: it would read the same case, so running
 * it twice only costs a second whole-case load. The panel and the coach card asking at the same
 * moment, or a synthesis finishing during a "Sync from analysis", therefore cost one rebuild.
 *
 * `arg` (#3664) reaches `run` as the request that started the rebuild gave it; a request that joins a
 * waiting rebuild shares it, argument included (the playbook passes how to read the case, and both
 * ways read the same current state).
 */
export function createPlaybookSyncQueue<T, A = undefined>(
  run: (caseId: string, arg?: A) => Promise<T>,
): (caseId: string, arg?: A) => Promise<T> {
  const tails = new Map<string, Promise<unknown>>();
  const waiting = new Map<string, Promise<T>>();
  return (caseId: string, arg?: A): Promise<T> => {
    const joined = waiting.get(caseId);
    if (joined) return joined;
    const prev = tails.get(caseId) ?? Promise.resolve();
    const next = prev
      .catch(() => undefined)
      .then(() => {
        waiting.delete(caseId); // started: a later request must read the case after this one
        return run(caseId, arg);
      });
    waiting.set(caseId, next);
    const tail = next.catch(() => undefined);
    tails.set(caseId, tail);
    void tail.then(() => {
      if (tails.get(caseId) === tail) tails.delete(caseId);
    });
    return next;
  };
}
