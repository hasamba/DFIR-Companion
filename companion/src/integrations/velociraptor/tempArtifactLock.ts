/**
 * Locks for the temporary-artifact cleanup (#3334).
 *
 * A per-name read/write lock guards the artifact ON THE SERVER. Shared holders are a launch (register,
 * schedule, record) and a read (presence check, restore, read, zero-row guard). The exclusive holder
 * is a delete (final eligibility check, artifact_delete, deletedAt). So a delete never lands between
 * another operation's check and its read, or between a launch's register and its schedule.
 *
 * FIFO-fair: a request waits behind every earlier request it conflicts with, so a stream of reads can
 * never starve a delete, and a read that arrives after a waiting delete runs after it.
 *
 * One lock table per process, shared by every server set's registry: it survives a set revision, and
 * two sets that point at one server still serialise on the same name.
 */

type Mode = "shared" | "exclusive";
interface Waiter {
  mode: Mode;
  grant: () => void;
}
interface NameState {
  readers: number;
  writer: boolean;
  queue: Waiter[];
}

export interface NameLocks {
  shared<T>(name: string, fn: () => Promise<T>): Promise<T>;
  exclusive<T>(name: string, fn: () => Promise<T>): Promise<T>;
  /** Shared on every name at once, taken in sorted order so two callers can never deadlock. */
  sharedAll<T>(names: readonly string[], fn: () => Promise<T>): Promise<T>;
  /** Names with a holder or a waiter (for tests: an idle name is forgotten). */
  size(): number;
}

export function createNameLocks(): NameLocks {
  const states = new Map<string, NameState>();

  const stateOf = (name: string): NameState => {
    let s = states.get(name);
    if (!s) {
      s = { readers: 0, writer: false, queue: [] };
      states.set(name, s);
    }
    return s;
  };

  // Grant from the head of the queue: one writer, or every reader up to the next writer.
  const pump = (name: string, s: NameState): void => {
    while (s.queue.length) {
      const head = s.queue[0];
      if (head.mode === "exclusive") {
        if (s.writer || s.readers > 0) return;
        s.queue.shift();
        s.writer = true;
        head.grant();
        return;
      }
      if (s.writer) return;
      s.queue.shift();
      s.readers++;
      head.grant();
    }
    if (!s.writer && s.readers === 0) states.delete(name);
  };

  async function hold<T>(name: string, mode: Mode, fn: () => Promise<T>): Promise<T> {
    const s = stateOf(name);
    await new Promise<void>((grant) => {
      s.queue.push({ mode, grant });
      pump(name, s);
    });
    try {
      return await fn();
    } finally {
      if (mode === "exclusive") s.writer = false;
      else s.readers--;
      pump(name, s);
    }
  }

  return {
    shared: (name, fn) => hold(name, "shared", fn),
    exclusive: (name, fn) => hold(name, "exclusive", fn),
    sharedAll<T>(names: readonly string[], fn: () => Promise<T>): Promise<T> {
      const sorted = [...new Set(names)].sort();
      const nest = (i: number): Promise<T> =>
        i >= sorted.length ? fn() : hold(sorted[i], "shared", () => nest(i + 1));
      return nest(0);
    },
    size: () => states.size,
  };
}

export interface KeyMutex {
  run<T>(key: string, fn: () => Promise<T>): Promise<T>;
}

/** One holder per key at a time, in arrival order (serialises one registry file's writes). */
export function createKeyMutex(): KeyMutex {
  const tails = new Map<string, Promise<unknown>>();
  return {
    run<T>(key: string, fn: () => Promise<T>): Promise<T> {
      const prev = tails.get(key) ?? Promise.resolve();
      const next = prev.then(fn, fn);
      const tail = next.catch(() => undefined);
      tails.set(key, tail);
      void tail.then(() => {
        if (tails.get(key) === tail) tails.delete(key);
      });
      return next;
    },
  };
}
