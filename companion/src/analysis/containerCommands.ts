// Commands run INSIDE containers, as a process log of the node shows them: the container runtime
// (`runc`, `crun`) starts every one, for a container's own program and for each `kubectl exec`,
// `docker exec` or kubelet command alike. Read by the command burst count (serverCommandBurst.ts). Pure.

/** Every container of one node is counted together: a row does not say which container it ran in. */
export const CONTAINERS = "containers";

const RUNTIME_RE = /^(?:runc|crun)$/;
// The runtime's own processes, the sandbox's empty `pause` program, and a program shown by its number.
const OWN_CHILD_RE = /^(?:runc|crun|conmon|pause|containerd-shim[\w.-]*|\d+|exe)$/;
const CREATE_RE = /\screate\s(?:[^\n]*\s)?([\w.-]+)\s*$/;

/** A command that ran this often within the hour around it is a schedule (a health check), not somebody working. */
const SCHEDULED_RUNS = 5;
const SCHEDULE_REACH_MS = 30 * 60_000;
/** How far a container's own program may start before and after the runtime command that creates it. */
const START_BEFORE_MS = 1000;
const START_AFTER_MS = 2000;
/** Runs kept for one command in one minute: enough to know a schedule, whatever its pace. */
export const RUNS_KEPT = 60;

export const isContainerRuntime = (program: string): boolean => RUNTIME_RE.test(program);
export const isRuntimeOwnChild = (program: string): boolean => OWN_CHILD_RE.test(program);

/** The id of the container a runtime command creates, or null for any other command. */
export function createdContainer(program: string, commandLine: string): string | null {
  return isContainerRuntime(program) ? (CREATE_RE.exec(commandLine)?.[1] ?? null) : null;
}

interface Runs {
  command: string;
  /** Every time the command ran in its minute, up to RUNS_KEPT. */
  runs: readonly number[];
}

/** The position of the first entry at or after `time` in a sorted list. */
function firstFrom(sorted: readonly number[], time: number): number {
  let [low, high] = [0, sorted.length];
  while (low < high) {
    const mid = (low + high) >> 1;
    if (sorted[mid] < time) low = mid + 1;
    else high = mid;
  }
  return low;
}

/** The runs that are not a container's own program: each created container takes out the first run at its start. */
function withoutStarts<C extends Runs>(commands: readonly C[], starts: Iterable<number>): C[] {
  const all = commands.flatMap((c, index) => c.runs.map((time) => ({ index, time })));
  all.sort((a, b) => a.time - b.time);
  const taken = new Set<number>();
  let from = 0;
  for (const start of [...starts].sort((a, b) => a - b)) {
    while (from < all.length && all[from].time < start - START_BEFORE_MS) from += 1;
    let i = from;
    while (i < all.length && taken.has(i)) i += 1;
    if (i < all.length && all[i].time <= start + START_AFTER_MS) taken.add(i);
  }
  if (!taken.size) return [...commands];
  const left = new Map<number, number[]>();
  all.forEach(({ index, time }, i) => {
    if (!taken.has(i)) left.set(index, [...(left.get(index) ?? []), time]);
  });
  return commands.flatMap((c, index) => (left.has(index) ? [{ ...c, runs: left.get(index)! }] : []));
}

/** The commands without the ones that keep coming back around the same time. */
function withoutScheduled<C extends Runs>(commands: readonly C[]): C[] {
  const byCommand = new Map<string, number[]>();
  for (const c of commands) {
    const runs = byCommand.get(c.command);
    if (runs) runs.push(...c.runs);
    else byCommand.set(c.command, [...c.runs]);
  }
  for (const runs of byCommand.values()) runs.sort((a, b) => a - b);
  return commands.filter((c) => {
    const runs = byCommand.get(c.command) ?? [];
    const near =
      firstFrom(runs, c.runs[0] + SCHEDULE_REACH_MS + 1) - firstFrom(runs, c.runs[0] - SCHEDULE_REACH_MS);
    return near < SCHEDULED_RUNS;
  });
}

/** The commands of one node that somebody ran by hand, as far as the log can tell. */
export function typedCommands<C extends Runs>(commands: readonly C[], starts: Iterable<number>): C[] {
  return withoutScheduled(withoutStarts(commands, starts));
}
