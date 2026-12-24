// Commands run INSIDE containers, as a process log of the node shows them: the container runtime
// (`runc`, `crun`) starts every one, for a container's own program and for each `kubectl exec`,
// `docker exec` or kubelet command alike. Read by the command burst count (serverCommandBurst.ts). Pure.

/** Every container of one node is counted together: a row does not say which container it ran in. */
export const CONTAINERS = "containers";

const RUNTIME_RE = /^(?:runc|crun)$/;
// The runtime's own processes, the sandbox's empty `pause` program, and a program shown by its number.
const OWN_CHILD_RE = /^(?:runc|crun|conmon|pause|containerd-shim[\w.-]*|\d+|exe)$/;
const CREATE_RE = /\screate\s(?:[^\n]*\s)?([\w.-]+)\s*$/;

/** A command this often in one import is a schedule (a health check), not somebody working. */
export const SCHEDULED_MINUTES = 5;
/** How far a container's start may lie from the first command of the container. */
const START_SLACK_MS = 10_000;

export const isContainerRuntime = (program: string): boolean => RUNTIME_RE.test(program);
export const isRuntimeOwnChild = (program: string): boolean => OWN_CHILD_RE.test(program);

/** The id of the container a runtime command creates, or null for any other command. */
export function createdContainer(program: string, commandLine: string): string | null {
  return isContainerRuntime(program) ? (CREATE_RE.exec(commandLine)?.[1] ?? null) : null;
}

/** The commands without the ones that come back in many different minutes. One entry = one minute of one command. */
export function withoutScheduled<C extends { command: string }>(commands: readonly C[]): C[] {
  const minutes = new Map<string, number>();
  for (const c of commands) minutes.set(c.command, (minutes.get(c.command) ?? 0) + 1);
  return commands.filter((c) => (minutes.get(c.command) ?? 0) < SCHEDULED_MINUTES);
}

/** Counts the containers created in a span: each brings one command of its own that nobody typed. */
export function startCounter(starts: Iterable<number>): (from: number, to: number) => number {
  const sorted = [...starts].sort((a, b) => a - b);
  const before = (time: number): number => {
    let [low, high] = [0, sorted.length];
    while (low < high) {
      const mid = (low + high) >> 1;
      if (sorted[mid] < time) low = mid + 1;
      else high = mid;
    }
    return low;
  };
  return (from, to) => before(to + START_SLACK_MS + 1) - before(from - START_SLACK_MS);
}
