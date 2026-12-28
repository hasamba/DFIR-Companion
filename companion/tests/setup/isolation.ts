import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

/**
 * Which test files may share a worker, and which need one of their own.
 *
 * Vitest's default gives every file a fresh module graph, so 3,000+ files each re-imported the same
 * source tree; that was ~40% of the suite's cost. A file that never touches process-wide state gets
 * nothing for it, so those files reuse a worker.
 *
 * The rule is deliberately one-sided: anything that MIGHT leave state behind (module mocks, spies,
 * fake timers, clock measurements, environment or global writes, module-level test resets) or that starts the whole
 * server stays isolated. A wrong "isolated" costs a second; a wrong "shared" costs a flaky suite.
 */
const NEEDS_ISOLATION: readonly RegExp[] = [
  /\bvi\s*\./,
  /\bprocess\s*\.\s*(?:env|chdir|on|once|exitCode|platform|argv|umask)\b/,
  /\b(?:globalThis|global)\b/,
  /Object\.defineProperty\(\s*process\b/,
  /\bprototype\b/,
  /ForTests?\b|\breset[A-Z]\w*\(/,
  /\bcreateApp\b|\bstartServer\b/,
  // Wall-clock assertions: a long-lived worker's heap and JIT state change how long the code takes.
  /\bperformance\s*\.\s*now\b/,
  /@vitest-isolate\b/,
];

export function needsIsolation(source: string): boolean {
  return NEEDS_ISOLATION.some((pattern) => pattern.test(source));
}

export function partitionTestFiles(root: string): { shared: string[]; isolated: string[] } {
  const files = readdirSync(join(root, "tests"), { recursive: true, encoding: "utf8" })
    .map((file) => `tests/${file.replaceAll("\\", "/")}`)
    .filter((file) => file.endsWith(".test.ts"))
    .sort();
  const isolated = files.filter((file) => needsIsolation(readFileSync(join(root, file), "utf8")));
  const isolatedSet = new Set(isolated);
  return { shared: files.filter((file) => !isolatedSet.has(file)), isolated };
}
