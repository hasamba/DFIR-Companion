import { readFileSync } from "node:fs";
import { relative } from "node:path";
import { BaseSequencer, type TestSpecification } from "vitest/node";

/**
 * Splits test files across shards by how long they take, not by how many there are.
 *
 * testSeconds.json lists only the files that take 3s or more on a CI runner. It is a hint: a stale or
 * missing entry makes a shard a little uneven, and never drops or repeats a file.
 */
const KNOWN_SECONDS = JSON.parse(
  readFileSync(new URL("./testSeconds.json", import.meta.url), "utf8"),
) as Record<string, number>;

/** Everything not listed, plus what every file costs to collect. */
const TYPICAL_SECONDS = 0.5;
const COLLECT_SECONDS = 0.5;

export function assignShards<T>(
  items: readonly T[],
  pathOf: (item: T) => string,
  count: number,
  seconds: Readonly<Record<string, number>> = KNOWN_SECONDS,
): T[][] {
  const weighted = items
    .map((item) => ({ item, path: pathOf(item), cost: 0 }))
    .map((e) => ({ ...e, cost: (seconds[e.path] ?? TYPICAL_SECONDS) + COLLECT_SECONDS }))
    // Longest first; the path breaks ties so every shard's machine computes the same split.
    .sort((a, b) => b.cost - a.cost || (a.path < b.path ? -1 : 1));
  const shards = Array.from({ length: count }, () => ({ cost: 0, items: [] as T[] }));
  for (const entry of weighted) {
    const lightest = shards.reduce((a, b) => (b.cost < a.cost ? b : a));
    lightest.cost += entry.cost;
    lightest.items.push(entry.item);
  }
  return shards.map((s) => s.items);
}

export class BalancedSequencer extends BaseSequencer {
  async shard(files: TestSpecification[]): Promise<TestSpecification[]> {
    const shard = this.ctx.config.shard;
    if (!shard) return files;
    const root = this.ctx.config.root;
    const pathOf = (f: TestSpecification): string => relative(root, f.moduleId).replaceAll("\\", "/");
    return assignShards(files, pathOf, shard.count)[shard.index - 1];
  }
}
