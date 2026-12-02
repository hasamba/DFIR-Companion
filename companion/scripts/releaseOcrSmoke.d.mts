// Types for releaseOcrSmoke.mjs. It is .mjs so the release jobs run it under plain `node` with no
// build step, and tsconfig has no allowJs, so the test that imports it needs this bridge (the same
// arrangement as upstreamRulesDiff.d.mts). Nothing generates this file.

export const MODEL_SHA256: string;
export const MODEL_FILE: string;
export const SMOKE_WORD: string;

export interface SmokeOptions {
  model: string | undefined;
  prefetchModel: string | undefined;
  command: string | undefined;
  commandArgs: string[];
}

export function parseSmokeArgs(argv: readonly string[]): SmokeOptions;
export function modelMatches(bytes: Uint8Array): boolean;
export function judgeSearch(
  body: unknown,
  screenshotFile: string,
): "found" | "pending" | "wrong" | "disabled";
export function smokeEnv(
  base: Record<string, string | undefined>,
  dirs: { port: number; workDir: string; tempDir: string },
): Record<string, string | undefined>;
export function prefetchModel(dir: string): Promise<void>;
export function runSmoke(opts: SmokeOptions): Promise<void>;
