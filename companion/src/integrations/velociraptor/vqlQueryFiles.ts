/**
 * A secret-bearing VQL program handed to the velociraptor binary through private query files, never
 * as a command-line argument (#3336). Any local process can read another's argv (`ps`,
 * `/proc/<pid>/cmdline`, EDR process telemetry), and the offline-collector launch carries the
 * collector password — base64-encoded inside the program, which hides nothing.
 *
 * `velociraptor query --from_files <file>…` reads each query from a file (lab-verified with
 * `--api_config` against a remote server, multi-statement files included). Each run gets its own
 * folder made by mkdtemp (owner-only, 0700) under the OS temp dir, each file is created exclusively
 * with mode 0600, and the folder is removed when the run ends, whatever the outcome.
 */
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const FROM_FILES_FLAG = "--from_files";

export interface QueryFiles {
  /** One file per statement, in order. */
  paths: string[];
  /** Remove the folder and every file in it. Never throws. */
  cleanup(): Promise<void>;
}

/** Write each statement to its own private file. On a write failure nothing is left behind. */
export async function writeQueryFiles(statements: readonly string[]): Promise<QueryFiles> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-vql-"));
  const cleanup = async (): Promise<void> => {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined);
  };
  try {
    const paths: string[] = [];
    for (const [i, text] of statements.entries()) {
      const path = join(dir, `q${i}.vql`);
      await writeFile(path, text, { encoding: "utf8", mode: 0o600, flag: "wx" });
      paths.push(path);
    }
    return { paths, cleanup };
  } catch (err) {
    await cleanup();
    throw err;
  }
}

/**
 * Run `run` on the statements as they are, or — for a `quiet` (secret-bearing) run — on
 * `--from_files <paths>` in their place, removing the files afterwards whatever the outcome.
 */
export async function viaQueryFiles<T>(
  statements: string[],
  opts: { quiet?: boolean },
  run: (args: string[]) => Promise<T>,
): Promise<T> {
  if (!opts.quiet) return run(statements);
  const files = await writeQueryFiles(statements);
  try {
    return await run([FROM_FILES_FLAG, ...files.paths]);
  } finally {
    await files.cleanup();
  }
}
