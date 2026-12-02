import { join } from "node:path";

/**
 * All-or-nothing restore support (#3187). A restore writes the backup's small JSON side files first,
 * after capturing what each one held, and replaces the database last (that step is atomic on its
 * own). When anything fails, the side files go back to their captured content, so the case is left
 * as it was without ever copying a database that can be many GB.
 */

/** The fs seams the rollback uses — the BackupManager's injected deps. */
export interface SideFileIo {
  readFile: (path: string, enc: "utf8") => Promise<string>;
  atomicWrite: (path: string, content: string) => Promise<void>;
  unlink: (path: string) => Promise<void>;
}

/** A side file's content before the restore, or null when the case did not have it. */
export type SideFilePreimages = ReadonlyMap<string, string | null>;

/**
 * A restore failed and could not be fully undone. `restored` holds the files left at the backup's
 * version, `notRestored` the rest of the backup's files, which kept (or got back) their old content.
 */
export class RestorePartialError extends Error {
  readonly partial = true;
  constructor(
    readonly restored: readonly string[],
    readonly notRestored: readonly string[],
    override readonly cause: unknown,
  ) {
    super(
      `restore failed and could not be fully undone: ${(cause as Error)?.message ?? String(cause)}` +
        ` — left restored: ${restored.join(", ") || "none"}; not restored: ${notRestored.join(", ") || "none"}`,
    );
    this.name = "RestorePartialError";
  }
}

function isEnoent(err: unknown): boolean {
  return (err as NodeJS.ErrnoException)?.code === "ENOENT";
}

/** Read every named live side file before anything is written. Any read error but ENOENT aborts. */
export async function captureSideFilePreimages(
  stateDir: string,
  names: readonly string[],
  io: SideFileIo,
): Promise<SideFilePreimages> {
  const preimages = new Map<string, string | null>();
  for (const name of names) {
    try {
      preimages.set(name, await io.readFile(join(stateDir, name), "utf8"));
    } catch (err) {
      if (!isEnoent(err)) throw err;
      preimages.set(name, null);
    }
  }
  return preimages;
}

/**
 * Put back every written side file, newest first: its old content, or remove it if the restore
 * created it. Best effort; returns the names that could not be put back.
 */
export async function rollbackSideFiles(
  stateDir: string,
  written: readonly string[],
  preimages: SideFilePreimages,
  io: SideFileIo,
): Promise<string[]> {
  const failed: string[] = [];
  for (const name of [...written].reverse()) {
    const path = join(stateDir, name);
    const before = preimages.get(name);
    try {
      if (before == null) await io.unlink(path);
      else await io.atomicWrite(path, before);
    } catch (err) {
      // A created file that is already gone is the state the rollback wanted.
      if (!(before == null && isEnoent(err))) failed.push(name);
    }
  }
  return failed.reverse();
}
