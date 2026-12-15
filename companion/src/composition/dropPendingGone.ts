/**
 * Which stored "waiting for a tool" rows name a file that has left drop/ (#3635).
 *
 * A row is gone only when its own lstat says ENOENT. Any other failure (a folder that cannot be read
 * just now) or a path that still exists, even as a link or a folder, keeps the row: a diff against the
 * walk's listing would read one transient unreadable folder as "every file removed", wipe the banner
 * and sweep everything again. The stored list rides inside a case archive (#919), so a relpath that
 * could escape drop/ is never looked up.
 */
import { lstat } from "node:fs/promises";
import { join } from "node:path";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";

export async function goneDropRows(dropDir: string, relpaths: readonly string[]): Promise<string[]> {
  const checked = await Promise.all(
    relpaths.map(async (relpath) => {
      if (!isSafeDropRelpath(relpath)) return null;
      try {
        await lstat(join(dropDir, relpath));
        return null;
      } catch (err) {
        return (err as NodeJS.ErrnoException).code === "ENOENT" ? relpath : null;
      }
    }),
  );
  return checked.filter((r): r is string => r !== null);
}
