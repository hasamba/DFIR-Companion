// For a store that filters its file by hand: a record its load drops must not be lost for good.
import { keepDamagedCopy } from "./lenientRows.js";
import { readFileNoFollow } from "./noFollowRead.js";

const valueCount = (value: unknown): number =>
  value !== null && typeof value === "object"
    ? Object.values(value).reduce<number>((n, v) => n + valueCount(v), 0)
    : 1;

/**
 * Before rewriting `path`, keep a copy when the
 * file holds more values than `read`, what the store's own load gave back, so a dropped record is
 * never lost for good.
 */
export async function preserveUnlessRead(path: string, read: unknown): Promise<void> {
  let text: string;
  try {
    text = (await readFileNoFollow(path)).toString("utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    await keepDamagedCopy(path);
    return;
  }
  if (valueCount(raw) > valueCount(read)) await keepDamagedCopy(path);
}
