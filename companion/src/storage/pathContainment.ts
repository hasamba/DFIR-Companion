import { isAbsolute, sep } from "node:path";

/**
 * True when `rel`, from path.relative(base, target), leaves `base`: its parent, anything above that, or
 * another root (a second drive). A name that only starts with two dots (`..notes`) stays inside.
 */
export function leavesBase(rel: string): boolean {
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}
