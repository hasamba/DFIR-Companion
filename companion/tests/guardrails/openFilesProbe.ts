// Records, at the moment a case folder is renamed or removed, which files under it this process has
// open (Linux /proc). Windows refuses the rename or removal while there is one.
import fs from "node:fs";
import fsp from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join, resolve, sep } from "node:path";

export interface FolderStep {
  op: "rename" | "rm";
  folder: string;
  open: string[];
}

function openUnder(folder: string): string[] {
  return fs.readdirSync("/proc/self/fd").flatMap((fd) => {
    try {
      const target = fs.readlinkSync(`/proc/self/fd/${fd}`);
      return target.startsWith(folder + sep) ? [target.slice(folder.length + 1)] : [];
    } catch {
      return []; // closed while the list was read
    }
  });
}

export function installOpenFilesProbe(log: string, casesRoot: string): void {
  const root = resolve(casesRoot);
  const record = (op: FolderStep["op"], path: unknown): void => {
    const folder = resolve(String(path));
    // A case folder: directly in the root or in _archived/, whatever a delete renamed it to.
    const parent = resolve(folder, "..");
    if (parent !== root && parent !== join(root, "_archived")) return;
    if (!fs.existsSync(folder) || !fs.statSync(folder).isDirectory()) return;
    const step: FolderStep = { op, folder, open: openUnder(folder) };
    fs.appendFileSync(log, `${JSON.stringify(step)}\n`);
  };
  const { rename, rm } = fsp;
  fsp.rename = (from, to) => (record("rename", from), rename(from, to));
  fsp.rm = (path, options) => (record("rm", path), rm(path, options));
  syncBuiltinESMExports();
}
