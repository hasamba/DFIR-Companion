// Velociraptor's GENERIC collector (#3377): the collection settings and tools in a separate package
// file, run with an UNMODIFIED Velociraptor program — `<program> -- --embedded_config <package>`.
//
// WHY. A one-file collector embeds every artifact definition in the program, and that space is about
// 80 KB: a large bundle (the built-in Windows Best Practice pulls in 57 definitions, ~1.4 MB) fails
// with "client_repack: config file is too large to embed." The Generic package has no such limit.
// On macOS it is the only supported collector at all: embedding breaks the program's signature.
//
// WHICH PROGRAM. CreateCollector itself repacks from the server's tool inventory, so the stock program
// for each OS/CPU is there under a fixed tool name. Lab-verified on 0.77.3: VelociraptorWindows,
// VelociraptorWindowsArm64 and VelociraptorLinux hold the programs (`inventory_get` returns their
// file name, filestore path and SHA-256; the file reads back from `fs:/public/<filestore path>` with
// the same hash). The server holds NO macOS program — VelociraptorCollector is the ~80 KB package
// header, not a program — so a macOS package is run with the official macOS release.
//
// Only the name, filestore path, hash and version are read; the serve URLs carry the server address.

import type { BundleOs } from "../../analysis/bundleOs.js";
import { collectorOsValue, CollectorServerError } from "./collectorSpec.js";
import {
  COLLECTOR_CHUNK_BYTES,
  fsChunkProgram,
  readServerChunks,
  type CollectorVelo,
} from "./collectorServer.js";

export const GENERIC_COLLECTOR_OS = "Generic";

/** The CreateCollector OS a build starts with: Generic on macOS, the embedded one elsewhere. */
export function initialCollectorOs(os: BundleOs, arch: string): string | undefined {
  const embedded = collectorOsValue(os, arch);
  if (!embedded) return undefined;
  return os === "macos" ? GENERIC_COLLECTOR_OS : embedded;
}

/** The server's refusal of a one-file collector whose config does not fit (lab-verified wording). */
export function isTooLargeToEmbed(error: string): boolean {
  return /too large to embed/i.test(error);
}

const PROGRAM_TOOLS: Partial<Record<BundleOs, Partial<Record<string, string>>>> = {
  windows: { amd64: "VelociraptorWindows", arm64: "VelociraptorWindowsArm64" },
  linux: { amd64: "VelociraptorLinux" },
  // macos: none — the server's inventory holds no macOS program (lab-verified, see above).
};

/** The inventory tool holding the stock program for an OS/CPU, or undefined (macOS). */
export function programToolFor(os: BundleOs, arch: string): string | undefined {
  return PROGRAM_TOOLS[os]?.[arch];
}

/** The name the analyst saves the official macOS release as, used in the run command. */
export function macProgramName(arch: string): string {
  return `velociraptor-darwin-${arch === "amd64" ? "amd64" : "arm64"}`;
}

/** A file name that is safe in a download header AND in a command pasted into an admin shell. */
export function isSafeFileName(name: string): boolean {
  return /^[A-Za-z0-9._-]+$/.test(name) && !/^\.+$/.test(name);
}

export interface RunCommand {
  command: string;
  note: string;
}

/** The exact command that runs a package with its program, for the endpoint's OS (from the docs). */
export function runCommandFor(os: BundleOs, program: string, pkg: string): RunCommand {
  const args = `-- --embedded_config ${pkg}`;
  if (os === "windows")
    return {
      command: `.\\${program} ${args}`,
      note: "Put both files in one folder and run this from an administrator Command Prompt or PowerShell in that folder.",
    };
  return {
    command: `chmod +x ${program} && sudo ./${program} ${args}`,
    note: "Put both files in one folder and run this in a terminal in that folder; it needs sudo (root).",
  };
}

export interface CollectorProgram {
  tool: string;
  fileName: string;
  storePath: string; // /public/<filestore path> on the server's `fs` accessor
  size: number;
  sha256: string; // the server's own hash from its inventory: what the read is verified against
  version?: string;
}

const STORE_ROOT = "/public/";
const STORE_RE = /^[0-9a-f]{64}$/i;

/** The VQL reading the tool's identity and size. The tool name is one of PROGRAM_TOOLS, never input. */
export function programLookupVql(tool: string): string {
  if (!/^[A-Za-z0-9_]+$/.test(tool)) throw new Error("invalid tool name");
  return (
    `LET d <= inventory_get(tool='${tool}').Definition\n` +
    `LET s <= SELECT Size FROM stat(accessor='fs', filename='${STORE_ROOT}' + d.filestore_path)\n` +
    `SELECT d.filename AS FileName, d.filestore_path AS StorePath, d.hash AS Hash, ` +
    `d.version AS Version, s[0].Size AS Size FROM scope()`
  );
}

/** Find the stock program in the server's tool inventory. Throws CollectorServerError naming the gap. */
export async function locateProgram(velo: CollectorVelo, tool: string): Promise<CollectorProgram> {
  const { rows } = await velo.runProgram(programLookupVql(tool));
  const r = (rows[0] ?? {}) as Record<string, unknown>;
  const fileName = typeof r.FileName === "string" ? r.FileName : "";
  if (!fileName)
    throw new CollectorServerError(
      `The Velociraptor server has no ${tool} program in its tool inventory to run the collector package with`,
    );
  if (!isSafeFileName(fileName))
    throw new CollectorServerError(`The server's ${tool} program has an unexpected file name`);
  const store = String(r.StorePath ?? "");
  if (!STORE_RE.test(store))
    throw new CollectorServerError(`The server's ${tool} program has an unexpected store path`);
  const sha256 = String(r.Hash ?? "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha256))
    throw new CollectorServerError(
      `The server has no SHA-256 for its ${tool} program, so it cannot be verified`,
    );
  const size = Number(r.Size);
  if (!Number.isSafeInteger(size) || size <= 0)
    throw new CollectorServerError(`The server could not read its ${tool} program`);
  return {
    tool,
    fileName,
    storePath: `${STORE_ROOT}${store}`,
    size,
    sha256,
    ...(typeof r.Version === "string" && r.Version ? { version: r.Version } : {}),
  };
}

/** One chunk of a program in the public store; any other path is refused. */
export function programChunkProgram(storePath: string, offset: number, length: number): string {
  if (!storePath.startsWith(STORE_ROOT) || !STORE_RE.test(storePath.slice(STORE_ROOT.length)))
    throw new Error("the program path is not in the server's public tool store");
  return fsChunkProgram(storePath, offset, length);
}

/** Stream the program in order; the caller verifies size and SHA-256 against the inventory's. */
export async function readProgram(
  velo: CollectorVelo,
  program: Pick<CollectorProgram, "storePath" | "size">,
  onChunk: (chunk: Buffer) => Promise<void> | void,
  chunkBytes = COLLECTOR_CHUNK_BYTES,
): Promise<number> {
  return readServerChunks(
    velo,
    (offset, length) => programChunkProgram(program.storePath, offset, length),
    program.size,
    onChunk,
    chunkBytes,
  );
}
