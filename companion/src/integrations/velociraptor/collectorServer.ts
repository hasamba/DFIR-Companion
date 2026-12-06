// Building an offline collector with Velociraptor's Server.Utils.CreateCollector (#3336) — the I/O
// half: read the server's definition, launch the server flow, poll it, find the collector program it
// produced and read that program back in binary-safe chunks. The pure half is collectorSpec.ts.
//
// WHY NOT THE EXISTING READERS. flowStatus / flowUploads refuse the `server` pseudo-client (CLIENT_RE),
// the upload readers keep only text reports by extension, return strings and drop empty content. A
// collector is a 40–80 MB executable, so it is read here in fixed chunks, base64-encoded by the server
// (only ASCII crosses stdout), and handed to the caller chunk by chunk — never held whole in memory.
//
// Everything goes through the client's public runProgram(). Flow ids are FLOW_RE-checked before they
// reach a VQL literal; the upload path the server reported travels base64-encoded.

import {
  CREATE_COLLECTOR_ARTIFACT,
  COLLECTOR_DEFINITION_VQL,
  CollectorServerError,
  collectorLaunchProgram,
  parseCollectorDefinition,
  type CollectorDefinitionParam,
} from "./collectorSpec.js";
import { VeloQueryTimeoutError } from "./velociraptorApi.js";

/** The part of VelociraptorClient this module uses (tests pass a fake). */
export interface CollectorVelo {
  runProgram(
    program: string,
    maxOutputBytes?: number,
    quiet?: boolean,
  ): Promise<{ rows: unknown[]; reason: string }>;
}

export const UNREACHABLE_PREFIX = "The Velociraptor server could not be reached";

const secondsText = (ms: number): string => `${Number((ms / 1000).toFixed(1))} s`;

// The CLI's own top-level failure line ("velociraptor: error: query: rpc error: code = …"), at the
// start of the message or of one of vqlLogErrors' "; "-joined parts — never a phrase inside a log line.
const CLI_RPC_RE =
  /(?:^|; |\n)velociraptor: error: query: rpc error: code = (Unavailable|DeadlineExceeded) desc = ([^;\n]*)/;

/**
 * The analyst's reason when `err` is a CONFIRMED transport failure (#3376), else undefined: the
 * runner's own per-query timeout (a tagged VeloQueryTimeoutError), or the velociraptor CLI failing
 * its gRPC call as Unavailable / DeadlineExceeded. The same words inside a reachable server's
 * diagnostics do not count. The raw gRPC text is never passed on: it carries the server's address.
 */
export function veloTransportFailure(err: unknown): string | undefined {
  if (err instanceof VeloQueryTimeoutError)
    return `${UNREACHABLE_PREFIX} (no answer within ${secondsText(err.timeoutMs)})`;
  const m = err instanceof Error ? err.message : "";
  const rpc = CLI_RPC_RE.exec(m);
  if (!rpc) return undefined;
  const [, code, desc] = rpc;
  const why =
    code === "DeadlineExceeded"
      ? "no answer before the deadline"
      : /connect: connection refused/i.test(desc)
        ? "connection refused"
        : /connect: no route to host/i.test(desc)
          ? "no route to host"
          : "connection failed";
  return `${UNREACHABLE_PREFIX} (${why})`;
}

const FLOW_RE = /^F\.[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$/;
const SERVER = "client_id='server'";

function flowIdOrThrow(flowId: string): string {
  if (!FLOW_RE.test(flowId)) throw new Error("invalid flow id");
  return flowId;
}

/** The server's Server.Utils.CreateCollector parameters, by name. */
export async function readCollectorDefinition(
  velo: CollectorVelo,
): Promise<Map<string, CollectorDefinitionParam>> {
  const { rows } = await velo.runProgram(COLLECTOR_DEFINITION_VQL);
  return parseCollectorDefinition(rows);
}

/**
 * Launch the CreateCollector server flow. QUIET: the program carries the password, so the child runs
 * without -v, the program reaches it through a private query file rather than its argv
 * (vqlQueryFiles.ts), and neither its program text nor its stderr is put into the error. Returns the
 * flow id.
 */
export async function launchCollectorFlow(
  velo: CollectorVelo,
  env: Readonly<Record<string, string>>,
): Promise<string> {
  let rows: unknown[];
  try {
    ({ rows } = await velo.runProgram(collectorLaunchProgram(env), undefined, true));
  } catch {
    // A failed run's message can carry the child's stderr, which may quote the program (and so the
    // base64 password). It is replaced, never passed on, logged or returned.
    throw new CollectorServerError(
      `The Velociraptor server refused the ${CREATE_COLLECTOR_ARTIFACT} launch; the server log has the reason`,
    );
  }
  const flow = (rows[0] as { Flow?: Record<string, unknown> } | undefined)?.Flow ?? {};
  const flowId = String(flow.flow_id ?? flow.FlowId ?? flow.session_id ?? "");
  if (!FLOW_RE.test(flowId))
    throw new CollectorServerError(
      `The Velociraptor server did not start ${CREATE_COLLECTOR_ARTIFACT}. The API user needs the COLLECT_SERVER permission; the server log has the reason`,
    );
  return flowId;
}

/** The flow's state (RUNNING / FINISHED / ERROR, "" when not found) and its error text. */
export async function collectorFlowState(
  velo: CollectorVelo,
  flowId: string,
): Promise<{ state: string; error: string }> {
  const id = flowIdOrThrow(flowId);
  const { rows } = await velo.runProgram(`SELECT state, status FROM flows(${SERVER}, flow_id='${id}')`);
  const r = (rows[0] ?? {}) as { state?: unknown; status?: unknown };
  const state = String(r.state ?? "")
    .trim()
    .toUpperCase();
  return { state, error: state === "ERROR" ? String(r.status ?? "").trim() : "" };
}

/** Ask the server to cancel the build flow. Best effort: the caller records the cancel either way. */
export async function cancelCollectorFlow(velo: CollectorVelo, flowId: string): Promise<void> {
  const id = flowIdOrThrow(flowId);
  await velo.runProgram(`SELECT cancel_flow(${SERVER}, flow_id='${id}') AS Cancelled FROM scope()`);
}

export interface CollectorUpload {
  path: string; // the collector program's path on the server's `fs` accessor
  fileName: string;
  size: number;
  sha256: string; // as the server reported it in the Repacked result
}

/** Where a server flow keeps its uploads on the `fs` accessor (lab-verified on 0.77.3). */
function flowUploadRoot(flowId: string): string {
  return `/clients/server/collections/${flowIdOrThrow(flowId)}/uploads/scope`;
}

const basename = (p: string): string => p.split(/[\\/]/).filter(Boolean).pop() ?? p;

/**
 * The collector program the flow built, from the artifact's own `Repacked` result row — an exact
 * path, size and SHA-256 reported by the server, not an extension guess. The flow also uploads
 * `data/spec.yaml`, which holds the encryption password in clear; it is never read. A result that is
 * not exactly one usable Repacked row fails the build.
 */
export async function locateCollectorUpload(velo: CollectorVelo, flowId: string): Promise<CollectorUpload> {
  const id = flowIdOrThrow(flowId);
  const { rows } = await velo.runProgram(
    `SELECT * FROM source(${SERVER}, flow_id='${id}', artifact='${CREATE_COLLECTOR_ARTIFACT}')`,
  );
  const found: CollectorUpload[] = [];
  for (const row of rows) {
    const rep = (row as { Repacked?: unknown } | null)?.Repacked as
      { Path?: unknown; Size?: unknown; sha256?: unknown } | undefined;
    if (!rep || typeof rep !== "object") continue;
    const p = typeof rep.Path === "string" ? rep.Path.trim() : "";
    const size = Number(rep.Size);
    const sha256 = String(rep.sha256 ?? "").toLowerCase();
    if (!p || /(^|[\\/])\.\.([\\/]|$)/.test(p) || /spec\.yaml$/i.test(p)) continue;
    if (!Number.isSafeInteger(size) || size <= 0 || !/^[0-9a-f]{64}$/.test(sha256)) continue;
    found.push({
      path: `${flowUploadRoot(id)}/${p.replace(/^[\\/]+/, "")}`,
      fileName: basename(p),
      size,
      sha256,
    });
  }
  if (found.length !== 1) throw new CollectorServerError("The server returned no single collector file");
  return found[0];
}

/**
 * Fixed read size, lab-verified: 2 MiB per query (~2.8 MB of base64). A larger answer exceeds the
 * API's 4 MiB gRPC message cap, so several chunks in one query fail; one query per chunk works.
 */
export const COLLECTOR_CHUNK_BYTES = 2 * 1024 * 1024;

/** The VQL reading one chunk of the flow's collector program, base64-encoded server-side. */
export function collectorChunkProgram(flowId: string, path: string, offset: number, length: number): string {
  const root = `${flowUploadRoot(flowId)}/`;
  if (!path.startsWith(root)) throw new Error("the collector path is not in this build's flow");
  return fsChunkProgram(path, offset, length);
}

/** One base64-encoded chunk of a file on the server's `fs` accessor; the path travels base64-encoded. */
export function fsChunkProgram(path: string, offset: number, length: number): string {
  const path64 = Buffer.from(path, "utf8").toString("base64");
  return (
    `SELECT base64encode(string=read_file(accessor='fs', filename=base64decode(string='${path64}'), ` +
    `offset=${Math.floor(offset)}, length=${Math.floor(length)})) AS Chunk FROM scope()`
  );
}

/**
 * Read the whole program in order, handing each decoded chunk to `onChunk`. Stops with an error on a
 * short read (the server no longer has the file, or it changed size), so a partial program is never
 * taken for a whole one. The caller verifies the SHA-256.
 */
export async function readCollectorUpload(
  velo: CollectorVelo,
  flowId: string,
  upload: Pick<CollectorUpload, "path" | "size">,
  onChunk: (chunk: Buffer) => Promise<void> | void,
  chunkBytes = COLLECTOR_CHUNK_BYTES,
): Promise<number> {
  return readServerChunks(
    velo,
    (offset, length) => collectorChunkProgram(flowId, upload.path, offset, length),
    upload.size,
    onChunk,
    chunkBytes,
  );
}

/**
 * The chunk loop behind every binary read from the server (the collector, and the stock program a
 * Generic package runs with, #3377): one query per chunk, a short read is an error.
 */
export async function readServerChunks(
  velo: CollectorVelo,
  chunkProgram: (offset: number, length: number) => string,
  size: number,
  onChunk: (chunk: Buffer) => Promise<void> | void,
  chunkBytes = COLLECTOR_CHUNK_BYTES,
): Promise<number> {
  let offset = 0;
  while (offset < size) {
    const length = Math.min(chunkBytes, size - offset);
    const { rows } = await velo.runProgram(chunkProgram(offset, length), Math.ceil(length * 1.4) + 64 * 1024);
    const b64 = (rows[0] as { Chunk?: unknown } | undefined)?.Chunk;
    const chunk = typeof b64 === "string" ? Buffer.from(b64, "base64") : Buffer.alloc(0);
    if (chunk.length === 0)
      throw new CollectorServerError("The Velociraptor server no longer has this collector; build it again");
    if (chunk.length > length)
      throw new CollectorServerError("The server returned more bytes than asked for");
    await onChunk(chunk);
    offset += chunk.length;
  }
  return offset;
}
