import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import {
  collectorChunkProgram,
  launchCollectorFlow,
  locateCollectorUpload,
  readCollectorUpload,
  veloTransportFailure,
  type CollectorVelo,
} from "../../src/integrations/velociraptor/collectorServer.js";
import {
  VelociraptorClient,
  type VqlRunner,
  type VelociraptorApiConfig,
  VeloQueryTimeoutError,
} from "../../src/integrations/velociraptor/velociraptorApi.js";

// #3336: reading the built collector back from the server, binary-safe and in chunks.

const ROOT = "/clients/server/collections/F.BUILD1/uploads/scope";

/** A non-UTF-8 payload: every byte value, a NUL-heavy run, and invalid UTF-8 sequences. */
function binaryPayload(size: number): Buffer {
  const b = Buffer.alloc(size);
  for (let i = 0; i < size; i++) b[i] = (i * 131 + 7) & 0xff;
  b.set([0xc3, 0x28, 0xa0, 0xa1, 0xe2, 0x28, 0xa1, 0xff, 0xfe, 0x00], 3);
  return b;
}

/** A fake server answering the chunk VQL from `payload`, recording each requested range. */
function fakeChunkServer(payload: Buffer, ranges: Array<[number, number]>): CollectorVelo {
  return {
    async runProgram(program: string) {
      const m = /offset=(\d+), length=(\d+)/.exec(program);
      if (!m) return { rows: [], reason: "" };
      const off = Number(m[1]);
      const len = Number(m[2]);
      ranges.push([off, len]);
      return { rows: [{ Chunk: payload.subarray(off, off + len).toString("base64") }], reason: "" };
    },
  };
}

describe("readCollectorUpload", () => {
  it("reassembles a multi-chunk binary with a short last chunk, byte for byte", async () => {
    const payload = binaryPayload(10_000 + 123);
    const ranges: Array<[number, number]> = [];
    const parts: Buffer[] = [];
    const n = await readCollectorUpload(
      fakeChunkServer(payload, ranges),
      "F.BUILD1",
      { path: `${ROOT}/Collector.exe`, size: payload.length },
      (c) => {
        parts.push(Buffer.from(c));
      },
      1000,
    );
    expect(n).toBe(payload.length);
    expect(ranges).toHaveLength(11);
    expect(ranges.at(-1)).toEqual([10_000, 123]);
    const back = Buffer.concat(parts);
    expect(createHash("sha256").update(back).digest("hex")).toBe(
      createHash("sha256").update(payload).digest("hex"),
    );
  });

  it("a server that no longer has the file fails instead of returning a partial program", async () => {
    const payload = binaryPayload(500);
    const velo = fakeChunkServer(payload, []);
    await expect(
      readCollectorUpload(velo, "F.BUILD1", { path: `${ROOT}/x`, size: 2000 }, () => {}, 1000),
    ).rejects.toThrow(/no longer has this collector/);
  });

  it("sends the upload path only as base64 and refuses a bad flow id", () => {
    const p = collectorChunkProgram("F.BUILD1", `${ROOT}/b'c.exe`, 0, 10);
    expect(p).not.toContain("b'c");
    expect(p).toContain(`base64decode(string='${Buffer.from(`${ROOT}/b'c.exe`).toString("base64")}')`);
    expect(() => collectorChunkProgram("F.X') OR 1=1 --", `${ROOT}/a`, 0, 1)).toThrow(/invalid flow id/);
  });
});

describe("locateCollectorUpload", () => {
  const velo = (results: unknown[]): CollectorVelo => ({
    async runProgram(program: string) {
      if (program.includes("FROM source(")) return { rows: results, reason: "" };
      return { rows: [], reason: "" };
    },
  });
  const SHA = "a".repeat(64);
  // The row shape a 0.77.3 server returns (lab-verified).
  const repacked = (over: Record<string, unknown> = {}) => ({
    Repacked: {
      Path: "/Collector_velociraptor-v0.77.3-linux-amd64-musl",
      Size: 78_000_000,
      sha256: SHA,
      md5: "b".repeat(32),
      Components: ["scope", "Collector_velociraptor-v0.77.3-linux-amd64-musl"],
      ...over,
    },
  });

  it("takes path, size and SHA-256 from the Repacked result, under the flow's upload root", async () => {
    const u = await locateCollectorUpload(velo([repacked()]), "F.B");
    expect(u).toEqual({
      path: "/clients/server/collections/F.B/uploads/scope/Collector_velociraptor-v0.77.3-linux-amd64-musl",
      fileName: "Collector_velociraptor-v0.77.3-linux-amd64-musl",
      size: 78_000_000,
      sha256: SHA,
    });
  });

  it("refuses no result, spec.yaml, a path escape or a missing hash", async () => {
    for (const rows of [
      [{}],
      [repacked({ Path: "/data/spec.yaml" })],
      [repacked({ Path: "/../../etc/passwd" })],
      [repacked({ sha256: "" })],
      [repacked(), repacked()],
    ])
      await expect(locateCollectorUpload(velo(rows), "F.B")).rejects.toThrow(
        "The server returned no single collector file",
      );
  });

  it("a chunk read outside this build's flow is refused", () => {
    expect(() =>
      collectorChunkProgram("F.B", "/clients/server/collections/F.OTHER/uploads/scope/x", 0, 1),
    ).toThrow(/not in this build's flow/);
  });
});

describe("the build launch is quiet", () => {
  const cfg: VelociraptorApiConfig = {
    apiConfigPath: "/x/api.yaml",
    binary: "velociraptor",
    timeoutMs: 5000,
    maxRows: 1000,
    maxOutputBytes: 1024 * 1024,
  };

  it("runs without -v and never puts the program or stderr into its error", async () => {
    const seen: Array<{ quiet?: boolean }> = [];
    const runner: VqlRunner = async (_s, opts) => {
      seen.push(opts);
      return { rows: [{ Flow: null }], raw: "", stderr: "ERROR: secret-password-here" };
    };
    const client = new VelociraptorClient(cfg, runner);
    const err = await launchCollectorFlow(client, {
      encryption_args: '{"password":"secret-password-here"}',
    }).catch((e: Error) => e);
    expect(seen[0].quiet).toBe(true);
    expect(String(err)).toMatch(/did not start Server.Utils.CreateCollector/);
    expect(String(err)).not.toContain("secret-password-here");
  });

  it("a runner that throws never passes its message (stderr, program) on", async () => {
    const runner: VqlRunner = async () => {
      throw new Error("Symbol parse error near 'secret-password-here'");
    };
    const err = await launchCollectorFlow(new VelociraptorClient(cfg, runner), {}).catch((e: Error) => e);
    expect(String(err)).toMatch(/refused the Server.Utils.CreateCollector launch/);
    expect(String(err)).not.toContain("secret-password-here");
  });

  it("returns the flow id the server started", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ Flow: { flow_id: "F.ABC123" } }], raw: "" });
    expect(await launchCollectorFlow(new VelociraptorClient(cfg, runner), {})).toBe("F.ABC123");
  });
});

// #3376: only a CONFIRMED transport failure reads as "could not be reached", and never with the raw
// gRPC text (it carries the server's address). The runner's own query timeout is a TAGGED error; a
// gRPC failure counts only as the CLI's top-level "velociraptor: error: query: rpc error:" line.
describe("veloTransportFailure (#3376)", () => {
  const msg = (m: string) => veloTransportFailure(new Error(m));
  const CLI = "velociraptor: error: query: rpc error:";
  it("names a refused connection without the address", () => {
    const out = msg(
      `${CLI} code = Unavailable desc = connection error: desc = "transport: Error while dialing: dial tcp 127.0.0.1:8001: connect: connection refused"`,
    );
    expect(out).toBe("The Velociraptor server could not be reached (connection refused)");
  });
  it("finds the CLI line after log diagnostics joined with '; '", () => {
    expect(msg(`Starting repository manager; ${CLI} code = Unavailable desc = connection error`)).toMatch(
      /\(connection failed\)$/,
    );
  });
  it("names the runner's tagged deadline in seconds", () => {
    expect(veloTransportFailure(new VeloQueryTimeoutError(60000))).toBe(
      "The Velociraptor server could not be reached (no answer within 60 s)",
    );
    expect(veloTransportFailure(new VeloQueryTimeoutError(1500))).toMatch(/within 1\.5 s\)$/);
  });
  it("covers no-route, a gRPC deadline and a bare transport Unavailable", () => {
    expect(msg(`${CLI} code = Unavailable desc = dial tcp 10.9.9.9:8001: connect: no route to host`)).toMatch(
      /\(no route to host\)$/,
    );
    expect(msg(`${CLI} code = DeadlineExceeded desc = context deadline exceeded`)).toMatch(
      /\(no answer before the deadline\)$/,
    );
    expect(msg(`${CLI} code = Unavailable desc = something`)).toMatch(/\(connection failed\)$/);
  });
  it("is undefined when a reachable server's diagnostics merely mention the same phrases", () => {
    expect(
      msg("http_client: Get https://x/: dial tcp 10.0.0.1:443: connect: connection refused"),
    ).toBeUndefined();
    expect(msg("upload: context deadline exceeded")).toBeUndefined();
    expect(msg("plugin returned Unavailable; code = Unavailable")).toBeUndefined();
    expect(msg("Symbol foo not found; rpc error: code = Unavailable desc = in a log line")).toBeUndefined();
    expect(msg("Velociraptor query timed out after 5000ms")).toBeUndefined(); // untagged text
  });
  it("is undefined for anything else: a spawn failure, a VQL error, a non-error", () => {
    expect(msg("spawn velociraptor ENOENT")).toBeUndefined();
    expect(msg("Symbol foo not found")).toBeUndefined();
    expect(veloTransportFailure(undefined)).toBeUndefined();
  });
});
