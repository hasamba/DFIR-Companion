import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { mkdtemp, open, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { downloadVerified, writeAll } from "../../src/routes/veloCollectorDownload.js";
import type { RouteContext } from "../../src/routes/context.js";
import type { CollectorVelo } from "../../src/integrations/velociraptor/collectorServer.js";

// #3377 review: a staged download is served only when EVERY byte reached the disk. A short write is
// written again until done; a write that makes no progress, or a staged file of the wrong size, fails.

const payload = Buffer.from("0123456789abcdefghij");
const sha = createHash("sha256").update(payload).digest("hex");
const velo = {} as CollectorVelo;
const read = async (_v: CollectorVelo, onChunk: (c: Buffer) => Promise<void>) => {
  await onChunk(payload);
  return payload.length;
};

describe("writeAll", () => {
  it("loops over short writes until every byte is written", async () => {
    const got: Buffer[] = [];
    const handle = {
      write: async (buf: Buffer, off: number, len: number) => {
        const n = Math.min(3, len);
        got.push(Buffer.from(buf.subarray(off, off + n)));
        return { bytesWritten: n };
      },
    };
    await writeAll(handle, payload);
    expect(Buffer.concat(got).equals(payload)).toBe(true);
  });

  it("fails on a write that makes no progress", async () => {
    await expect(writeAll({ write: async () => ({ bytesWritten: 0 }) }, payload)).rejects.toThrow(/write/);
  });
});

describe("downloadVerified checks the staged file's size", () => {
  it("a handle that claims a full write but writes less fails, and leaves no staged copy", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-dlwrite-"));
    const ctx = { store: { casesRoot: root } } as unknown as RouteContext;
    const lying = (async (path: string, flags: string, mode: number) => {
      const real = await open(path, flags, mode);
      return {
        write: async (buf: Buffer, off: number, len: number) => {
          await real.write(buf, off, Math.floor(len / 2)); // half on disk…
          return { bytesWritten: len }; // …but reports all of it
        },
        close: () => real.close(),
      };
    }) as unknown as typeof open;
    const out = await downloadVerified(
      ctx,
      velo,
      { size: payload.length, sha256: sha, mismatch: "x", read },
      lying,
    );
    expect(out.ok).toBe(false);
    expect(out.ok ? "" : out.error).toMatch(/staged/);
    expect(await readdir(join(root, ".export-staging")).catch(() => [])).toEqual([]);
  });

  it("an honest write is served", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-dlwrite-"));
    const ctx = { store: { casesRoot: root } } as unknown as RouteContext;
    const out = await downloadVerified(ctx, velo, { size: payload.length, sha256: sha, mismatch: "x", read });
    expect(out.ok).toBe(true);
  });
});
