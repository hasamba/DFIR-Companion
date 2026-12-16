import { describe, expect, it } from "vitest";
import { mkdtemp, readFile, readdir, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { gunzipBesideDrop, gunzippedName } from "../../src/composition/dropGunzip.js";
import { LinkGuardError } from "../../src/storage/noFollowRead.js";
import { DROP_DISK_HEADROOM_BYTES } from "../../src/composition/dropDiskBudget.js";

// A dropped gzip that is not a cloud export is decompressed beside itself for the next sweep.

describe("gunzippedName", () => {
  it("strips .gz, turns .tgz into .tar, and marks a gzip with neither", () => {
    expect(gunzippedName("auth.log.2.gz")).toBe("auth.log.2");
    expect(gunzippedName("Security.evtx.GZ")).toBe("Security.evtx");
    expect(gunzippedName("logs.tgz")).toBe("logs.tar");
    expect(gunzippedName("d41d8cd98f00b204")).toBe("d41d8cd98f00b204.decompressed");
    expect(gunzippedName(".gz")).toBe("decompressed");
  });
});

describe("gunzipBesideDrop", () => {
  it("never overwrites a file already there: the new one takes _N", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
    await writeFile(join(dir, "auth.log"), "existing");
    await writeFile(join(dir, "auth.log.gz"), gzipSync("new contents\n"));
    const r = await gunzipBesideDrop(dir, join(dir, "auth.log.gz"));
    expect(r).toMatchObject({ ok: true, submitted: expect.stringContaining("auth_1.log") });
    expect(await readFile(join(dir, "auth.log"), "utf8")).toBe("existing");
    expect(await readFile(join(dir, "auth_1.log"), "utf8")).toBe("new contents\n");
    // Decompressed in staging and published whole: nothing is left behind there.
    expect(await readdir(join(dir, ".hunt-zip-staging"))).toEqual([]);
  });

  it("leaves neither a partial file nor a staged one when the limit is passed", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
    await writeFile(join(dir, "big.log.gz"), gzipSync(Buffer.alloc(64 * 1024)));
    const r = await gunzipBesideDrop(dir, join(dir, "big.log.gz"), 4096);
    expect(r).toMatchObject({ ok: false, reason: expect.stringContaining("decompression limit") });
    expect(await readdir(dir)).toEqual([".hunt-zip-staging", "big.log.gz"]);
    expect(await readdir(join(dir, ".hunt-zip-staging"))).toEqual([]);
  });

  it("decompresses a binary payload byte for byte", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
    const evtx = Buffer.concat([Buffer.from("ElfFile\0"), Buffer.from([0, 1, 2, 255, 254])]);
    await writeFile(join(dir, "Security.evtx.gz"), gzipSync(evtx));
    expect((await gunzipBesideDrop(dir, join(dir, "Security.evtx.gz"))).ok).toBe(true);
    expect((await readFile(join(dir, "Security.evtx"))).equals(evtx)).toBe(true);
  });

  it.skipIf(process.platform === "win32")("refuses a symlinked gzip without writing anything", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
    const outside = await mkdtemp(join(tmpdir(), "dfir-gunzip-outside-"));
    await writeFile(join(outside, "secret.gz"), gzipSync("host file\n"));
    await symlink(join(outside, "secret.gz"), join(dir, "secret.gz"));
    await expect(gunzipBesideDrop(dir, join(dir, "secret.gz"))).rejects.toBeInstanceOf(LinkGuardError);
    expect(await readdir(dir)).toEqual(["secret.gz"]);
  });

  // #3673: the staged file is bounded by the disk's free space minus a reserve, not only by 8 GiB.
  describe("free disk space", () => {
    const freeOf = (bytes: number | undefined) => async () => bytes;

    it("refuses before writing anything when the disk is already inside its reserve", async () => {
      const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
      await writeFile(join(dir, "auth.log.gz"), gzipSync("line\n"));
      const probed: string[] = [];
      const probe = async (d: string) => (probed.push(d), DROP_DISK_HEADROOM_BYTES - 1);
      const r = await gunzipBesideDrop(dir, join(dir, "auth.log.gz"), undefined, probe);
      expect(r).toMatchObject({ ok: false, reason: expect.stringContaining("not enough free disk space") });
      expect(r.reason).not.toContain("gzip bomb");
      expect(await readdir(dir)).toEqual(["auth.log.gz"]);
      // The probe reads the folder the decompressed bytes are written to.
      expect(probed).toEqual([join(dir, ".hunt-zip-staging")]);
    });

    it("stops at the free-space budget with a disk reason and leaves nothing behind", async () => {
      const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
      await writeFile(join(dir, "big.log.gz"), gzipSync(Buffer.alloc(64 * 1024)));
      const probe = freeOf(DROP_DISK_HEADROOM_BYTES + 4096);
      const r = await gunzipBesideDrop(dir, join(dir, "big.log.gz"), undefined, probe);
      expect(r).toMatchObject({ ok: false, reason: expect.stringContaining("not enough free disk space") });
      expect(await readdir(dir)).toEqual([".hunt-zip-staging", "big.log.gz"]);
      expect(await readdir(join(dir, ".hunt-zip-staging"))).toEqual([]);
    });

    it("keeps the gzip-bomb reason when the fixed limit is the tighter one", async () => {
      const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
      await writeFile(join(dir, "big.log.gz"), gzipSync(Buffer.alloc(64 * 1024)));
      const r = await gunzipBesideDrop(
        dir,
        join(dir, "big.log.gz"),
        4096,
        freeOf(DROP_DISK_HEADROOM_BYTES + 8192),
      );
      expect(r).toMatchObject({ ok: false, reason: expect.stringContaining("decompression limit") });
    });

    it("decompresses exactly up to the budget", async () => {
      const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
      await writeFile(join(dir, "a.log.gz"), gzipSync(Buffer.alloc(4096, 0x41)));
      const r = await gunzipBesideDrop(
        dir,
        join(dir, "a.log.gz"),
        undefined,
        freeOf(DROP_DISK_HEADROOM_BYTES + 4096),
      );
      expect(r.ok).toBe(true);
      expect((await readFile(join(dir, "a.log"))).length).toBe(4096);
    });

    it("falls back to the fixed bound when free space cannot be read", async () => {
      const dir = await mkdtemp(join(tmpdir(), "dfir-gunzip-"));
      await writeFile(join(dir, "a.log.gz"), gzipSync("ok\n"));
      const r = await gunzipBesideDrop(dir, join(dir, "a.log.gz"), undefined, freeOf(undefined));
      expect(r.ok).toBe(true);
    });
  });
});
