import { describe, it, expect, afterEach } from "vitest";
import { mkdtemp, open, readFile, rm, writeFile, type FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { listZipMembers, openZip } from "../../src/storage/zipMembers.js";
import {
  decryptEntryToFile,
  encryptionOf,
  passwordPassesCheck,
  ZipEntryCorruptError,
} from "../../src/composition/zipEncryptedEntry.js";
import { aesMember, buildZip, plainMember } from "../helpers/offlineCollectionZip.js";

// Third-party archives (the same fixtures as tests/analysis/zipCrypto.test.ts, see there for how
// they were produced): 7-Zip AES-256 stored, 7-Zip AES-256 deflated (19 blocks — fails on a
// big-endian counter), Info-ZIP ZipCrypto with the data-descriptor check byte.
const AES_ZIP_B64 =
  "UEsDBDMAAQBjAGaB/VwAAAAAMwAAABcAAAAKAAsAc2FtcGxlLmJpbgGZBwACAEFFAwAAjSVbocfmvx3PE5161dsvWZeAGwRMGhH+" +
  "U3dNZiO2mA/QMCMLIAwEGRmcHEdlOo1WBP7zUEsBAj8DMwABAGMAZoH9XAAAAAAzAAAAFwAAAAoALwAAAAAAAAAggLSBAAAAAHNh" +
  "bXBsZS5iaW4KACAAAAAAAAEAGAC4I7e5Wx/dAQAAAAAAAAAAAAAAAAAAAAABmQcAAgBBRQMAAFBLBQYAAAAAAQABAGcAAABmAAAA" +
  "AAA=";
const AES_BIG_ZIP_B64 =
  "UEsDBDMAAQBjALCB/VwAAAAAQgEAAOgDAAAHAAsAYmlnLmJpbgGZBwACAEFFAwgAznxy0fDFGikZitS/zL9C4cbtevTbRU9oSTcl" +
  "90FtHMR8/3kflzvaMYkSLR8tD73AyKE98yGd339dy1TAMd+ClE8kfG9F9akAmxdF1CkVwIMhrshTKOuTtFYkI1Lgnp9qcabmsPlR" +
  "Cbj2lmanL1wdagvK8fyCVk/Q4p3cHAy+FWPOhXIzkAyyl22OQKeXKJiOaN99my8geQJqtHcRVXGlZWnJCUGqgGYrhy/kJIEBxPTu" +
  "QDRqYoGVbexXewZBktHQxIz8lbf0dCAeSYvl+VWLaWXMZTFircZ2cgjsUqOP07aI189Xmlsqe6h2kW/Y9I8CzjnPrQ8ay0Bq8+8c" +
  "RkB/ZFZbyB7oUjVemEC43tOVT0WJstYNe8KsGRnMGk9SOphoOlPwXvDTC//zkvt7bgARk4XCevvxLMBn1ZjP8MylZGZztVBLAQI/" +
  "AzMAAQBjALCB/VwAAAAAQgEAAOgDAAAHAC8AAAAAAAAAIIC0gQAAAABiaWcuYmluCgAgAAAAAAABABgAymVADVwf3QEAAAAAAAAA" +
  "AAAAAAAAAAAAAZkHAAIAQUUDCABQSwUGAAAAAAEAAQBkAAAAcgEAAAAA";
const ZC_ZIP_B64 =
  "UEsDBAoACQAAAGWB/VzrJ0KsIwAAABcAAAAKABwAc2FtcGxlLmJpblVUCQAD7vtpau77aWp1eAsAAQToAwAABOgDAACSY93uO3OX" +
  "/aoYARCx5Jfbd3EGx/7tlqbVxQgzvT21C/Kx6FBLBwjrJ0KsIwAAABcAAABQSwECHgMKAAkAAABlgf1c6ydCrCMAAAAXAAAACgAY" +
  "AAAAAAABAAAAtIEAAAAAc2FtcGxlLmJpblVUBQAD7vtpanV4CwABBOgDAAAE6AMAAFBLBQYAAAAAAQABAFAAAAB3AAAAAAA=";

let dir = "";
const handles: FileHandle[] = [];
afterEach(async () => {
  for (const h of handles.splice(0)) await h.close().catch(() => undefined);
  if (dir) await rm(dir, { recursive: true, force: true });
  dir = "";
});

async function decryptFirst(archive: Buffer, password: string): Promise<Buffer> {
  dir = dir || (await mkdtemp(join(tmpdir(), "zip-enc-")));
  const zpath = join(dir, `a${handles.length}.zip`);
  await writeFile(zpath, archive);
  const h = await open(zpath, "r");
  handles.push(h);
  const zip = await openZip(h);
  const [m] = (await listZipMembers(zip)).filter((x) => !x.dir);
  const enc = encryptionOf(m.entry)!;
  const outPath = join(dir, `out${handles.length}`);
  const out = await open(outPath, "w+");
  handles.push(out);
  await decryptEntryToFile(zip, m.entry, enc, password, out, 1 << 20);
  return readFile(outPath);
}

describe("decryptEntryToFile against third-party archives", () => {
  it("opens a 7-Zip AES-256 stored entry", async () => {
    expect((await decryptFirst(Buffer.from(AES_ZIP_B64, "base64"), "infected")).toString()).toBe(
      "MZ fake sample payload\n",
    );
  });

  it("opens a 7-Zip AES-256 deflated entry across many blocks", async () => {
    expect((await decryptFirst(Buffer.from(AES_BIG_ZIP_B64, "base64"), "infected")).length).toBe(1000);
  });

  it("opens an Info-ZIP ZipCrypto entry", async () => {
    expect((await decryptFirst(Buffer.from(ZC_ZIP_B64, "base64"), "infected")).toString()).toBe(
      "MZ fake sample payload\n",
    );
  });
});

async function memberOf(archive: Buffer) {
  dir = dir || (await mkdtemp(join(tmpdir(), "zip-enc-")));
  const zpath = join(dir, `m${handles.length}.zip`);
  await writeFile(zpath, archive);
  const h = await open(zpath, "r");
  handles.push(h);
  const zip = await openZip(h);
  const [m] = (await listZipMembers(zip)).filter((x) => !x.dir);
  return { zip, m };
}

describe("passwords and integrity", () => {
  const content = Buffer.from("PK synthetic inner payload ".repeat(500));

  it("the cheap check rejects a wrong password and accepts the right one", async () => {
    const { zip, m } = await memberOf(buildZip([aesMember("data.zip", content, "right-pw")]));
    const enc = encryptionOf(m.entry)!;
    expect(enc.scheme).toBe("aes");
    expect(await passwordPassesCheck(zip, m.entry, enc, "wrong-pw")).toBe(false);
    expect(await passwordPassesCheck(zip, m.entry, enc, "right-pw")).toBe(true);
  });

  it("decrypts AE-1 (CRC checked) and AE-2 entries to the original bytes", async () => {
    for (const ae of [1, 2] as const) {
      const out = await decryptFirst(buildZip([aesMember("data.zip", content, "pw", { ae })]), "pw");
      expect(out.equals(content)).toBe(true);
    }
  });

  it("a flipped ciphertext bit fails the MAC as corrupt, never as plaintext", async () => {
    const archive = buildZip([aesMember("data.zip", content, "pw", { deflate: false })]);
    archive[30 + "data.zip".length + 11 + 16 + 2 + 40] ^= 0x01; // inside the ciphertext
    await expect(decryptFirst(archive, "pw")).rejects.toBeInstanceOf(ZipEntryCorruptError);
  });

  it("an unencrypted member has no encryption", async () => {
    const { m } = await memberOf(buildZip([plainMember("a.txt", "x")]));
    expect(encryptionOf(m.entry)).toBeNull();
  });
});
