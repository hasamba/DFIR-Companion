/**
 * One password-encrypted zip member, decrypted as it streams from disk (#3336) — the `data.zip`
 * inside a Velociraptor password-protected offline collection, which can be many gigabytes, so it is
 * never held in memory. `analysis/zipCrypto.ts` holds the ciphers; this module reads the member's
 * raw bytes through yauzl (`decodeFileData: false`) and writes the plaintext to a file the caller
 * owns.
 *
 * NOTHING IS TRUSTED UNTIL THE END. The cheap password check (2 bytes for WinZip AES, 1 byte for
 * ZipCrypto) lets a wrong password through now and then, so the caller must not read the output until
 * this resolves: WinZip AES is proven by its HMAC, ZipCrypto and AE-1 by the CRC-32, and every entry by
 * its declared size. A failure after the cheap check is a `ZipEntryCorruptError`; a candidate that
 * fails it may still be a wrong password that slipped through, so the caller tries the next one.
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import type { FileHandle } from "node:fs/promises";
import { Transform, Writable, type Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { crc32, createInflateRaw } from "node:zlib";
import {
  AES_MAC_LENGTH,
  aesHeaderLength,
  createAesCtr,
  createZipCryptoDecipher,
  deriveAesKeys,
  parseAesExtra,
  verifyZipCryptoCheckByte,
  ZipPasswordError,
  type AesParams,
} from "../analysis/zipCrypto.js";
import type { Entry, ZipFile } from "../storage/zipMembers.js";

const ZIPCRYPTO_HEADER = 12;
const STRONG_ENCRYPTION_FLAG = 0x40;
const AES_METHOD = 99;

export type EntryEncryption =
  { scheme: "aes"; aes: AesParams } | { scheme: "zipcrypto" } | { scheme: "unsupported"; why: string };

/** The ciphertext authenticated or decrypted, but it is not what was encrypted (or the password slipped through). */
export class ZipEntryCorruptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZipEntryCorruptError";
  }
}

/** How an encrypted entry is protected; null when it is not encrypted. */
export function encryptionOf(entry: Entry): EntryEncryption | null {
  if (!entry.isEncrypted()) return null;
  if (entry.generalPurposeBitFlag & STRONG_ENCRYPTION_FLAG)
    return { scheme: "unsupported", why: "PKWARE strong encryption" };
  if (entry.compressionMethod === AES_METHOD) {
    const field = entry.extraFields.find((f) => f.id === 0x9901);
    const raw = field ? Buffer.concat([u16(0x9901), u16(field.data.length), field.data]) : Buffer.alloc(0);
    const aes = parseAesExtra(raw);
    if (!aes) return { scheme: "unsupported", why: "a WinZip AES entry with no readable AES header" };
    if (aes.actualMethod !== 0 && aes.actualMethod !== 8)
      return { scheme: "unsupported", why: `compression method ${aes.actualMethod} inside WinZip AES` };
    return { scheme: "aes", aes };
  }
  if (entry.compressionMethod !== 0 && entry.compressionMethod !== 8)
    return { scheme: "unsupported", why: `compression method ${entry.compressionMethod}` };
  return { scheme: "zipcrypto" };
}

function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n, 0);
  return b;
}

async function rawRange(zip: ZipFile, entry: Entry, start: number, end: number): Promise<Readable> {
  return zip.openReadStreamPromise(entry, { decodeFileData: false, start, end });
}

async function readRange(zip: ZipFile, entry: Entry, start: number, end: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of (await rawRange(zip, entry, start, end)) as AsyncIterable<Buffer>) chunks.push(c);
  return Buffer.concat(chunks);
}

/**
 * The cheap password check only: true when `password` passes the entry's verifier. A true answer is
 * not proof — decryptEntryToFile is.
 */
export async function passwordPassesCheck(
  zip: ZipFile,
  entry: Entry,
  enc: EntryEncryption,
  password: string,
): Promise<boolean> {
  if (enc.scheme === "unsupported") return false;
  try {
    if (enc.scheme === "aes") {
      const len = aesHeaderLength(enc.aes.strength);
      if (entry.compressedSize < len + AES_MAC_LENGTH)
        throw new ZipEntryCorruptError("AES entry is truncated");
      deriveAesKeys(await readRange(zip, entry, 0, len), password, enc.aes.strength);
      return true;
    }
    if (entry.compressedSize < ZIPCRYPTO_HEADER)
      throw new ZipEntryCorruptError("encrypted entry is truncated");
    const header = createZipCryptoDecipher(password)(await readRange(zip, entry, 0, ZIPCRYPTO_HEADER));
    return verifyZipCryptoCheckByte(header, entry.crc32, entry.lastModFileTime);
  } catch (err) {
    if (err instanceof ZipPasswordError && err.reason === "wrong-password") return false;
    throw err;
  }
}

/** Writes to `out` from offset 0, refusing more than `maxBytes`; tracks the CRC-32 of what it wrote. */
class BoundedFileSink extends Writable {
  written = 0;
  crc = 0;
  constructor(
    private readonly out: FileHandle,
    private readonly maxBytes: number,
  ) {
    super();
  }
  override _write(chunk: Buffer, _enc: BufferEncoding, done: (e?: Error | null) => void): void {
    if (this.written + chunk.length > this.maxBytes) {
      done(
        new ZipEntryCorruptError(`the encrypted member grew past ${this.maxBytes} bytes while decrypting`),
      );
      return;
    }
    this.crc = crc32(chunk, this.crc);
    const at = this.written;
    this.written += chunk.length;
    writeAll(this.out, chunk, at).then(() => done(), done);
  }
}

async function writeAll(out: FileHandle, chunk: Buffer, at: number): Promise<void> {
  let off = 0;
  while (off < chunk.length) {
    const { bytesWritten } = await out.write(chunk, off, chunk.length - off, at + off);
    off += bytesWritten;
  }
}

function mapStream(fn: (b: Buffer) => Buffer): Transform {
  return new Transform({
    transform(chunk: Buffer, _e, done) {
      done(null, fn(chunk));
    },
  });
}

/**
 * Decrypt (and inflate) `entry` into `out`, which the caller opened empty and owns. Resolves with the
 * plaintext size once the MAC / CRC / size all check out; otherwise throws — ZipPasswordError for a
 * wrong password the cheap check caught, ZipEntryCorruptError for anything after it. `maxBytes`
 * bounds what is written (the caller's share of the archive's expansion budget).
 */
export async function decryptEntryToFile(
  zip: ZipFile,
  entry: Entry,
  enc: EntryEncryption,
  password: string,
  out: FileHandle,
  maxBytes: number,
): Promise<number> {
  if (enc.scheme === "unsupported") throw new ZipPasswordError(enc.why, "unsupported-encryption");
  if (entry.uncompressedSize > maxBytes)
    throw new ZipEntryCorruptError(
      `the encrypted member declares ${entry.uncompressedSize} bytes, over the limit`,
    );
  const sink = new BoundedFileSink(out, Math.min(maxBytes, entry.uncompressedSize));
  const stages: (Transform | Readable)[] = [];
  let checkMac: (() => Promise<void>) | null = null;
  let method = entry.compressionMethod;
  let checkCrc = true;
  if (enc.scheme === "aes") {
    const head = aesHeaderLength(enc.aes.strength);
    const macAt = entry.compressedSize - AES_MAC_LENGTH;
    if (macAt < head) throw new ZipEntryCorruptError("AES entry is truncated");
    const keys = deriveAesKeys(await readRange(zip, entry, 0, head), password, enc.aes.strength);
    const hmac = createHmac("sha1", keys.macKey);
    const ctr = createAesCtr(keys.encKey);
    stages.push(await rawRange(zip, entry, head, macAt));
    stages.push(
      mapStream((c) => {
        hmac.update(c); // the MAC covers the CIPHERTEXT
        return ctr(c);
      }),
    );
    checkMac = async () => {
      const mac = await readRange(zip, entry, macAt, entry.compressedSize);
      if (!timingSafeEqual(hmac.digest().subarray(0, AES_MAC_LENGTH), mac))
        throw new ZipEntryCorruptError(
          "the encrypted member failed its authentication check (altered or corrupt)",
        );
    };
    method = enc.aes.actualMethod;
    checkCrc = enc.aes.aeVersion !== 2; // AE-2 zeroes the CRC; the MAC stands in for it
  } else {
    if (!(await passwordPassesCheck(zip, entry, enc, password)))
      throw new ZipPasswordError("wrong password for the encrypted member", "wrong-password");
    const decipher = createZipCryptoDecipher(password);
    let skip = ZIPCRYPTO_HEADER;
    stages.push(await rawRange(zip, entry, 0, entry.compressedSize));
    stages.push(
      mapStream((c) => {
        const plain = decipher(c);
        const cut = Math.min(skip, plain.length);
        skip -= cut;
        return plain.subarray(cut);
      }),
    );
  }
  if (method === 8) stages.push(createInflateRaw());
  try {
    await (pipeline as unknown as (streams: unknown[]) => Promise<void>)([...stages, sink]);
  } catch (err) {
    if (err instanceof ZipEntryCorruptError) throw err;
    throw new ZipEntryCorruptError(`the encrypted member could not be decrypted (${(err as Error).message})`);
  }
  await checkMac?.();
  if (sink.written !== entry.uncompressedSize)
    throw new ZipEntryCorruptError("the encrypted member decrypted to a different size than it declares");
  if (checkCrc && sink.crc >>> 0 !== entry.crc32 >>> 0)
    throw new ZipEntryCorruptError("the encrypted member failed its CRC-32 check (altered or corrupt)");
  return sink.written;
}
