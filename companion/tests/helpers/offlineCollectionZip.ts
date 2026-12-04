/**
 * Synthetic Velociraptor offline collection zips for the #3336 tests, built at runtime: a plain
 * collection (`collection_context.json`, `client_info.json`, `results/`, `uploads/`) and the
 * password-protected container (`data.zip` as a WinZip AES-256 / ZipCrypto member, beside an optional
 * `metadata.json`). Synthetic hosts (HOST-A) and example domains only.
 *
 * The encryptor here is written from the WinZip AES / PKWARE specifications on its own (per-block LE
 * counter, PBKDF2-SHA1, HMAC over the ciphertext), not from the decryptor under test; the decryptor
 * is also checked against 7-Zip and Info-ZIP archives in tests/composition/zipEncryptedEntry.test.ts.
 */
import { createCipheriv, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { crc32, deflateRawSync } from "node:zlib";

export interface RawMember {
  name: string;
  /** The bytes as stored (already compressed/encrypted). */
  data: Buffer;
  method: number;
  flags: number;
  crc: number;
  uncompressedSize: number;
  extra?: Buffer;
}

/** A plain, DEFLATED member. */
export function plainMember(name: string, content: Buffer | string): RawMember {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
  return {
    name,
    data: deflateRawSync(buf),
    method: 8,
    flags: 0x0800,
    crc: crc32(buf),
    uncompressedSize: buf.length,
  };
}

function aesCtr(key: Buffer, input: Buffer): Buffer {
  const out = Buffer.alloc(input.length);
  for (let off = 0, block = 1; off < input.length; off += 16, block++) {
    const counter = Buffer.alloc(16);
    counter.writeUInt32LE(block, 0);
    const c = createCipheriv("aes-256-ecb", key, null);
    c.setAutoPadding(false);
    const ks = c.update(counter);
    for (let i = 0; i < 16 && off + i < input.length; i++) out[off + i] = input[off + i] ^ ks[i];
  }
  return out;
}

/** A WinZip AES-256 member (AE-2 by default, as Velociraptor writes), deflated inside. */
export function aesMember(
  name: string,
  content: Buffer,
  password: string,
  opts: { ae?: 1 | 2; deflate?: boolean } = {},
): RawMember {
  const deflate = opts.deflate ?? true;
  const body = deflate ? deflateRawSync(content) : content;
  const salt = randomBytes(16);
  const derived = pbkdf2Sync(password, salt, 1000, 66, "sha1");
  const ct = aesCtr(derived.subarray(0, 32), body);
  const mac = createHmac("sha1", derived.subarray(32, 64)).update(ct).digest().subarray(0, 10);
  const extra = Buffer.alloc(11);
  extra.writeUInt16LE(0x9901, 0);
  extra.writeUInt16LE(7, 2);
  extra.writeUInt16LE(opts.ae ?? 2, 4);
  extra.write("AE", 6, "latin1");
  extra[8] = 3;
  extra.writeUInt16LE(deflate ? 8 : 0, 9);
  return {
    name,
    data: Buffer.concat([salt, derived.subarray(64, 66), ct, mac]),
    method: 99,
    flags: 0x0001,
    crc: (opts.ae ?? 2) === 2 ? 0 : crc32(content),
    uncompressedSize: content.length,
    extra,
  };
}

/** Assemble a zip from members (no data descriptors, no ZIP64). */
export function buildZip(members: readonly RawMember[]): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const m of members) {
    const name = Buffer.from(m.name, "utf8");
    const extra = m.extra ?? Buffer.alloc(0);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(51, 4);
    lh.writeUInt16LE(m.flags, 6);
    lh.writeUInt16LE(m.method, 8);
    lh.writeUInt16LE(0x6000, 10);
    lh.writeUInt16LE(0x5a21, 12);
    lh.writeUInt32LE(m.crc >>> 0, 14);
    lh.writeUInt32LE(m.data.length, 18);
    lh.writeUInt32LE(m.uncompressedSize, 22);
    lh.writeUInt16LE(name.length, 26);
    lh.writeUInt16LE(extra.length, 28);
    const local = Buffer.concat([lh, name, extra, m.data]);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(0x033f, 4);
    ch.writeUInt16LE(51, 6);
    ch.writeUInt16LE(m.flags, 8);
    ch.writeUInt16LE(m.method, 10);
    ch.writeUInt16LE(0x6000, 12);
    ch.writeUInt16LE(0x5a21, 14);
    ch.writeUInt32LE(m.crc >>> 0, 16);
    ch.writeUInt32LE(m.data.length, 20);
    ch.writeUInt32LE(m.uncompressedSize, 24);
    ch.writeUInt16LE(name.length, 28);
    ch.writeUInt16LE(extra.length, 30);
    ch.writeUInt32LE(offset, 42);
    centrals.push(Buffer.concat([ch, name, extra]));
    locals.push(local);
    offset += local.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(members.length, 8);
  eocd.writeUInt16LE(members.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

export const HOST = "HOST-A.example.com";
export const PSLIST_ROWS = [
  {
    Pid: 4242,
    Name: "powershell.exe",
    CommandLine: "powershell -enc AAAA",
    CreateTime: "2026-11-01T10:00:00Z",
  },
  { Pid: 4343, Name: "cmd.exe", CommandLine: "cmd /c whoami", CreateTime: "2026-11-01T10:01:00Z" },
];

export interface CollectionSpec {
  host?: string | null;
  artifacts?: string[];
  results?: Record<string, string>;
  uploads?: string[];
  csvTwins?: boolean;
}

const jsonl = (rows: readonly object[]): string => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";

/** A plain offline collection, as current Velociraptor releases lay it out. */
export function plainCollection(spec: CollectionSpec = {}): Buffer {
  const artifacts = spec.artifacts ?? ["Windows.System.Pslist", "Windows.EventLogs.Evtx/Security"];
  const results = spec.results ?? {
    "Windows.System.Pslist": jsonl(PSLIST_ROWS),
    "Windows.EventLogs.Evtx%2FSecurity": jsonl([
      { EventID: 4624, Computer: "HOST-A", TimeCreated: "2026-11-01T09:00:00Z" },
    ]),
  };
  const members: RawMember[] = [
    plainMember("collection_context.json", JSON.stringify({ session_id: "F.SYNTH", request: { artifacts } })),
  ];
  if (spec.host !== null)
    members.push(
      plainMember("client_info.json", JSON.stringify({ Hostname: "HOST-A", Fqdn: spec.host ?? HOST })),
    );
  members.push(plainMember("log.json", '{"message":"collection done"}\n'));
  for (const [stem, text] of Object.entries(results)) {
    members.push(plainMember(`results/${stem}.json`, text));
    if (spec.csvTwins) members.push(plainMember(`results/${stem}.csv`, "Pid,Name\n1,x\n"));
  }
  for (const u of spec.uploads ?? []) members.push(plainMember(u, "MZ synthetic upload"));
  return buildZip(members);
}

/** The password-protected container around `inner` (Velociraptor's `data.zip` layout). */
export function encryptedCollection(
  inner: Buffer,
  password: string,
  opts: { metadata?: object | null; ae?: 1 | 2 } = {},
): Buffer {
  const members = [aesMember("data.zip", inner, password, { ae: opts.ae ?? 2 })];
  if (opts.metadata !== null) members.push(plainMember("metadata.json", JSON.stringify(opts.metadata ?? {})));
  return buildZip(members);
}
