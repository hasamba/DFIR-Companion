// The full subject and issuer name of a certificate, as the text Athar's rules are written against:
// Go's `pkix.Name.String()` (Athar's scanner is Go). A rule may compare the whole text, so the order,
// the escaping and the fields Go does not name must be the same. Node's own text form keeps the
// certificate's order and OpenSSL's field names, so the names are read from the certificate's bytes.
//
// Go's form: a fixed field order (below); values of a repeated field joined with "+"; the LAST common
// name and serial number win; every other field at the end, last one first, as `oid=#<hex of its DER>`.

import type { X509Certificate } from "node:crypto";

export interface CertificateNames {
  /** Empty for an empty name; null when the name holds a value that is not readable text. */
  subject: string | null;
  issuer: string | null;
}

const NAMED: readonly { oid: string; label: string; lastOnly?: boolean }[] = [
  { oid: "2.5.4.5", label: "SERIALNUMBER", lastOnly: true },
  { oid: "2.5.4.3", label: "CN", lastOnly: true },
  { oid: "2.5.4.11", label: "OU" },
  { oid: "2.5.4.10", label: "O" },
  { oid: "2.5.4.17", label: "POSTALCODE" },
  { oid: "2.5.4.9", label: "STREET" },
  { oid: "2.5.4.7", label: "L" },
  { oid: "2.5.4.8", label: "ST" },
  { oid: "2.5.4.6", label: "C" },
];
const NAMED_OIDS = new Set(NAMED.map((f) => f.oid));

const TAG = { oid: 0x06, utf8: 0x0c, printable: 0x13, bmp: 0x1e, version: 0xa0 } as const;

interface Element {
  tag: number;
  content: Buffer;
}

/** The elements laid end to end in `buf`. Throws on a length that runs past the end. */
function elements(buf: Buffer): Element[] {
  const out: Element[] = [];
  let at = 0;
  while (at < buf.length) {
    const tag = buf[at++];
    let length = buf[at++];
    if (length >= 0x80) {
      const size = length & 0x7f;
      if (size === 0 || size > 4 || at + size > buf.length) throw new Error("bad DER length");
      length = buf.readUIntBE(at, size);
      at += size;
    }
    if (length === undefined || at + length > buf.length) throw new Error("DER element is cut short");
    out.push({ tag, content: buf.subarray(at, at + length) });
    at += length;
  }
  return out;
}

function oidText(content: Buffer): string {
  const arcs: number[] = [];
  let value = 0;
  for (const byte of content) {
    value = value * 128 + (byte & 0x7f);
    if (byte & 0x80) continue;
    arcs.push(value);
    value = 0;
  }
  const top = Math.min(2, Math.floor(arcs[0] / 40));
  return [top, arcs[0] - top * 40, ...arcs.slice(1)].join(".");
}

/** The bytes Go accepts in each one-byte text type; `*` and `&` are its own allowance. */
const BYTE_TEXT: Readonly<Record<number, RegExp>> = {
  0x12: /^[0-9 ]*$/, // NumericString
  [TAG.printable]: /^[A-Za-z0-9 '()+,\-./:=?*&]*$/,
  0x14: /^[^]*$/, // T61String, read as Latin-1
  0x16: /^[\x00-\x7f]*$/, // IA5String
};
// Surrogates and the code points reserved as "not a character".
const BAD_BMP = /[\ud800-\udfff\ufdd0-\ufdef\ufffe\uffff]/;

function bmpText(content: Buffer): string {
  if (content.length % 2) throw new Error("bad BMPString");
  const text = Buffer.from(content).swap16().toString("utf16le").replace(/\0$/, "");
  if (BAD_BMP.test(text)) throw new Error("bad BMPString");
  return text;
}

/** The text of one value. Throws where Go refuses the certificate: a wrong type, or bytes it bars. */
function valueText({ tag, content }: Element): string {
  if (tag === TAG.utf8) return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content);
  if (tag === TAG.bmp) return bmpText(content);
  const text = content.toString("latin1");
  if (!BYTE_TEXT[tag]?.test(text)) throw new Error(`unreadable name value of type ${tag}`);
  return text;
}

function escapeValue(value: string): string {
  const chars = [...value];
  return chars
    .map((c, i) => {
      const edgeSpace = c === " " && (i === 0 || i === chars.length - 1);
      return /[,+"\\<>;]/.test(c) || edgeSpace || (c === "#" && i === 0) ? `\\${c}` : c;
    })
    .join("");
}

/** A value of a field Go has no name for: `#` and the hex of its DER, re-encoded as Go does. */
function encodedValue(value: string): string {
  const bytes = Buffer.from(value, "utf8");
  const tag = /^[A-Za-z0-9 '()+,\-./:=?]*$/.test(value) ? TAG.printable : TAG.utf8;
  const size: number[] = [];
  for (let n = bytes.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 0xff);
  const length = bytes.length < 0x80 ? [bytes.length] : [0x80 | size.length, ...size];
  return `#${Buffer.concat([Buffer.from([tag, ...length]), bytes]).toString("hex")}`;
}

function nameText(name: Element): string | null {
  try {
    const attributes = elements(name.content)
      .flatMap((rdn) => elements(rdn.content))
      .map((attribute) => {
        const [type, value] = elements(attribute.content);
        if (type?.tag !== TAG.oid || !value) throw new Error("bad name attribute");
        return { oid: oidText(type.content), text: valueText(value) };
      });
    const named = NAMED.flatMap(({ oid, label, lastOnly }) => {
      const all = attributes.filter((a) => a.oid === oid).map((a) => a.text);
      const values = lastOnly ? all.slice(-1).filter(Boolean) : all;
      return values.length ? [values.map((v) => `${label}=${escapeValue(v)}`).join("+")] : [];
    });
    const others = attributes
      .filter((a) => !NAMED_OIDS.has(a.oid))
      .map((a) => `${a.oid}=${encodedValue(a.text)}`)
      .reverse();
    return [...named, ...others].join(",");
  } catch {
    // Attacker-controlled bytes: a name that cannot be read is "not known", never "has no name".
    return null;
  }
}

/** Both names of a certificate; null when its layout cannot be read. */
export function certificateNames(cert: X509Certificate): CertificateNames | null {
  try {
    const [certificate] = elements(cert.raw);
    const [tbs] = elements(certificate.content);
    const fields = elements(tbs.content);
    // version (optional, [0]), serial, signature algorithm, issuer, validity, subject
    const first = fields[0].tag === TAG.version ? 1 : 0;
    return { issuer: nameText(fields[first + 2]), subject: nameText(fields[first + 4]) };
  } catch {
    return null;
  }
}
