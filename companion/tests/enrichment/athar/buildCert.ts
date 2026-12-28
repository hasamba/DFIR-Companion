// Test helper: a real, signed certificate with any subject and issuer, so a rule's certificate tests
// run through the same reading of Shodan's chain as live enrichment. The keys live only in memory.
import { X509Certificate, generateKeyPairSync, sign } from "node:crypto";
import {
  bitString,
  objectIdentifier,
  sequence,
  set,
  time,
  tlv,
  unsignedInteger,
  utf8String,
} from "../../../src/http/der.js";

const OID: Record<string, string> = {
  C: "2.5.4.6",
  O: "2.5.4.10",
  OU: "2.5.4.11",
  CN: "2.5.4.3",
  L: "2.5.4.7",
  ST: "2.5.4.8",
  STREET: "2.5.4.9",
  POSTALCODE: "2.5.4.17",
  SERIALNUMBER: "2.5.4.5",
  EMAIL: "1.2.840.113549.1.9.1",
  DC: "0.9.2342.19200300.100.1.25",
};

/** One attribute: type, value, and the ASN.1 string tag to write it with (UTF8String by default). */
export type Attribute = [type: string, value: string | Buffer, tag?: number];

const ec = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const OWN = ec();
const OTHER = ec();

/** One RDN per attribute; an array of attributes is one multi-value RDN. */
function name(rdns: (Attribute | Attribute[])[]): Buffer {
  const one = ([type, value, tag]: Attribute): Buffer =>
    sequence(
      objectIdentifier(OID[type]),
      typeof value === "string" && tag === undefined
        ? utf8String(value)
        : tlv(tag ?? 0x0c, Buffer.from(value)),
    );
  return sequence(
    ...rdns.map((r) => set(...(Array.isArray(r[0]) ? (r as Attribute[]) : [r as Attribute]).map(one))),
  );
}

export function buildCert(spec: {
  subject: (Attribute | Attribute[])[];
  issuer?: (Attribute | Attribute[])[];
  selfSigned?: boolean;
}): string {
  const algorithm = sequence(objectIdentifier("1.2.840.10045.4.3.2")); // ecdsa-with-SHA256
  const tbs = sequence(
    unsignedInteger(Buffer.from([1])),
    algorithm,
    name(spec.issuer ?? spec.subject),
    sequence(time(new Date("2026-01-01T00:00:00Z")), time(new Date("2036-01-01T00:00:00Z"))),
    name(spec.subject),
    OWN.publicKey.export({ type: "spki", format: "der" }),
  );
  const signature = sign("sha256", tbs, spec.selfSigned ? OWN.privateKey : OTHER.privateKey);
  const der = sequence(tbs, algorithm, bitString(signature));
  return `-----BEGIN CERTIFICATE-----\n${der.toString("base64").replace(/.{1,64}/g, "$&\n")}-----END CERTIFICATE-----\n`;
}

export const sha256Of = (pem: string): string =>
  new X509Certificate(pem).fingerprint256.replace(/:/g, "").toLowerCase();

/** `CN=a,O=b\, c` → attributes in certificate order (the text form is reversed). */
export function attributesOf(dn: string): Attribute[] {
  return dn
    .split(/(?<!\\),\s*/)
    .map((part): Attribute => {
      const i = part.indexOf("=");
      return [part.slice(0, i).trim(), part.slice(i + 1).replace(/\\(.)/g, "$1")];
    })
    .reverse();
}
