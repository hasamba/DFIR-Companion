// The certificate name as Athar writes it: Go's x509 `pkix.Name.String()` (spec Appendix A, `.dn`).
import { X509Certificate } from "node:crypto";
import { describe, expect, it } from "vitest";
import { certificateNames } from "../../../src/enrichment/athar/certificateName.js";
import { buildCert, type Attribute } from "./buildCert.js";
import { CA_ISSUED_PEM, SELF_SIGNED_PEM } from "./certFixtures.js";

const subject = (rdns: (Attribute | Attribute[])[]): string | null | undefined =>
  certificateNames(new X509Certificate(buildCert({ subject: rdns })))?.subject;

describe("certificateNames", () => {
  it("reads subject and issuer of certificates made by OpenSSL", () => {
    const jquery = "CN=jquery.com,OU=Certificate Authority,O=jQuery,C=US";
    expect(certificateNames(new X509Certificate(SELF_SIGNED_PEM))).toEqual({
      subject: jquery,
      issuer: jquery,
    });
    expect(certificateNames(new X509Certificate(CA_ISSUED_PEM))).toEqual({
      subject: jquery,
      issuer: "CN=Demo CA",
    });
  });

  it("writes one fixed order, whatever order the certificate uses", () => {
    const all: Attribute[] = [
      ["CN", "n"],
      ["SERIALNUMBER", "7"],
      ["STREET", "s"],
      ["O", "o"],
      ["C", "US"],
      ["POSTALCODE", "p"],
      ["L", "l"],
      ["OU", "u"],
      ["ST", "t"],
    ];
    expect(subject(all)).toBe("SERIALNUMBER=7,CN=n,OU=u,O=o,POSTALCODE=p,STREET=s,L=l,ST=t,C=US");
  });

  it("joins a repeated field with + and keeps the last common name", () => {
    expect(
      subject([
        ["OU", "a"],
        ["CN", "first"],
        ["OU", "b"],
        ["CN", "last"],
      ]),
    ).toBe("CN=last,OU=a+OU=b");
    expect(
      subject([
        [
          ["O", "o"],
          ["CN", "x"],
        ],
      ]),
    ).toBe("CN=x,O=o");
  });

  it("escapes as RFC 2253", () => {
    expect(subject([["O", 'Pantegana, Inc. + "x" <y>; \\z']])).toBe(
      'O=Pantegana\\, Inc. \\+ \\"x\\" \\<y\\>\\; \\\\z',
    );
    expect(subject([["CN", " #a "]])).toBe("CN=\\ #a\\ ");
    expect(subject([["CN", "#a#"]])).toBe("CN=\\#a#");
  });

  it("puts other fields at the end, last one first, as their encoded bytes", () => {
    const hex = (s: string): string => Buffer.from(s).toString("hex");
    expect(
      subject([
        ["EMAIL", "a@acme.example", 0x16],
        ["CN", "n"],
        ["DC", "acme", 0x16],
      ]),
    ).toBe(
      `CN=n,0.9.2342.19200300.100.1.25=#1304${hex("acme")},1.2.840.113549.1.9.1=#0c0e${hex("a@acme.example")}`,
    );
    const long = "x".repeat(200);
    expect(subject([["DC", long]])).toBe(`0.9.2342.19200300.100.1.25=#1381c8${hex(long)}`);
  });

  it("decodes BMPString and UTF-8 text", () => {
    expect(subject([["CN", Buffer.from([0x04, 0x16, 0x00, 0x41]), 0x1e]])).toBe("CN=ЖA");
    expect(subject([["CN", "Жук"]])).toBe("CN=Жук");
  });

  it("gives an empty name for an empty subject, and nothing for text it cannot read", () => {
    expect(subject([])).toBe("");
    expect(subject([["CN", Buffer.from([0, 0, 0, 65]), 0x1c]])).toBeNull(); // UniversalString: Go refuses it
  });
});
