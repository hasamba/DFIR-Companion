import { describe, expect, it } from "vitest";
import { X509Certificate } from "node:crypto";
import { shodanServiceFields } from "../../../src/enrichment/athar/shodanFields.js";
import { resolveField } from "../../../src/enrichment/athar/fields.js";
import { buildCert } from "./buildCert.js";
import * as certs from "./certFixtures.js";

describe("Shodan banner → Athar fields (#3168)", () => {
  it("maps the HTTP fields per Athar Appendix A", () => {
    const f = shodanServiceFields({
      port: 8443,
      transport: "tcp",
      http: {
        status: 200,
        title: "ARTEX — Console",
        html: "<html>x</html>",
        html_hash: -123,
        server: "nginx",
        headers: { server: "nginx", "set-cookie": "sid=1" },
        favicon: { hash: -576220750 },
      },
    });
    expect(f.values.get("service.port")).toEqual(["8443"]);
    expect(f.values.get("http.status_code")).toEqual(["200"]);
    expect(f.values.get("http.title")).toEqual(["ARTEX — Console"]);
    expect(f.values.get("http.body")).toEqual(["<html>x</html>"]);
    expect(f.values.get("http.body.mmh3")).toEqual(["-123"]);
    expect(f.values.get("http.favicon.mmh3")).toEqual(["-576220750"]);
    expect(f.values.get("http.headers.set-cookie")).toEqual(["sid=1"]);
    expect(resolveField(f, "http.headers.www-authenticate")).toEqual({ kind: "absent" });
  });

  it("reads headers from a complete raw head in `data`, never from a cut one", () => {
    const full = shodanServiceFields({
      data: "HTTP/1.1 401 Unauthorized\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n",
      http: { title: "x" },
    });
    expect(full.values.get("http.headers.set-cookie")).toEqual(["a=1", "b=2"]);
    expect(full.values.get("http.status_code")).toEqual(["401"]);
    const cut = shodanServiceFields({
      data: "HTTP/1.1 401 Unauthorized\r\nServer: x\r\n",
      http: { title: "x" },
    });
    expect(resolveField(cut, "http.headers.www-authenticate")).toEqual({ kind: "unknown" });
  });

  it("never maps Shodan's http.location (the request path) as the Location header", () => {
    const f = shodanServiceFields({ http: { title: "x", headers: {} }, ...({ location: "/" } as object) });
    expect(resolveField(f, "http.headers.location")).toEqual({ kind: "absent" });
  });

  it("caps http.body at 1 MiB and marks it incomplete", () => {
    const f = shodanServiceFields({ http: { html: "a".repeat(1024 * 1024 + 5) } });
    expect(f.values.get("http.body")![0].length).toBe(1024 * 1024);
    expect(f.incomplete.has("http.body")).toBe(true);
  });

  it("maps certificate names and fingerprints, SSH banner and key exchange", () => {
    const f = shodanServiceFields({
      data: "SSH-2.0-OpenSSH_9.6\nKey type: ssh-ed25519",
      ssl: {
        cert: {
          subject: { CN: "multiplayer", O: "Acme" },
          issuer: { CN: "operators" },
          fingerprint: { sha256: "AB12", sha1: "CD34" },
        },
        jarm: "2ad",
      },
      ssh: { kex: { kex_algorithms: ["curve25519-sha256"] } },
    });
    expect(f.values.get("tls.cert.subject.cn")).toEqual(["multiplayer"]);
    expect(f.values.get("tls.cert.subject.o")).toEqual(["Acme"]);
    expect(f.values.get("tls.cert.issuer.cn")).toEqual(["operators"]);
    expect(f.values.get("tls.cert.sha256")).toEqual(["ab12"]);
    expect(f.values.get("tls.cert.sha1")).toEqual(["cd34"]);
    expect(f.values.get("ssh.banner")).toEqual(["SSH-2.0-OpenSSH_9.6"]);
    expect(f.values.get("ssh.kex_algorithms")).toEqual(["curve25519-sha256"]);
    expect(f.tls).toBe(true);
    // No PEM chain → the SAN cannot be read: unknown, never absent.
    expect(resolveField(f, "tls.cert.san")).toEqual({ kind: "unknown" });
    expect(resolveField(f, "tls.cert.subject.dn")).toEqual({ kind: "unknown" });
    expect(resolveField(f, "http.body.sha256")).toEqual({ kind: "unknown" });
  });

  it("reads the leaf SAN from the PEM chain when its fingerprint matches ssl.cert.fingerprint.sha256", () => {
    const pem = SELF_SIGNED_PEM;
    const fp = new X509Certificate(pem).fingerprint256.replace(/:/g, "").toLowerCase();
    const f = shodanServiceFields({ ssl: { cert: { fingerprint: { sha256: fp } }, chain: [pem] } });
    expect(f.values.get("tls.cert.san")).toEqual(["antifox.c2.example"]);
    const other = shodanServiceFields({ ssl: { cert: { fingerprint: { sha256: "00" } }, chain: [pem] } });
    expect(resolveField(other, "tls.cert.san")).toEqual({ kind: "unknown" });
  });
});

// A throwaway self-signed certificate (SAN DNS:antifox.c2.example), generated for this test only.
const SELF_SIGNED_PEM = `-----BEGIN CERTIFICATE-----
MIIBmDCCAT6gAwIBAgIUG0qrkDJuANEZAh7eojhBXTOlPyEwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHYW50aWZveDAeFw0yNjEyMDMwNzU1MzVaFw0zNjExMzAwNzU1
MzVaMBIxEDAOBgNVBAMMB2FudGlmb3gwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AATWAHUIhWQKJv9pKPreW20nm3NbJ03Rl240EaXZhZktfWcvlizee/22l7HzvrKx
XB2FRTP7Dp8nqTaJtWIiu3Pko3IwcDAdBgNVHQ4EFgQUXAl0+Jt7QIdxaHpeTkob
JBZ+rZQwHwYDVR0jBBgwFoAUXAl0+Jt7QIdxaHpeTkobJBZ+rZQwDwYDVR0TAQH/
BAUwAwEB/zAdBgNVHREEFjAUghJhbnRpZm94LmMyLmV4YW1wbGUwCgYIKoZIzj0E
AwIDSAAwRQIgQqonApSGPL5BCmBFpLkV7GQS+6LuUyaQnaYyUVnL92sCIQDSLGC8
OpLKmHfqBt3LC7ynTIcHUUZYxWewqbNWh8phUg==
-----END CERTIFICATE-----`;

describe("tls.cert.self_signed from the leaf certificate (#4336)", () => {
  const NAME = "tls.cert.self_signed";
  const fingerprint = (pem: string): string =>
    new X509Certificate(pem).fingerprint256.replace(/:/g, "").toLowerCase();
  const withLeaf = (pem: string, chain: unknown[] = [pem]) =>
    shodanServiceFields({ ssl: { cert: { fingerprint: { sha256: fingerprint(pem) } }, chain } });

  it("is true only when subject equals issuer and the certificate's own key signed it", () => {
    expect(withLeaf(certs.SELF_SIGNED_PEM).values.get(NAME)).toEqual(["true"]);
    expect(withLeaf(certs.SAME_NAME_OTHER_KEY_PEM).values.get(NAME)).toEqual(["false"]);
    expect(withLeaf(certs.CA_ISSUED_PEM).values.get(NAME)).toEqual(["false"]);
  });

  it("reads the leaf, not another certificate of the chain", () => {
    const f = withLeaf(certs.CA_ISSUED_PEM, [certs.SELF_SIGNED_PEM, certs.CA_ISSUED_PEM]);
    expect(f.values.get(NAME)).toEqual(["false"]);
  });

  it("stays unknown, never false, without a usable leaf certificate", () => {
    const fp = fingerprint(certs.SELF_SIGNED_PEM);
    for (const ssl of [
      { cert: { fingerprint: { sha256: fp } } },
      { cert: { fingerprint: { sha256: fp } }, chain: ["not a certificate"] },
      { cert: { fingerprint: { sha256: fp } }, chain: [certs.CA_ISSUED_PEM] },
      { chain: [certs.SELF_SIGNED_PEM] },
    ])
      expect(resolveField(shodanServiceFields({ ssl }), NAME)).toEqual({ kind: "unknown" });
  });

  it("reads the full subject and issuer names from the leaf, else leaves them unknown", () => {
    const f = withLeaf(certs.CA_ISSUED_PEM);
    expect(f.values.get("tls.cert.subject.dn")).toEqual([
      "CN=jquery.com,OU=Certificate Authority,O=jQuery,C=US",
    ]);
    expect(f.values.get("tls.cert.issuer.dn")).toEqual(["CN=Demo CA"]);
    const none = shodanServiceFields({ ssl: { cert: { fingerprint: { sha256: "00" } } } });
    for (const k of ["tls.cert.subject.dn", "tls.cert.issuer.dn"])
      expect(resolveField(none, k)).toEqual({ kind: "unknown" });
  });

  it("leaves a name it cannot read unknown, so neither a test nor its negation is decided", () => {
    const f = withLeaf(buildCert({ subject: [["CN", "Example@Lab", 0x13]], issuer: [["CN", "Demo CA"]] }));
    expect(resolveField(f, "tls.cert.subject.dn")).toEqual({ kind: "unknown" });
    expect(f.values.get("tls.cert.issuer.dn")).toEqual(["CN=Demo CA"]);
  });

  it("a leaf without a SAN has no SAN, and is still checked", () => {
    const f = withLeaf(certs.SELF_SIGNED_PEM);
    expect(resolveField(f, "tls.cert.san")).toEqual({ kind: "absent" });
    expect(resolveField(f, NAME)).toMatchObject({ kind: "present" });
  });
});

describe("Shodan fields that are sometimes not recorded (#3168)", () => {
  it("a missing favicon, body or body hash on an HTTP service is unknown, never absent", () => {
    const f = shodanServiceFields({ port: 80, http: { title: "x", headers: {} } });
    expect(resolveField(f, "http.favicon.mmh3")).toEqual({ kind: "unknown" });
    expect(resolveField(f, "http.body")).toEqual({ kind: "unknown" });
    expect(resolveField(f, "http.body.mmh3")).toEqual({ kind: "unknown" });
  });

  it("an empty body is a recorded empty body", () => {
    const f = shodanServiceFields({ port: 80, http: { title: "x", html: "", headers: {} } });
    expect(resolveField(f, "http.body")).toEqual({ kind: "present", values: [""], complete: true });
  });

  it("a non-HTTP service has no HTTP fields at all", () => {
    const f = shodanServiceFields({ port: 22, data: "SSH-2.0-OpenSSH_9.6" });
    expect(resolveField(f, "http.favicon.mmh3")).toEqual({ kind: "absent" });
    expect(resolveField(f, "http.headers.server")).toEqual({ kind: "absent" });
  });
});
