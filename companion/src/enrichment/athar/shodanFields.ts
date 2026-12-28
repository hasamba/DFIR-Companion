// Map one service of a Shodan host record (`data[]`, one banner) to Athar's field taxonomy (#3168).
// Field names follow Athar spec Appendix A (Shodan column) and Shodan's banner schema
// (https://datapedia.shodan.io/banner.schema.json). Every value is attacker-controlled: it is what
// the service returned to Shodan's crawler. Nothing here contacts the host.
//
// Not mapped on purpose: Shodan's `http.location` is the request PATH, not the Location header;
// `http.redirects` are other responses (one rule matches one response).

import { X509Certificate } from "node:crypto";
import { certificateNames } from "./certificateName.js";
import type { ServiceFields } from "./fields.js";
import { MAX_VALUE_CHARS } from "./evaluate.js";

export interface ShodanBanner {
  port?: number;
  transport?: string;
  timestamp?: string;
  data?: string;
  product?: string;
  http?: {
    status?: number;
    title?: string;
    html?: string;
    html_hash?: number;
    server?: string;
    headers?: Record<string, unknown>;
    favicon?: { hash?: number };
  } | null;
  ssl?: {
    cert?: {
      subject?: Record<string, unknown>;
      issuer?: Record<string, unknown>;
      fingerprint?: { sha1?: string; sha256?: string };
    };
    chain?: unknown[];
    jarm?: string;
    ja3s?: string;
  } | null;
  ssh?: { kex?: { kex_algorithms?: unknown[] } } | null;
}

const MAX_CHAIN_CERTS = 10;
const MAX_HEADERS = 200;
/**
 * An HTML title is short. The cap bounds every title pattern, detection and extract, against an
 * attacker-padded title: the bundled ARTEX brand extract and the Matanbuchus title rule backtrack
 * quadratically on a long one (#3838). A cut title is flagged incomplete, like the banner and body.
 */
export const MAX_TITLE_CHARS = 4096;

const s = (v: unknown): string | undefined => (typeof v === "string" && v.length ? v : undefined);
const n = (v: unknown): string | undefined =>
  typeof v === "number" && Number.isFinite(v) ? String(Math.trunc(v)) : undefined;

/** Parse the header block at the start of an HTTP banner; null when it does not end (cut short). */
export function parseHttpHead(data: string): Map<string, string[]> | null {
  if (!/^HTTP\/\d/.test(data)) return null;
  const end = data.search(/\r?\n\r?\n/);
  if (end < 0) return null;
  const out = new Map<string, string[]>();
  for (const line of data
    .slice(0, end)
    .split(/\r?\n/)
    .slice(1, MAX_HEADERS + 1)) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const name = line.slice(0, i).trim().toLowerCase();
    const value = line.slice(i + 1).trim();
    out.set(name, [...(out.get(name) ?? []), value]);
  }
  return out;
}

/** The leaf certificate, read from Shodan's PEM chain by its fingerprint; null when not available. */
function leafCertificate(ssl: NonNullable<ShodanBanner["ssl"]>): X509Certificate | null {
  const want = s(ssl.cert?.fingerprint?.sha256)
    ?.toLowerCase()
    .replace(/[^0-9a-f]/g, "");
  if (!want || !Array.isArray(ssl.chain)) return null;
  for (const pem of ssl.chain.slice(0, MAX_CHAIN_CERTS)) {
    if (typeof pem !== "string") continue;
    try {
      const cert = new X509Certificate(pem);
      if (cert.fingerprint256.toLowerCase().replace(/:/g, "") === want) return cert;
    } catch {
      // A malformed PEM is skipped; the fields read from the leaf then stay unknown.
    }
  }
  return null;
}

/** DNS names and IPs of a certificate. */
function sanOf(cert: X509Certificate): string[] {
  return (cert.subjectAltName ?? "")
    .split(/,\s*/)
    .map((p) => /^(?:DNS|IP Address):(.+)$/.exec(p.trim())?.[1]?.trim())
    .filter((x): x is string => Boolean(x));
}

/**
 * Athar spec: subject equals issuer and the signature verifies with the certificate's own key (#4336).
 * null when the key or signature cannot be checked: that is "not known", never "not self-signed".
 */
function selfSigned(cert: X509Certificate): boolean | null {
  if (cert.subject !== cert.issuer) return false;
  try {
    return cert.verify(cert.publicKey);
  } catch {
    return null;
  }
}

/** The taxonomy fields of one Shodan service. */
export function shodanServiceFields(b: ShodanBanner): ServiceFields {
  const values = new Map<string, string[]>();
  const incomplete = new Set<string>();
  const unknown = new Set<string>();
  const put = (k: string, v: string | undefined): void => {
    if (v !== undefined) values.set(k, [v]);
  };
  put("service.port", n(b.port));
  put("service.transport", s(b.transport)?.toLowerCase());
  const data = s(b.data);
  if (data) {
    put("service.banner", data.slice(0, MAX_VALUE_CHARS));
    if (data.length > MAX_VALUE_CHARS) incomplete.add("service.banner");
    if (data.startsWith("SSH-")) put("ssh.banner", data.split(/\r?\n/, 1)[0]);
  }
  let headersKnown = false;
  const http = b.http && typeof b.http === "object" ? b.http : undefined;
  if (http) {
    put("http.status_code", n(http.status));
    const title = s(http.title);
    if (title) {
      put("http.title", title.slice(0, MAX_TITLE_CHARS));
      if (title.length > MAX_TITLE_CHARS) incomplete.add("http.title");
    }
    // Shodan leaves the body out when it did not keep it, and fetches a favicon only sometimes: a
    // missing value there is "not recorded", not "the service has none", so it stays unknown and a
    // `not filter_icon` cannot match through it.
    if (typeof http.html === "string") {
      values.set("http.body", [http.html.slice(0, MAX_VALUE_CHARS)]);
      if (http.html.length > MAX_VALUE_CHARS) incomplete.add("http.body");
    } else unknown.add("http.body");
    if (n(http.html_hash) !== undefined) put("http.body.mmh3", n(http.html_hash));
    else unknown.add("http.body.mmh3");
    if (n(http.favicon?.hash) !== undefined) put("http.favicon.mmh3", n(http.favicon?.hash));
    else unknown.add("http.favicon.mmh3");
    if (http.headers && typeof http.headers === "object") {
      headersKnown = true;
      for (const [k, v] of Object.entries(http.headers).slice(0, MAX_HEADERS)) {
        const list = (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === "string");
        if (list.length) values.set(`http.headers.${k.toLowerCase()}`, list);
      }
    } else if (data) {
      const head = parseHttpHead(data);
      if (head) {
        headersKnown = true;
        for (const [k, v] of head) values.set(`http.headers.${k}`, v);
        if (!values.has("http.status_code")) put("http.status_code", /^HTTP\/\S+\s+(\d{3})/.exec(data)?.[1]);
      }
    }
    if (!values.has("http.headers.server") && s(http.server) && headersKnown === false) {
      // Shodan's `http.server` is the Server header; without a header block only that one is known.
      values.set("http.headers.server", [s(http.server)!]);
    }
  }
  const ssl = b.ssl && typeof b.ssl === "object" ? b.ssl : undefined;
  if (ssl) {
    const subj = ssl.cert?.subject ?? {};
    const iss = ssl.cert?.issuer ?? {};
    put("tls.cert.subject.cn", s(subj.CN));
    put("tls.cert.subject.o", s(subj.O));
    put("tls.cert.issuer.cn", s(iss.CN));
    put("tls.cert.issuer.o", s(iss.O));
    put("tls.cert.sha256", s(ssl.cert?.fingerprint?.sha256)?.toLowerCase());
    put("tls.cert.sha1", s(ssl.cert?.fingerprint?.sha1)?.toLowerCase());
    put("tls.jarm", s(ssl.jarm));
    put("tls.ja3s", s(ssl.ja3s));
    const leaf = leafCertificate(ssl);
    const san = leaf && sanOf(leaf);
    if (san === null) unknown.add("tls.cert.san");
    else if (san.length) values.set("tls.cert.san", san);
    const names = leaf && certificateNames(leaf);
    for (const who of ["subject", "issuer"] as const) {
      const dn = names?.[who];
      if (typeof dn !== "string") unknown.add(`tls.cert.${who}.dn`);
      else put(`tls.cert.${who}.dn`, s(dn));
    }
    const own = leaf && selfSigned(leaf);
    if (own === null) unknown.add("tls.cert.self_signed");
    else put("tls.cert.self_signed", String(own));
  }
  const kex = b.ssh?.kex?.kex_algorithms;
  if (Array.isArray(kex)) {
    const list = kex.filter((x): x is string => typeof x === "string");
    if (list.length) values.set("ssh.kex_algorithms", list);
  }
  // A service that is not HTTP has no headers at all (absent); an HTTP service without a complete
  // header block leaves every header unknown.
  return { values, incomplete, unknown, headersKnown: http ? headersKnown : true, tls: Boolean(ssl) };
}
