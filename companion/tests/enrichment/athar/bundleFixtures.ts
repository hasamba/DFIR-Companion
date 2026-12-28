// Test helper (#3168): turn an Athar rule's own `tests:` case into a Shodan-shaped banner, so the
// bundled rules' fixtures run through the same Shodan mapping + evaluator as live enrichment.
// A case is skipped (with the reason) when it needs something a Shodan record cannot carry.

import type { ShodanBanner } from "../../../src/enrichment/athar/shodanFields.js";
import { SHODAN_SUPPLIED } from "../../../src/enrichment/athar/fields.js";
import { attributesOf, buildCert, sha256Of, type Attribute } from "./buildCert.js";

export type Taxonomy = Map<string, string[]>;
export type CaseOutcome = { banner: ShodanBanner } | { skip: string };

const ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  mdash: "—",
  ndash: "–",
  middot: "·",
  copy: "©",
  reg: "®",
  hellip: "…",
  laquo: "«",
  raquo: "»",
};

function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === "#") {
      const cp = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

/** Read a `raw` HTTP response the way Athar's verify does (head, Content-Length, title). */
export function parseRaw(raw: string): Taxonomy | string {
  // The head ends at the first empty line, written with CRLF or (a YAML block scalar) with LF only;
  // the body is taken byte for byte.
  const m = /\r?\n\r?\n/.exec(raw);
  const head = (m ? raw.slice(0, m.index) : raw.replace(/\r?\n$/, "")).replace(/\r/g, "");
  let body = m ? raw.slice(m.index + m[0].length) : "";
  const lines = head.split("\n");
  const status = /^HTTP\/\S+\s+(\d{3})/.exec(lines[0])?.[1];
  if (!status) return "raw is not an HTTP response";
  const t: Taxonomy = new Map([["http.status_code", [status]]]);
  for (const line of lines.slice(1)) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const k = `http.headers.${line.slice(0, i).trim().toLowerCase()}`;
    t.set(k, [...(t.get(k) ?? []), line.slice(i + 1).trim()]);
  }
  if (t.has("http.headers.content-encoding")) return "encoded body";
  if (/chunked/i.test(t.get("http.headers.transfer-encoding")?.[0] ?? "")) return "chunked body";
  const len = Number(t.get("http.headers.content-length")?.[0]);
  if (Number.isFinite(len) && len >= 0) body = Buffer.from(body, "utf8").subarray(0, len).toString("utf8");
  if (body) t.set("http.body", [body]);
  const title = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(body)?.[1];
  if (title !== undefined) t.set("http.title", [decodeEntities(title).replace(/\s+/g, " ").trim()]);
  return t;
}

function single(t: Taxonomy, k: string): string | undefined {
  return t.get(k)?.[0];
}

/** The subject or issuer a case states: its full name, else the name built from its O and CN. */
function statedName(t: Taxonomy, who: "subject" | "issuer"): Attribute[] {
  const dn = single(t, `tls.cert.${who}.dn`);
  if (dn) return attributesOf(dn);
  return (["O", "CN"] as const).flatMap((k): Attribute[] => {
    const v = single(t, `tls.cert.${who}.${k.toLowerCase()}`);
    return v ? [[k, v]] : [];
  });
}

const NEEDS_CERTIFICATE = ["tls.cert.subject.dn", "tls.cert.issuer.dn", "tls.cert.self_signed"];

/**
 * A real certificate for a case that states a full name or the self-signed flag. A case that leaves
 * the flag out gets one signed by another key.
 */
function certificateOf(t: Taxonomy): string | undefined {
  if (!NEEDS_CERTIFICATE.some((k) => t.has(k))) return undefined;
  const selfSigned = single(t, "tls.cert.self_signed") === "true";
  const subject = statedName(t, "subject");
  return buildCert({ subject, issuer: selfSigned ? subject : statedName(t, "issuer"), selfSigned });
}

/** Build the Shodan banner for one test case, or say why it cannot be expressed. */
export function caseToBanner(c: Record<string, unknown>): CaseOutcome {
  if (c.probes) return { skip: "custom probe" };
  let t: Taxonomy = new Map();
  if (typeof c.raw === "string") {
    const parsed = parseRaw(c.raw);
    if (typeof parsed === "string") return { skip: parsed };
    t = parsed;
  }
  const resp = c.response && typeof c.response === "object" ? (c.response as Record<string, unknown>) : {};
  for (const [k, v] of Object.entries(resp)) {
    const list = (Array.isArray(v) ? v : [v]).map((x) => String(x));
    t.set(k.toLowerCase(), list);
  }
  for (const k of t.keys()) {
    if (k === "tls.cert.san") return { skip: "a SAN needs a real certificate" };
    if (k.startsWith("http.headers.") || k === "service.protocol" || k === "http.headers_raw") continue;
    if (!SHODAN_SUPPLIED.has(k)) return { skip: `field ${k} is not in Shodan's record` };
  }
  if (t.has("service.banner") && t.has("ssh.banner")) return { skip: "banner and ssh.banner both set" };
  const b: ShodanBanner = {};
  const num = (k: string): number | undefined =>
    single(t, k) !== undefined ? Number(single(t, k)) : undefined;
  if (t.has("service.port")) b.port = num("service.port");
  if (t.has("service.transport")) b.transport = single(t, "service.transport");
  if (t.has("service.banner")) b.data = single(t, "service.banner");
  if (t.has("ssh.banner")) b.data = single(t, "ssh.banner");
  const httpKeys = [...t.keys()].filter((k) => k.startsWith("http."));
  if (httpKeys.length) {
    const headers: Record<string, string[]> = {};
    for (const k of httpKeys)
      if (k.startsWith("http.headers.") && k !== "http.headers_raw") headers[k.slice(13)] = t.get(k)!;
    b.http = {
      ...(t.has("http.status_code") ? { status: num("http.status_code") } : {}),
      ...(t.has("http.title") ? { title: single(t, "http.title") } : {}),
      ...(t.has("http.body") ? { html: single(t, "http.body") } : {}),
      ...(t.has("http.body.mmh3") ? { html_hash: num("http.body.mmh3") } : {}),
      ...(t.has("http.favicon.mmh3") ? { favicon: { hash: num("http.favicon.mmh3") } } : {}),
      headers,
    };
  }
  const tlsKeys = [...t.keys()].filter((k) => k.startsWith("tls."));
  if (tlsKeys.length) {
    const pem = certificateOf(t);
    if (pem && t.has("tls.cert.sha256")) return { skip: "a stated fingerprint and a built certificate" };
    b.ssl = {
      cert: {
        subject: { CN: single(t, "tls.cert.subject.cn"), O: single(t, "tls.cert.subject.o") },
        issuer: { CN: single(t, "tls.cert.issuer.cn"), O: single(t, "tls.cert.issuer.o") },
        fingerprint: {
          sha256: pem ? sha256Of(pem) : single(t, "tls.cert.sha256"),
          sha1: single(t, "tls.cert.sha1"),
        },
      },
      ...(pem ? { chain: [pem] } : {}),
      jarm: single(t, "tls.jarm"),
      ja3s: single(t, "tls.ja3s"),
    };
  }
  if (t.has("ssh.kex_algorithms")) b.ssh = { kex: { kex_algorithms: t.get("ssh.kex_algorithms") } };
  return { banner: b };
}
