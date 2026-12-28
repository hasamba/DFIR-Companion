// The per-service field record the evaluator reads (#3168), and the line between a field the data
// source CANNOT supply (unknown — a test on it is "unknown", never false) and a field it can supply
// but this service lacks (absent — a definite non-match). Athar's own tests treat unlisted fields
// as absent; a passive source like Shodan simply never publishes some fields (body SHA-256,
// favicon MD5), and pretending those are absent would let `not filter_*` match through them.

export interface ServiceFields {
  values: ReadonlyMap<string, readonly string[]>;
  /** Fields whose value was cut (body past 1 MiB): a negative result on them is unknown. */
  incomplete: ReadonlySet<string>;
  /** Fields this particular record cannot supply on top of the source-wide list (a certificate's SAN, full names or self-signed flag without a chain). */
  unknown: ReadonlySet<string>;
  /** False when no complete HTTP header block was available: every `http.headers.*` is unknown. */
  headersKnown: boolean;
  /** The service spoke TLS (Shodan sets `ssl`). */
  tls: boolean;
}

/** Fields a Shodan host record can supply (Athar spec Appendix A + Shodan's banner schema). */
export const SHODAN_SUPPLIED = new Set([
  "service.port",
  "service.transport",
  "service.banner",
  "http.status_code",
  "http.title",
  "http.body",
  "http.body.mmh3",
  "http.favicon.mmh3",
  "tls.cert.subject.cn",
  "tls.cert.subject.o",
  "tls.cert.subject.dn",
  "tls.cert.issuer.cn",
  "tls.cert.issuer.o",
  "tls.cert.issuer.dn",
  "tls.cert.sha256",
  "tls.cert.sha1",
  "tls.cert.san",
  "tls.cert.self_signed",
  "tls.jarm",
  "tls.ja3s",
  "ssh.banner",
  "ssh.kex_algorithms",
]);

/** Integer-typed taxonomy fields: compared as numbers. */
export const INT_FIELDS = new Set([
  "service.port",
  "http.status_code",
  "http.body.mmh3",
  "http.favicon.mmh3",
]);

export type FieldState =
  | { kind: "unknown" }
  | { kind: "absent" }
  | { kind: "present"; values: readonly string[]; complete: boolean };

export function resolveField(f: ServiceFields, name: string): FieldState {
  const v = f.values.get(name);
  if (v && v.length) return { kind: "present", values: v, complete: !f.incomplete.has(name) };
  if (name.startsWith("http.headers.")) return f.headersKnown ? { kind: "absent" } : { kind: "unknown" };
  if (f.unknown.has(name) || !SHODAN_SUPPLIED.has(name)) return { kind: "unknown" };
  return { kind: "absent" };
}
