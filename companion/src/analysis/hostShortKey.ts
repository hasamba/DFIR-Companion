// The short host key: the one rule for "the same machine by its short name" (#345, #3311, #3317).
//
// A name keys by its first DNS label, so `ws-01` and `ws-01.corp.example` meet. AN IP LITERAL IS NOT
// AN FQDN and is kept whole: a log that names a machine only by its address (RFC 5424 HOSTNAME,
// firewall and proxy logs) otherwise keyed `203.0.113.8` and `203.0.113.77` to `203`, and every host
// on a /8 read as one. Anything containing ':' is kept whole too — an IPv6 address, including the
// IPv4-mapped form (`::ffff:10.1.2.3`) that has dots in it.
//
// Pure and dependency-free so every layer can use it (the rename ledger sits in the shared layer).
// correlateHost.shortHost is this rule; the private copies elsewhere were folded onto it (#3317).

const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** Whether a normalised (trimmed, lowercased) host is an address rather than a name. */
export function isHostAddress(s: string): boolean {
  return s.includes(":") || IPV4_LITERAL.test(s);
}

/** Trimmed, lowercased; an address whole, a name by its first DNS label; "" when none. */
export function shortHostKey(name: string | undefined): string {
  const s = (name ?? "").trim().toLowerCase();
  if (!s) return "";
  if (isHostAddress(s)) return s;
  return s.split(".")[0].trim();
}
