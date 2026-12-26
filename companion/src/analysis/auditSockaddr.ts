// The address in the `saddr=` of a Linux audit SOCKADDR record: hex in a raw log, text in the output of
// `ausearch -i` (#4237).

export interface SocketAddress {
  ip: string;
  port: number;
}

// `{ saddr_fam=inet laddr=203.0.113.10 lport=443 }`, with `fam=` in older versions. The whole value: the
// path of a local socket can hold the same words.
const PRINTED_RE = /^\{ (?:saddr_)?fam=inet6? laddr=([0-9A-Fa-f.:]+) lport=(\d{1,5}) \}$/;

/**
 * The IP and port of an AF_INET / AF_INET6 address, or null. Linux stores the sockaddr in host byte order,
 * so the family is little-endian (`0200…` = AF_INET, `0A00…` = AF_INET6); the port and address that follow
 * are network (big-endian).
 */
export function decodeSaddr(value: string): SocketAddress | null {
  const printed = PRINTED_RE.exec(value);
  if (printed) return { ip: printed[1], port: Number(printed[2]) };
  if (!/^[0-9A-Fa-f]+$/.test(value) || value.length < 8) return null;
  const byte = (i: number): number => parseInt(value.slice(i * 2, i * 2 + 2), 16);
  const family = byte(0) | (byte(1) << 8); // little-endian sa_family_t
  if (family === 2 && value.length >= 16) {
    // AF_INET: family(2) port(2) addr(4)
    const port = (byte(2) << 8) | byte(3);
    const ip = [byte(4), byte(5), byte(6), byte(7)].join(".");
    return { ip, port };
  }
  if (family === 10 && value.length >= 56) {
    // AF_INET6: family(2) port(2) flowinfo(4) addr(16)
    const port = (byte(2) << 8) | byte(3);
    const seg: string[] = [];
    for (let i = 8; i < 24; i += 2) seg.push(((byte(i) << 8) | byte(i + 1)).toString(16));
    return {
      ip: seg
        .join(":")
        .replace(/(^|:)(0:)+/, "::")
        .replace(/::+/, "::"),
      port,
    };
  }
  return null;
}
