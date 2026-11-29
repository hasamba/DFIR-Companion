import { isIPv6 } from "node:net";

/**
 * Where an IPv6 address ends in text, and the IPv4 inside a "::" address: edge readers the
 * dotted-tail stage (anonTailJoin.ts) uses. Pure functions, moved out of that file for its size (#3099).
 */

// A bare "::" that opens an IPv4-compatible address ("::10.0.0.5"), not a label such as "Evtx::".
const BARE_V6 = /(?:^|[^0-9A-Za-z_:.])::$/;
// The IPv4 inside a "::" mapped or compatible address, dotted or in two hex groups.
const V6_DOTTED_V4 = /^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/i;
const V6_HEX_V4 = /^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i;

/** Whether `value` ends in an IPv6 address that `tail` completes ("lab-fd00::10" + ".0.0.5"). */
export function endsInAddress(value: string, tail: string): boolean {
  for (let i = Math.max(0, value.length - 40); i < value.length; i++)
    if (value[i] !== ":" && isIPv6(value.slice(i) + tail)) return true;
  return false;
}

/** Whether an IPv6 address ends right before `at`. */
export function beforeIsAddress(text: string, at: number): boolean {
  return endsInAddress(text.slice(Math.max(0, at - 40), at), "");
}

/** After an address or a bare "::" (#3012): where a run of dotted numbers belongs to an address. */
export function afterAddress(text: string, at: number): boolean {
  return beforeIsAddress(text, at) || BARE_V6.test(text.slice(Math.max(0, at - 3), at));
}

/** The IPv4 inside a "::" mapped or compatible address, or null. */
export function sidV6Ipv4(v6: string): string | null {
  const dotted = V6_DOTTED_V4.exec(v6);
  if (dotted) return dotted[1];
  const hex = V6_HEX_V4.exec(v6);
  if (!hex) return null;
  const [hi, lo] = [parseInt(hex[1], 16), parseInt(hex[2], 16)];
  return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join(".");
}
