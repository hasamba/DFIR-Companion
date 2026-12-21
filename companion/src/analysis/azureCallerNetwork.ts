// Shared by the Azure source checks (#3827 Key Vault, #3836 VM extension writes): where a caller's
// address counts as "the same place", and which callers are Microsoft's own first-party security
// service. Neither changes what the description prints — that stays the raw address.

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** The network an address belongs to for these checks: IPv4 /24, IPv6 /64. */
export function addressNetwork(ip: string): string {
  const bare = ip
    .trim()
    .replace(/^\[|\]$/g, "")
    .replace(/%.*$/, "")
    .toLowerCase();
  if (IPV4.test(bare)) return ipv4Network(bare);
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(bare);
  if (mapped) return ipv4Network(mapped[1]);
  const groups = bare.includes(":") ? expandIpv6(bare) : undefined;
  if (!groups) return ip.toLowerCase();
  return `${groups.slice(0, 4).join(":")}::/64`;
}

function ipv4Network(ip: string): string {
  return `${ip.split(".").slice(0, 3).join(".")}.0/24`;
}

// The eight groups of an IPv6 address, each without leading zeros, or undefined when it is not one.
// The /64 must come from the EXPANDED form: the first four text groups of a "::" address are not its
// first four groups (2001:db8::1:2:3:4 and 2001:db8::1:2:3:4:5 differ in the fourth group).
function expandIpv6(ip: string): string[] | undefined {
  const halves = ip.split("::");
  if (halves.length > 2) return undefined;
  const part = (s: string): string[] => (s === "" ? [] : s.split(":"));
  const head = part(halves[0]);
  const tail = halves.length === 2 ? part(halves[1]) : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return undefined;
  const groups = [...head, ...Array<string>(halves.length === 2 ? fill : 0).fill("0"), ...tail];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return undefined;
  return groups.map((g) => parseInt(g, 16).toString(16));
}

// Fixed application ids (GUIDs, lowercase) of Microsoft's first-party security provider, which
// installs security-agent extensions across many VMs from a rotating pool of Azure addresses. An
// Activity Log row for a service principal carries its application id in the `caller` field, so the
// match is on that id — never on a display name, which whoever registers an app picks freely. Add an
// id here ONLY when Microsoft publishes it for the provider; none is listed yet because no documented
// id could be established (#3836), so every caller is judged by network until one is.
export const AZURE_FIRST_PARTY_SECURITY_APP_IDS: ReadonlySet<string> = new Set<string>([]);

/** True when the Activity Log caller is one of the first-party security provider's application ids. */
export function isFirstPartySecurityCaller(
  caller: string,
  ids: ReadonlySet<string> = AZURE_FIRST_PARTY_SECURITY_APP_IDS,
): boolean {
  return ids.has(caller.trim().toLowerCase());
}
