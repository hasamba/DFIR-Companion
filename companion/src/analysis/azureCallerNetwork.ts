// Shared by the Azure source checks (#3827 Key Vault, #3836 VM extension writes): where a caller's
// address counts as "the same place", and which callers are Microsoft's own first-party security
// service. Neither changes what the description prints — that stays the raw address.

/** The network an address belongs to for these checks: IPv4 /24, IPv6 /64. */
export function addressNetwork(ip: string): string {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return `${ip.split(".").slice(0, 3).join(".")}.0/24`;
  if (ip.includes(":")) return `${ip.toLowerCase().split(":").slice(0, 4).join(":")}::/64`;
  return ip.toLowerCase();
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
