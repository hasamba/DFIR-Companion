import { isIP } from "node:net";
import { INTERNAL_TLDS } from "../analysis/anonymize.js";
import { registrable } from "../analysis/lookalikeDomains.js";
import type { IOC } from "../analysis/stateTypes.js";

// Which indicators name the customer's own machines and domains. Such a name says who the customer is
// and how the network is built, and a public lookup service knows nothing about it, so enrichment never
// sends one to an outside service.
//
// The case's anonymizer list (deriveKnownEntities) is NOT used: it also learns from any email address in
// the evidence, so the domain of a phishing sender would count as internal and never be looked up. Only
// the machines the evidence came from are trusted here.

/** Key of the record in `intelChecks` that says why no outside service was asked. */
export const INTERNAL_NAME_CHECK = "internal-name";
export const INTERNAL_NAME_DETAIL = "internal name: not sent to outside lookup services";

/** Hosting names that many customers share: a neighbour of the customer's host is a stranger. */
const SHARED_HOSTING: readonly string[] = [
  "amazonaws.com",
  "appspot.com",
  "azure.com",
  "azureedge.net",
  "azurewebsites.net",
  "cloudapp.net",
  "cloudfront.net",
  "firebaseapp.com",
  "github.io",
  "googleusercontent.com",
  "herokuapp.com",
  "netlify.app",
  "onmicrosoft.com",
  "pages.dev",
  "sharepoint.com",
  "vercel.app",
  "web.app",
  "windows.net",
  "workers.dev",
];

const under = (name: string, domain: string): boolean => name === domain || name.endsWith(`.${domain}`);
const clean = (name: string): string => name.trim().toLowerCase().replace(/\.$/, "");

function hostOf(ioc: Pick<IOC, "type" | "value">): string | undefined {
  if (ioc.type === "domain") return clean(ioc.value);
  if (ioc.type !== "url") return undefined;
  try {
    return clean(new URL(ioc.value.trim()).hostname);
  } catch {
    return undefined; // not a URL a provider could read a host from
  }
}

/** The domain a case machine sits in, or undefined when it says nothing about its neighbours. */
function ownDomain(host: string): string | undefined {
  const parent = host.slice(host.indexOf(".") + 1);
  // The parent of "acme.example" or "acme.co.uk" is a public suffix, never the customer's domain.
  if (!under(parent, registrable(host)) || !parent.includes(".")) return undefined;
  return SHARED_HOSTING.some((shared) => under(parent, shared)) ? undefined : parent;
}

/** Whether an indicator is an internal name, given the machines of the case. */
export function internalNameCheck(
  caseHosts: Iterable<string> = [],
): (ioc: Pick<IOC, "type" | "value">) => boolean {
  const hosts = new Set([...caseHosts].map(clean).filter((h) => h && isIP(h) === 0));
  const domains = new Set(
    [...hosts].map((h) => (h.includes(".") ? ownDomain(h) : undefined)).filter((d) => d !== undefined),
  );
  return (ioc) => {
    const host = hostOf(ioc);
    if (!host || isIP(host.replace(/^\[|\]$/g, "")) !== 0) return false;
    if (!host.includes(".")) return true; // a bare machine name resolves only inside the network
    if (INTERNAL_TLDS.has(host.slice(host.lastIndexOf(".") + 1)) || hosts.has(host)) return true;
    return [...domains].some((domain) => under(host, domain));
  };
}
