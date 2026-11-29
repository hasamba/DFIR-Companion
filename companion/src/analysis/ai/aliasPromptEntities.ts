import { isNoiseDomain } from "../anonUsernames.js";
import { canonicalHostName, type HostAliasIndex } from "../hostAlias.js";
import type { PromptEntities } from "./maskRequest.js";

// #3140: synthesis renders every host through the case's alias index (the Velociraptor client list
// plus analyst merges), so a timeline host `host-a` reaches the prompt as `host-a.corp.example.com`.
// The case masker learned only `host-a` from the state, masked that label alone, and sent the
// internal domain in clear. This returns the alias-index spellings the rendered prompt actually
// contains, for the gate's request-local `promptEntities`: each is masked whole for this call and its
// token restores to the full name in the analyst-facing output.
//
// Built from the SAME index instance that rendered the prompt, never a second read of the stores, so
// a fleet refresh between rendering and sending cannot leave a rendered name unmasked. Only names the
// prompt shows: a fleet client the case never names is not a token, so a client called `files` never
// blanks the word in "two files recovered".

// A dotted host-name shape: labels of letters, digits, hyphens and underscores (Windows NetBIOS names
// such as HOSTNAME_1 reach the fleet roster as `hostname_1.lab.local`). Bounded like a DNS name.
const DOTTED_NAME_RE = /[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}))+\.?/gi;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
// Velociraptor client ids are aliases in the index but identify an agent, not a machine name.
const CLIENT_ID_RE = /^c\.[0-9a-f]+$/i;

function isAliasSpelling(index: HostAliasIndex, name: string): boolean {
  return index.aliasesOf.has(name) || index.canonicalOf.has(name);
}

// Each FQDN's parent domain, filtered as deriveKnownEntities filters an asset FQDN's parent: so a case
// that masks internal domains but not host names still never sends the domain (#3140 review).
function parentDomain(fqdn: string): string | null {
  const d = fqdn.slice(fqdn.indexOf(".") + 1);
  return d && !/^[\d.]+$/.test(d) && !isNoiseDomain(d) ? d : null;
}

/** The alias-index host spellings `prompt` contains, each once, and their parent domains. */
export function aliasPromptEntities(prompt: string, index: HostAliasIndex): PromptEntities {
  if (index.canonicalOf.size === 0 && index.aliasesOf.size === 0) return { hosts: [], usernames: [] };
  const hosts = new Set<string>();
  for (const m of prompt.matchAll(DOTTED_NAME_RE)) {
    const name = canonicalHostName(m[0]);
    if (IPV4_RE.test(name) || CLIENT_ID_RE.test(name)) continue;
    if (isAliasSpelling(index, name)) hosts.add(name);
  }
  if (hosts.size === 0) return { hosts: [], usernames: [] };
  const domains = [...hosts].map(parentDomain).filter((d): d is string => d !== null);
  return { hosts: [...hosts], usernames: [], internalDomains: [...new Set(domains)] };
}
