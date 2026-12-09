// The free-text indicator rules — hashes, IPv4 addresses and domains named in a human message or a
// command line — in ONE place, below every layer that needs them (#3456).
//
// textIocs (siemImport.ts) scrapes these into the case IOC list at import. The case SQLite worker
// indexes the same values out of each timeline row's description and message, so a Hunt Workbench
// `ioc="198.51.100.23"` finds an event that only names the address in its text, and the workbench
// `ioc` field reader returns the same values so the executor keeps the rows the index found. All
// three must agree, or an indicator the IOC list shows can never be hunted. The worker cannot import
// this module (it runs a String.raw source), so caseSqliteWorkerTextIoc.ts mirrors the control flow
// with every pattern and list interpolated from here and from textDomains.ts, and a parity test
// pins the two outputs to each other.
import { isNonIndicatorAddress, looksLikeVersionString } from "./ipHygiene.js";
import { extractDomains } from "./textDomains.js";

// Octet-validated: a version like 1.457.375.0 is not an IP, and neither is a leading-zero octet.
export const IPV4_DOTTED_QUAD_RE =
  /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
export const TEXT_IPV4_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
export const TEXT_HASH_RE = /\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi;

/** MD5 / SHA-1 / SHA-256 shapes in `text`, lower-cased, in first-seen order (duplicates kept). */
export function textHashValues(text: string): string[] {
  if (!text) return [];
  return (text.match(TEXT_HASH_RE) ?? []).map((value) => value.toLowerCase());
}

/**
 * Dotted quads in `text` that are addresses: octet-valid, not the tail of a version string
 * (`ModuleVersion = '10.1.0.0'`), not loopback or 0.0.0.0 — what cleanIp keeps for a dotted quad.
 */
export function textIpv4Values(text: string): string[] {
  if (!text) return [];
  const out: string[] = [];
  for (const match of text.matchAll(TEXT_IPV4_RE)) {
    const value = match[0];
    if (looksLikeVersionString(text, match.index ?? 0)) continue;
    if (!IPV4_DOTTED_QUAD_RE.test(value) || isNonIndicatorAddress(value)) continue;
    out.push(value);
  }
  return out;
}

/** Every hash, IPv4 address and domain the IOC list's text scraper would take from `text`, de-duplicated. */
export function textIndicatorValues(text: string): string[] {
  if (typeof text !== "string" || !text) return [];
  return [...new Set([...textHashValues(text), ...textIpv4Values(text), ...extractDomains(text)])];
}
