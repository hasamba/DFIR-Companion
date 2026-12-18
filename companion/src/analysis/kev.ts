// CISA Known Exploited Vulnerabilities (KEV) catalog integration — issue #99.
//
// The KEV catalog lists CVEs that CISA has confirmed are actively exploited in the wild.
// When a CVE is found in the forensic timeline (e.g. an exploitation event or SIEM alert)
// or in a customer's exposed services (Shodan), matching it against KEV grounds the analysis:
// a KEV match is a HIGHLY PROBABLE initial access vector, not just a theoretical risk. The
// model is told explicitly so it can flag the exact CVE, product, and required patch.
//
// Pure logic only (CVE extraction, catalog parsing, matching, digest building) — no I/O.
// Persistence in kevStore.ts. Integration points:
//  • synthSelect.ts: KEV digest prepended to the synthesis context so the AI reasons about it.
//  • reports/markdown.ts: §4.5.1 CISA KEV correlation subsection.
//  • server.ts: /kev/* routes + Settings → KEV panel.

export interface KevEntry {
  cveID: string; // "CVE-2024-38094" — normalised to upper-case
  vendorProject: string; // "Microsoft"
  product: string; // "SharePoint Server"
  vulnerabilityName: string; // short title
  dateAdded: string; // ISO date added to KEV, e.g. "2024-10-22"
  shortDescription: string;
  requiredAction: string; // the patch / workaround instruction
  dueDate: string; // CISA due date for federal agencies
  knownRansomwareCampaignUse: string; // "Known" | "Unknown"
  notes?: string; // reference URLs (space/semicolon separated)
}

// Keyed by normalised (upper-cased) CVE id so lookups are O(1).
export type KevCatalog = Map<string, KevEntry>;

// CVE-yyyy-nnnn(n+): year 1999–2099, 4+ digit sequence. New regex per call so exec() is safe.
// 1999|(20\d{2}) captures 1999 and 2000–2099; the trailing hyphen anchors the year boundary so
// CVE-2100-… does not false-match as CVE-210x-….
function cveRegex(): RegExp {
  return /CVE-(1999|20\d{2})-\d{4,}/gi;
}

// Extract all CVE ids mentioned in a text string. Returns them upper-cased and deduplicated.
export function extractCveIds(text: string): string[] {
  if (!text) return [];
  const found = new Set<string>();
  const re = cveRegex();
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) found.add(m[0].toUpperCase());
  return [...found];
}

// Read one text field of a feed entry. Strings pass through, finite numbers and booleans are
// stringified, and anything else (objects, arrays) yields the fallback. Never calls String() on an
// object: a hostile `{ "toString": 1 }` would throw and reject the whole feed (#3801).
function textField(v: unknown, fallback = ""): string {
  if (typeof v === "string") return v;
  if ((typeof v === "number" && Number.isFinite(v)) || typeof v === "boolean") return String(v);
  return fallback;
}

// Parse the CISA KEV JSON feed (or a local copy) into a list of entries. Tolerant:
// missing/extra fields are silently ignored; malformed/non-CVE entries are skipped.
// Accepts either the full feed object ({ vulnerabilities: [...] }) or a bare array.
export function parseKevJson(json: unknown): KevEntry[] {
  if (typeof json !== "object" || json === null) return [];
  const vulns: unknown[] = Array.isArray(json)
    ? json
    : Array.isArray((json as Record<string, unknown>).vulnerabilities)
      ? ((json as Record<string, unknown>).vulnerabilities as unknown[])
      : [];

  const out: KevEntry[] = [];
  for (const v of vulns) {
    if (typeof v !== "object" || v === null) continue;
    const r = v as Record<string, unknown>;
    const cveID = typeof r.cveID === "string" ? r.cveID.trim().toUpperCase() : "";
    if (!/^CVE-(1999|20\d{2})-\d{4,}$/.test(cveID)) continue;
    const notes = textField(r.notes) || undefined;
    out.push({
      cveID,
      vendorProject: textField(r.vendorProject),
      product: textField(r.product),
      vulnerabilityName: textField(r.vulnerabilityName),
      dateAdded: textField(r.dateAdded),
      shortDescription: textField(r.shortDescription),
      requiredAction: textField(r.requiredAction),
      dueDate: textField(r.dueDate),
      knownRansomwareCampaignUse: textField(r.knownRansomwareCampaignUse, "Unknown"),
      notes,
    });
  }
  return out;
}

// Build an O(1) lookup map from a parsed entry list.
export function buildKevCatalog(entries: KevEntry[]): KevCatalog {
  const map: KevCatalog = new Map();
  for (const e of entries) map.set(e.cveID, e);
  return map;
}

// Look up CVE ids against the catalog. Returns matched entries in input order.
export function matchKevEntries(cveIds: readonly string[], catalog: KevCatalog): KevEntry[] {
  if (!catalog.size) return [];
  const out: KevEntry[] = [];
  const seen = new Set<string>();
  for (const id of cveIds) {
    const key = id.toUpperCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const entry = catalog.get(key);
    if (entry) out.push(entry);
  }
  return out;
}

// The wording for a CVE that a matched Sigma rule is associated with (#3597): a rule match can be a
// probe or a failed attempt, and a multi-CVE rule does not say which one was tried.
export function sigmaKevNote(titles: readonly string[]): string {
  const shown = titles
    .slice(0, 2)
    .map((t) => `"${t}"`)
    .join(", ");
  const more = titles.length > 2 ? ` (+${titles.length - 2} more)` : "";
  return `associated with Sigma rule ${shown}${more} matched in this case — may indicate an exploitation attempt; the match alone does not show which CVE was attempted or that it succeeded`;
}

// Caps for feed text placed in the synthesis-prompt digest (#3845). Well above the longest real
// CISA values (a typical requiredAction is ~170 characters), so real entries are never cut.
const DIGEST_NAME_MAX = 200;
const DIGEST_ACTION_MAX = 400;
// eslint-disable-next-line no-control-regex -- control characters are exactly what this strips
const DIGEST_BREAK_RE = /[\u0000-\u001f\u007f\u0085\u2028\u2029]+/g;

// One feed field as digest text (#3845): line breaks, tabs and other control characters become a
// single space, so a damaged or hostile feed cannot start a new (forged) line in the prompt; the
// text is then bounded, ending in "…" when cut. The stored catalog keeps the feed text unchanged.
function digestField(s: string, max: number): string {
  const flat = s
    .replace(DIGEST_BREAK_RE, " ")
    .replace(/\s{2,}/g, " ")
    .trim();
  return flat.length > max ? `${flat.slice(0, max - 1).trimEnd()}…` : flat;
}

// Build a compact KEV digest block for the synthesis prompt. Returned string is empty when
// there are no matches (costs no tokens on a case with no exploited CVEs). `sigmaTitles` maps a CVE
// to the Sigma rules that associated it (#3597), so those lines say what the match does and does not prove.
export function buildKevDigest(
  matches: KevEntry[],
  sigmaTitles?: ReadonlyMap<string, readonly string[]>,
): string {
  if (!matches.length) return "";
  const lines = matches.map((e) => {
    const ransomNote = e.knownRansomwareCampaignUse === "Known" ? " [RANSOMWARE CAMPAIGN]" : "";
    const titles = sigmaTitles?.get(e.cveID);
    const sigma = titles?.length ? ` (${sigmaKevNote(titles)})` : "";
    const vendor = digestField(e.vendorProject, DIGEST_NAME_MAX);
    const product = digestField(e.product, DIGEST_NAME_MAX);
    const name = digestField(e.vulnerabilityName, DIGEST_NAME_MAX);
    const action = digestField(e.requiredAction, DIGEST_ACTION_MAX);
    return `- ${e.cveID} (${vendor} ${product})${ransomNote}${sigma} — ${name}. Patch: ${action}`;
  });
  return `KEV-MATCHED CVEs (CISA Known Exploited Vulnerabilities — actively exploited in the wild):\n${lines.join("\n")}\n\n`;
}
