import { isIPv6 } from "node:net";
import { embeddedIpv4 } from "../iocValue.js";
import { separatorPieces } from "../anonIpv6Scan.js";
import {
  findReservableIpv6Spans,
  isInternalIp,
  isInternalIpv6,
  isMaskableIpv4,
  isMaskableIpv6,
  type AnonPolicy,
} from "../anonymize.js";
import { piiSpans, type PiiKind } from "./previewLeaksPii.js";

/**
 * "Possible leak" marks for the AI preview's masked pane (#2531): text that LOOKS LIKE an IP address,
 * an email address, a domain, a host name, a card number, a phone number or a national ID and was sent
 * as it is. These are guesses from the text's shape — the dialog words them that way ("looks like … —
 * not masked") — never a claim that the value is sensitive. Scans the masked text only, outside every
 * token; linear in the text.
 *
 * #3213: each kind is marked only when its masking category is on for the case — a category the
 * analyst turned off is meant to go out in clear. Card, phone and national-ID marks come from the
 * anonymizer's own passes (previewLeaksPii.ts). USER, PATH, CMD and REG have no shape to scan for:
 * they are matched from case entities and context, so they are not marked.
 */
export type LooksLike = "ip" | "email" | "domain" | "host" | PiiKind;

/** The policy fields the marks read: which categories are on, and whether public IPs are masked. */
export type LeakPolicy = Pick<AnonPolicy, "maskPublicIps" | "categories">;

export interface PreviewWarning {
  /** [start, end) in the masked text. */
  readonly m: readonly [number, number];
  readonly looksLike: LooksLike;
}

const TOKEN_SHAPE = /ANON_[A-Z]+_\d+|\[REDACTED_SECRET\]/g;
const IPV4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)/g;
const EMAIL = /(?<![\w.%+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?![\w-])/g;
const DOMAIN =
  /(?<![\w.@\\-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})(?![\w-]|\.[A-Za-z0-9])/g;
// #2995: the dotted IPv4 tail the IPv6 scan stops before, and octets left in clear right after a token.
const DOTTED_TAIL = /^(?:\.\d{1,3}){3}\b/;
const RESIDUE = /(?<=ANON_[A-Z]+_\d+)(?:\.\d{1,3}){1,3}(?![\w-]|\.\d)/g;
const HOST = /(?<![\w.\\-])([A-Z][A-Z0-9]*)(?:-[A-Z0-9]+)+(?![\w.-])/g;

// Common generic and private-namespace TLDs. Two-letter country codes count too (minus file types).
const TLDS = new Set(
  (
    "com net org edu gov mil int info biz io co app dev cloud online site xyz top club tech store live me " +
    "tv cc ws name pro mobi asia tel travel jobs local localdomain internal intranet corp lan home arpa " +
    "onion test example invalid"
  ).split(" "),
);
// File types that would otherwise read as a TLD (cmd.exe, notes.md, run.sh …).
const FILE_TYPES = new Set(
  (
    "exe dll sys ps psm psd bat cmd vbs js ts py sh rb pl md cs vb db gz xz bz so ko go rs hs ml txt log " +
    "json xml csv tsv evtx etl lnk pf dat tmp ini cfg conf yaml yml zip rar tar msi png jpg jpeg gif bmp " +
    "pdf doc docx xls xlsx ppt pptx htm html php asp aspx jsp css hta jar class reg bak old db3 sqlite " +
    "plist ds ad"
  ).split(" "),
);
// First parts that make an ALL-CAPS hyphenated word an identifier, not a host (CVE-2021-1, SHA-256 …).
const NOT_HOST =
  /^(?:CVE|CWE|GHSA|CAPEC|UTF|SHA\d*|MD\d|AES|RC\d|DES|ISO|RFC|TLS|SSL|HTTPS?|KB\d*|MS\d*|TA\d*|T\d+|S|X|X\d+|IEC|PKCS|RSA|ECDSA|ECDH|DH|NTLM|APT\d*|ID|PID|TID|UID|GID|EID|EVT|IPV\d|V\d+)$/;

function ipLeak(ip: string, policy: LeakPolicy): boolean {
  if (ip === "0.0.0.0" || ip === "255.255.255.255" || ip.startsWith("127.")) return false;
  return isInternalIp(ip) || (policy.maskPublicIps && isMaskableIpv4(ip));
}

function ipv6Leak(ip: string, policy: LeakPolicy): boolean {
  if (!/[0-9a-f]/i.test(ip) || !isIPv6(ip) || ip === "::1") return false;
  if (embeddedIpv4(ip.toLowerCase())?.startsWith("127.")) return false; // loopback, as for IPv4
  return isInternalIpv6(ip) || (policy.maskPublicIps && isMaskableIpv6(ip));
}

function domainLeak(tld: string): boolean {
  const t = tld.toLowerCase();
  if (FILE_TYPES.has(t)) return false;
  return t.length === 2 || TLDS.has(t);
}

function hostLeak(word: string, first: string): boolean {
  return word.length <= 15 && /\d/.test(word) && !NOT_HOST.test(first);
}

type Add = (re: RegExp, looksLike: LooksLike, rank: number, keep: (hit: RegExpExecArray) => boolean) => void;

function ipCandidates(masked: string, policy: LeakPolicy, out: Candidate[], add: Add): void {
  // IPv6: the anonymizer's own scan (#2958), so the hint marks what the IP category would mask.
  // An address after a word:: separator is hidden whatever its value grades (#2976); it is flagged
  // when a piece the detector read before the separator was split off looks like a leak (#2979).
  for (const span of findReservableIpv6Spans(masked, policy.maskPublicIps)) {
    const head = masked.slice(span.start, span.end);
    const tail = /:\d{1,3}$/.test(head)
      ? (DOTTED_TAIL.exec(masked.slice(span.end, span.end + 13))?.[0] ?? "")
      : "";
    const pieces = span.failClosed ? separatorPieces(masked, span) : [head];
    if ([...pieces, head + tail].some((p) => ipv6Leak(p, policy)))
      out.push({ m: [span.start, span.end + tail.length], looksLike: "ip", rank: 1 });
  }
  add(RESIDUE, "ip", 1, () => true);
  add(IPV4, "ip", 1, (h) => ipLeak(h[0], policy));
}

function addPii(masked: string, kind: PiiKind, rank: number, out: Candidate[]): void {
  for (const s of piiSpans(masked, kind)) out.push({ m: [s.start, s.end], looksLike: kind, rank });
}

interface Candidate extends PreviewWarning {
  readonly rank: number;
}

function collect(masked: string, policy: LeakPolicy): Candidate[] {
  const out: Candidate[] = [];
  const add: Add = (re, looksLike, rank, keep) => {
    for (const hit of masked.matchAll(re))
      if (keep(hit)) out.push({ m: [hit.index, hit.index + hit[0].length], looksLike, rank });
  };
  const on = policy.categories;
  if (on.EMAIL) add(EMAIL, "email", 0, () => true);
  if (on.IP) ipCandidates(masked, policy, out, add);
  if (on.CARD) addPii(masked, "card", 2, out);
  if (on.PHONE) addPii(masked, "phone", 3, out);
  if (on.NATID) addPii(masked, "natid", 4, out);
  if (on.DOMAIN) add(DOMAIN, "domain", 5, (h) => domainLeak(h[1]));
  if (on.HOST) add(HOST, "host", 6, (h) => hostLeak(h[0], h[1]));
  return out;
}

/** Possible leaks in the masked text, in text order, never overlapping each other or a token. */
export function possibleLeaks(masked: string, policy: LeakPolicy): PreviewWarning[] {
  const tokens = [...masked.matchAll(TOKEN_SHAPE)].map((t) => [t.index, t.index + t[0].length] as const);
  // Earliest first; at the same start, the stronger shape (email > IP > card > phone > national ID >
  // domain > host), then longer.
  const candidates = collect(masked, policy).sort(
    (a, b) => a.m[0] - b.m[0] || a.rank - b.rank || b.m[1] - a.m[1],
  );
  const out: PreviewWarning[] = [];
  let lastEnd = 0;
  let t = 0;
  for (const c of candidates) {
    if (c.m[0] < lastEnd) continue;
    while (t < tokens.length && tokens[t][1] <= c.m[0]) t++;
    if (t < tokens.length && tokens[t][0] < c.m[1]) continue; // touches a token
    out.push({ m: c.m, looksLike: c.looksLike });
    lastEnd = c.m[1];
  }
  return out;
}
