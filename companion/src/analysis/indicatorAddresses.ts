// IP addresses and ranges for the indicator check (#4385). Every list address is a CIDR block (a
// single address is its full-length block), and CIDR blocks are found by masking the row's address
// to each prefix length the list uses, so the cost per address does not grow with the list.

import { embeddedIpv4, expandIpv6Groups } from "./iocValue.js";

export interface Cidr {
  family: 4 | 6;
  base: bigint;
  bits: number;
}

const WIDTH = { 4: 32, 6: 128 } as const;

function ipv4Value(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => (n << 8n) | BigInt(p), 0n);
}

function ipv6Value(text: string): bigint | null {
  if (!text.includes(":") || text.length > 45) return null;
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  const tail = dotted ? ipv4Value(dotted[2]) : null;
  if (dotted && tail === null) return null;
  const hex =
    tail === null ? text : `${dotted![1]}${(tail >> 16n).toString(16)}:${(tail & 0xffffn).toString(16)}`;
  const groups = expandIpv6Groups(hex);
  return groups ? groups.reduce((n, g) => (n << 16n) | BigInt(g), 0n) : null;
}

/** An address, and the IPv4 one a v4-mapped IPv6 address carries. */
export function addressForms(text: string): Array<{ family: 4 | 6; value: bigint }> {
  const v4 = ipv4Value(text);
  if (v4 !== null) return [{ family: 4, value: v4 }];
  const v6 = ipv6Value(text);
  if (v6 === null) return [];
  const mapped = embeddedIpv4(text);
  const inner = mapped && v6 >> 32n === 0xffffn ? ipv4Value(mapped) : null;
  return inner === null
    ? [{ family: 6, value: v6 }]
    : [
        { family: 6, value: v6 },
        { family: 4, value: inner },
      ];
}

const masked = (value: bigint, family: 4 | 6, bits: number): bigint => {
  const drop = BigInt(WIDTH[family] - bits);
  return (value >> drop) << drop;
};

/** `a.b.c.d`, `a.b.c.d/n`, or the IPv6 forms. Null for anything else. */
export function parseCidr(text: string): Cidr | null {
  const slash = text.indexOf("/");
  const address = slash < 0 ? text : text.slice(0, slash);
  const v4 = ipv4Value(address);
  const value = v4 ?? ipv6Value(address);
  if (value === null) return null;
  const family = v4 !== null ? 4 : 6;
  const suffix = slash < 0 ? String(WIDTH[family]) : text.slice(slash + 1);
  if (!/^\d{1,3}$/.test(suffix) || Number(suffix) > WIDTH[family]) return null;
  return { family, base: masked(value, family, Number(suffix)), bits: Number(suffix) };
}

/** The list's blocks, keyed by family and prefix length. Values are list positions. */
export class CidrIndex {
  private readonly levels = new Map<string, { family: 4 | 6; bits: number; blocks: Map<bigint, number[]> }>();

  add(cidr: Cidr, index: number): void {
    const key = `${cidr.family}/${cidr.bits}`;
    const level = this.levels.get(key) ?? { family: cidr.family, bits: cidr.bits, blocks: new Map() };
    this.levels.set(key, level);
    const held = level.blocks.get(cidr.base) ?? [];
    held.push(index);
    level.blocks.set(cidr.base, held);
  }

  get empty(): boolean {
    return this.levels.size === 0;
  }

  /** Report every list position whose block holds this address. */
  match(address: string, hit: (index: number) => void): void {
    for (const form of addressForms(address))
      for (const level of this.levels.values()) {
        if (level.family !== form.family) continue;
        for (const index of level.blocks.get(masked(form.value, form.family, level.bits)) ?? []) hit(index);
      }
  }
}

// Both scans run on attacker-written text on the main thread, so both are one linear pass: bounded
// quantifiers for IPv4, a single character class for IPv6.
const IPV4_TOKEN_RE = /(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;
const IPV6_RUN_RE = /[0-9a-f:.]+/g;
const MAX_IPV6_CHARS = 45;

function ipv6Token(text: string, run: string, at: number): string | null {
  if (run.length < 3 || run.length > MAX_IPV6_CHARS + 8) return null;
  let token = run;
  // `Source:2001:db8::1` starts the run at "ce:" — drop the tail of the word before the address.
  if (at > 0 && /[a-z0-9_]/.test(text[at - 1]) && !token.startsWith("::"))
    token = token.slice(token.indexOf(":") + 1);
  let end = token.length;
  while (end > 0 && token[end - 1] === ".") end--;
  token = token.slice(0, end);
  if (token.startsWith(":") && !token.startsWith("::")) token = token.slice(1);
  if (token.endsWith(":") && !token.endsWith("::")) token = token.slice(0, -1);
  return token.indexOf(":") === token.lastIndexOf(":") ? null : token;
}

/** Each distinct address written in lower-cased text. */
export function addressTokens(text: string): Set<string> {
  const out = new Set<string>();
  for (const match of text.matchAll(IPV4_TOKEN_RE)) out.add(match[0]);
  if (!text.includes(":")) return out;
  for (const match of text.matchAll(IPV6_RUN_RE)) {
    const token = ipv6Token(text, match[0], match.index);
    if (token) out.add(token);
  }
  return out;
}
