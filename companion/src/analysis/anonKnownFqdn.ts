import type { AnonPolicy } from "./anonymize.js";
import type { KnownValue } from "./anonKnownValues.js";

// #3150: synthesis restores a client-list name (`<host>.<ad-domain>.<tld>`) into a saved finding, and
// the finding is echoed to the model on the next run. When the masker knows only the short name (the
// client list no longer holds the host, or a standalone CLI run never loaded it), the short name was
// masked and the internal domain went out in clear: `ANON_HOST_2.<ad-domain>.<tld>`. A known short host
// name followed by a domain suffix is now one HOST value, masked whole, and the suffix is a DOMAIN
// value. The saved masking map still decides only which token a value gets (#2657).
//
// Guards, so a file name is not read as a host: the suffix has at least two labels and ends in a
// letters-only label that is not a file extension (`<host>.tar.gz`, `<host>.ps1.bak` stay), or it is
// one internal-TLD label (`<host>.local`). A suffix that is exactly a known internal domain is left to
// the known-values pass, which already masks both halves.
//
// Only on the AI wire (`maskPublicIps`, where restore() puts every value back) may the suffix end in a
// public TLD. The redacted export keeps adversary infrastructure readable, so a victim host that shares
// an attacker domain's first label still reads ANON_HOST_n.<attacker-domain> there (rosterNames.ts);
// in the export only an internal-TLD suffix is joined.

// A run of DNS labels. The lead guard keeps it from starting inside a label or a longer dotted name.
const DOTTED_RUN = /(?<![\p{L}\p{N}.-])([A-Za-z0-9_-]+)((?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)/gu;
const NOT_AFTER = /^(?:[\p{L}\p{N}_-]|\.[\p{L}\p{N}])/u;
const LETTERS = /^[a-z]{2,}$/;
// Letters-only file extensions seen in evidence. Extensions that are also common top-level domains
// (`com`, `pl`, `sh`, `md`, ...) are left out: a name ending in one of them reads as a domain.
const FILE_EXTS: ReadonlySet<string> = new Set(
  (
    "exe dll sys drv scr cpl ocx psm bat cmd vbs vbe js jse wsf wsh hta msi msp lnk url reg inf zip rar " +
    "gz tgz tar cab iso img txt log csv tsv json jsonl xml yaml yml ini cfg conf dat bin db sqlite tmp " +
    "temp dmp mem evtx etl pcap pcapng doc docx xls xlsx ppt pptx pdf rtf png jpg jpeg gif bmp svg ico " +
    "rb php jar dylib key pem crt cer pfx bak old orig pf hve plaso vmem raw htm html mjs cjs ts webp"
  ).split(" "),
);

function suffixReadsAsDomain(labels: readonly string[], tlds: ReadonlySet<string>, pub: boolean): boolean {
  const last = labels[labels.length - 1];
  if (tlds.has(last)) return true;
  return pub && labels.length >= 2 && LETTERS.test(last) && !FILE_EXTS.has(last);
}

export interface KnownFqdnInput {
  hosts: readonly string[];
  internalDomains: readonly string[];
}

/** The known values for one text, plus which of its added values are never saved as discoveries. */
export interface KnownFqdnScan {
  (text: string): readonly KnownValue[];
  /** True for a value this scan added with a public-TLD suffix: masked on the wire, never saved. */
  unsaved(value: string): boolean;
}

// One list per set of added values, so the known-value matchers (compiled per list) are reused.
const MAX_CACHED_LISTS = 64;

/**
 * A function that returns the known values for one text: `base` itself when the text holds no known
 * short host name followed by a domain suffix, else `base` with those names (HOST, when HOST is on)
 * and their suffixes (DOMAIN, when DOMAIN is on) added in replace order, longest first. A name with a
 * public-TLD suffix may be a victim host's label on an attacker domain, so it is never saved as a
 * discovery: a saved value would mask that domain in the redacted export too.
 */
export function knownFqdnScanner(
  known: KnownFqdnInput,
  policy: Pick<AnonPolicy, "categories" | "maskPublicIps">,
  internalTlds: ReadonlySet<string>,
  base: readonly KnownValue[],
): KnownFqdnScan {
  const { categories, maskPublicIps } = policy;
  const labels = new Set(known.hosts.filter((h) => !h.includes(".")).map((h) => h.toLowerCase()));
  const domains = new Set(known.internalDomains.map((d) => d.toLowerCase()));
  const listed = new Set(base.map((v) => v.value.toLowerCase()));
  const publicValues = new Set<string>();
  const lists = new Map<string, readonly KnownValue[]>();
  const unsaved = (value: string) => publicValues.has(value.toLowerCase());
  const scan = (text: string): readonly KnownValue[] => {
    const names = new Map<string, string>();
    const suffixes = new Map<string, string>();
    for (const m of text.matchAll(DOTTED_RUN)) {
      const [run, label, suffix] = m;
      if (!labels.has(label.toLowerCase()) || NOT_AFTER.test(text.slice(m.index + run.length))) continue;
      const tail = suffix.slice(1).toLowerCase();
      const parts = tail.split(".");
      if (domains.has(tail) || !suffixReadsAsDomain(parts, internalTlds, maskPublicIps)) continue;
      const pub = !internalTlds.has(parts[parts.length - 1]);
      if (categories.HOST && !listed.has(run.toLowerCase())) names.set(run.toLowerCase(), run);
      if (categories.DOMAIN && !listed.has(tail)) suffixes.set(tail, suffix.slice(1));
      if (pub) [run.toLowerCase(), tail].forEach((v) => publicValues.add(v));
    }
    if (names.size === 0 && suffixes.size === 0) return base;
    const key = [...names.keys(), "", ...suffixes.keys()].join("\n");
    const hit = lists.get(key);
    if (hit) return hit;
    const of = (map: Map<string, string>, category: KnownValue["category"]): KnownValue[] =>
      [...map.values()].sort((a, b) => b.length - a.length).map((value) => ({ value, category }));
    const baseHosts = base.filter((v) => v.category === "HOST");
    const baseRest = base.filter((v) => v.category !== "HOST");
    const list = [...of(names, "HOST"), ...baseHosts, ...of(suffixes, "DOMAIN"), ...baseRest];
    if (lists.size < MAX_CACHED_LISTS) lists.set(key, list);
    return list;
  };
  const off = labels.size === 0 || (!categories.HOST && !categories.DOMAIN);
  return Object.assign(off ? () => base : scan, { unsaved });
}
