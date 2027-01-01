// Deterministic generator for the anonymizer guardrail (see anonymizerFuzz.test.ts).
//
// Every record is a few sensitive values joined by the separators real telemetry puts between them,
// including none at all ("glued"). All values are synthetic: documentation ranges, invented names.
import type { AnonPair, AnonPolicy, KnownEntities } from "../../src/analysis/anonymize.js";

export interface Atom {
  readonly kind: string;
  readonly text: string;
  /** Substrings that must never be readable after masking. */
  readonly secretParts: readonly string[];
  /** One-way: redacted to a placeholder, so restore() is not expected to bring it back. */
  readonly oneWay?: true;
}

const atom = (kind: string, text: string, secretParts: readonly string[] = [text]): Atom => ({
  kind,
  text,
  secretParts,
});
// Assembled at runtime so no secret scanner reads a credential in this file.
const AWS = ["AK", "IA", "QWERTYUIOPASDF12"].join("");
const JWT = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N"].join(".");

export const ATOMS: readonly Atom[] = [
  atom("ipv4", "10.20.30.40", ["20.30.40", "10.20.30"]),
  atom("ipv4-public", "203.0.113.77", ["0.113.77", "203.0.113"]),
  atom("ipv6", "fd00:1234:5678::9abc", ["1234:5678", "::9abc"]),
  atom("ipv6-mapped", "::ffff:10.20.30.41", ["20.30.41"]),
  atom("email", "alice@acme.example", ["alice", "acme.example"]),
  atom("account", "ACME\\alice", ["alice"]),
  atom("host", "ACME-DC01.acme.example", ["ACME-DC01", "acme.example"]),
  atom("user", "alice"),
  atom("card", "4111111111111111", ["41111111", "11111111"]),
  atom("phone", "+972521234567", ["1234567"]),
  atom("phone-intl", "+44 20 7946 0958", ["7946 0958", "20 7946"]),
  atom("sid", "S-1-5-21-1111111111-2222222222-3333333333-1105", ["1111111111-2222222222"]),
  atom("path", "C:\\Users\\alice\\x.exe", ["alice"]),
  { ...atom("aws", AWS), oneWay: true },
  { ...atom("jwt", JWT, [JWT.slice(0, 40), JWT.slice(-16)]), oneWay: true },
];

/** Separators that end a value for every detector. */
export const PLAIN = [" ", ", ", "|", "=", "/", "(", "\n", "\t", '"'];
/** Separators a detector can read as part of a value, and no separator at all. */
export const SEPARATORS = [...PLAIN, ":", "::", "_", "-", "", "x", "7"];

export const POLICY: AnonPolicy = {
  enabled: true,
  categories: {
    IP: true,
    EMAIL: true,
    USER: true,
    HOST: true,
    DOMAIN: true,
    PATH: true,
    CMD: true,
    REG: true,
    CARD: true,
    PHONE: true,
    NATID: true,
  },
  redactSecrets: true,
  maskPublicIps: true,
};

export const KNOWN: KnownEntities = {
  hosts: ["ACME-DC01.acme.example", "ACME-DC01"],
  accounts: ["ACME\\alice"],
  usernames: ["alice"],
  internalDomains: ["acme.example"],
};

export interface FuzzRecord {
  readonly text: string;
  readonly atoms: readonly Atom[];
}

export type Random = () => number;
export function seededRandom(seed: number): Random {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}
const pick = <T>(r: Random, list: readonly T[]): T => list[Math.floor(r() * list.length)];

/** The name of one junction, as the ledger of known-open shapes spells it. */
export const junction = (a: Atom, sep: string, b: Atom): string =>
  `${a.kind} ${JSON.stringify(sep)} ${b.kind}`;

/** Every ordered pair of values with every separator: the exhaustive half of the guardrail. */
export const pairRecords = (): { junction: string; record: FuzzRecord }[] =>
  ATOMS.flatMap((a) =>
    ATOMS.flatMap((b) =>
      SEPARATORS.map((s) => ({
        junction: junction(a, s, b),
        record: { text: `log ${a.text}${s}${b.text} end`, atoms: [a, b] },
      })),
    ),
  );

/**
 * Random records of three or four values, for what only shows when passes interact: one junction of
 * any kind among plain ones. A junction on the ledger is never drawn: the pair half already owns it.
 */
export function longRecords(count: number, known: ReadonlySet<string>, seed = 1): FuzzRecord[] {
  const r = seededRandom(seed);
  return Array.from({ length: count }, () => {
    const atoms = [pick(r, ATOMS)];
    let text = `log ${atoms[0].text}`;
    const size = 3 + Math.floor(r() * 2);
    const odd = 1 + Math.floor(r() * (size - 1));
    while (atoms.length < size) {
      const last = atoms[atoms.length - 1];
      const next = pick(r, ATOMS);
      const sep = pick(r, atoms.length === odd ? SEPARATORS : PLAIN);
      if (known.has(junction(last, sep, next))) continue;
      text += sep + next.text;
      atoms.push(next);
    }
    return { text: `${text} end`, atoms };
  });
}

export interface Masker {
  apply(text: string): string;
  restore(text: string): string;
  pairs?(): AnonPair[];
}
export type MakeMasker = (policy: AnonPolicy, known: KnownEntities, seed?: readonly AnonPair[]) => Masker;
export interface Violation {
  readonly rule: "leak" | "round-trip" | "seeded-masks-less";
  readonly shape: string;
  readonly text: string;
  readonly out: string;
}

const leaked = (out: string, atoms: readonly Atom[]) =>
  new Set(atoms.flatMap((a) => a.secretParts).filter((p) => out.toLowerCase().includes(p.toLowerCase())));

export function checkRecord(make: MakeMasker, rec: FuzzRecord): Violation[] {
  const shape = rec.atoms.map((a) => a.kind).join("+");
  const found: Violation[] = [];
  const fresh = make(POLICY, KNOWN);
  const out = fresh.apply(rec.text);
  const clear = leaked(out, rec.atoms);
  if (clear.size > 0) found.push({ rule: "leak", shape, text: rec.text, out });
  if (!rec.atoms.some((a) => a.oneWay) && fresh.restore(out) !== rec.text)
    found.push({ rule: "round-trip", shape, text: rec.text, out });
  if (fresh.pairs) {
    const again = make(POLICY, KNOWN, fresh.pairs()).apply(rec.text);
    if ([...leaked(again, rec.atoms)].some((p) => !clear.has(p)))
      found.push({ rule: "seeded-masks-less", shape, text: rec.text, out: again });
  }
  return found;
}
