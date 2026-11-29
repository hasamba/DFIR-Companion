import { describe, expect, it } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// #3108 — a grouped card glued to a word or an underscore (`svc<card>`, `<card>_svc`) went out in clear,
// and a row of four-digit event IDs lost IDs to a card token. Every case runs fresh and seeded (a second
// call that gets the first call's saved values), with public masking on and off, and restore is exact.
// Cards are built at runtime; all values are synthetic.

function policy(maskPublicIps: boolean, card = true): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: card, PHONE: true, NATID: true },
    },
  };
}
const known = (custom: CustomEntity[] = []): KnownEntities => ({
  hosts: [],
  accounts: [],
  internalDomains: ["lab.example"],
  usernames: [],
  suppressed: [],
  custom,
});

function luhnOk(digits: string): boolean {
  let sum = 0;
  for (let i = digits.length - 1, alt = false; i >= 0; i--, alt = !alt) {
    let d = Number(digits[i]);
    if (alt && (d *= 2) > 9) d -= 9;
    sum += d;
  }
  return sum % 10 === 0;
}
const isCard = (digits: string) => /^[3-6]/.test(digits) && luhnOk(digits);
/** `body` plus the one check digit that makes it pass Luhn. */
function withCheck(body: string): string {
  for (let d = 0; d < 10; d++) if (luhnOk(body + d)) return body + d;
  throw new Error("unreachable");
}
const group = (digits: string, widths: number[], sep = " ") => {
  let at = 0;
  return widths.map((w) => digits.slice(at, (at += w))).join(sep);
};
const VISA16 = withCheck("4" + "1".repeat(14));
const CARD = group(VISA16, [4, 4, 4, 4]);
const CARD_DASHED = group(VISA16, [4, 4, 4, 4], "-");
const MC = group(withCheck("5" + "2".repeat(14)), [4, 4, 4, 4]);
const AMEX = group(withCheck("37" + "3".repeat(12)), [4, 6, 5]);
const TAIL = CARD.slice(5); // the last three groups

/** Fresh and seeded output for `text` under both public-masking settings; restore is checked. */
function outputs(text: string, card = true): string[] {
  const outs: string[] = [];
  for (const mask of [true, false]) {
    const fresh = createAnonymizer(policy(mask, card), known());
    const a = fresh.apply(text);
    expect(fresh.restore(a)).toBe(text);
    const seeded = createAnonymizer(policy(mask, card), known(fresh.discoveries()));
    const b = seeded.apply(text);
    expect(seeded.restore(b)).toBe(text);
    outs.push(a, b);
  }
  return outs;
}

describe("a grouped card glued to a word or an underscore is masked (#3108)", () => {
  const before: Array<[string, string, string]> = [
    [`x svc${CARD} y`, "svcANON_CARD_", CARD],
    [`x svc${MC} y`, "svcANON_CARD_", MC],
    [`x svc_${CARD} y`, "svc_ANON_CARD_", CARD],
    [`x Card${CARD}.`, "CardANON_CARD_", CARD],
    [`x svc${CARD_DASHED} y`, "svcANON_CARD_", CARD_DASHED],
    [`x svc${AMEX} y`, "svcANON_CARD_", AMEX],
  ];
  it.each(before)("%s", (text, kept, card) => {
    for (const out of outputs(text)) {
      expect(out).toContain(kept);
      expect(out).not.toContain(card.slice(5));
      expect(out).not.toContain(TAIL);
    }
  });

  it.each([
    [`x ${CARD}svc y`, /ANON_CARD_\d+svc y/],
    [`x ${CARD}_svc y`, /ANON_CARD_\d+_svc y/],
  ])("%s keeps the word after the card", (text, shape) => {
    for (const out of outputs(text)) {
      expect(out).toMatch(shape);
      expect(out).not.toContain(TAIL);
    }
  });

  it.each([
    [`x svc${CARD} 123 y`, " 123 y"],
    [`x svc${CARD} 12/26`, " 12/26"],
  ])("%s keeps what follows the card", (text, rest) => {
    for (const out of outputs(text)) {
      expect(out).toMatch(/svcANON_CARD_\d+/);
      expect(out.endsWith(rest)).toBe(true);
      expect(out).not.toContain(TAIL);
    }
  });

  it("leaves every row in clear with CARD off (the analyst's choice)", () => {
    for (const text of [`x svc${CARD} y`, `x svc_${CARD} y`, `x ${CARD}svc y`, `x ${CARD}_svc y`])
      for (const out of outputs(text, false)) expect(out).toBe(text);
  });

  it.each([
    "x kernel32.dll+1245184 y",
    "x svc4111 y",
    "x KB4111 1111 y",
    `x a1b2c3d4-${CARD_DASHED}aaaaaaaa y`, // a GUID-like tail, not a card
    `x {aaaa${CARD_DASHED}-ffffffffffff} y`, // a GUID
    "x ab1234 5678 9012 3456cd y", // no issuer prefix, not a card number
    `x 0123 ${CARD} 2024 y`, // inside a column of number groups
  ])("leaves %s unchanged", (text) => {
    for (const out of outputs(text)) expect(out).toBe(text);
  });
});

// Common Windows Security and System event IDs.
const EVENT_IDS = [
  1102, 4616, 4624, 4625, 4634, 4647, 4648, 4656, 4657, 4658, 4660, 4663, 4670, 4672, 4673, 4688, 4689, 4697,
  4698, 4699, 4700, 4702, 4719, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4732, 4738, 4740, 4756, 4768, 4769,
  4771, 4776, 4778, 4779, 4798, 4799, 5140, 5145, 5156, 5158, 6005, 6006, 7045,
].map(String);
/** A deterministic sequence of event-ID rows of `n` groups (a small LCG, no randomness in the run). */
function eventRows(n: number, count: number): string[] {
  let seed = 3108 + n;
  const next = () => (seed = (seed * 1103515245 + 12345) % 2147483648);
  return Array.from({ length: count }, () =>
    Array.from({ length: n }, () => EVENT_IDS[next() % EVENT_IDS.length]).join(" "),
  );
}
const hasCardWindow = (row: string) => {
  const g = row.split(" ");
  return g.some((_, i) => i + 4 <= g.length && isCard(g.slice(i, i + 4).join("")));
};
/** Two card windows back to back: read as two cards, not a column (the owner's call on #3108). */
const hasCardPair = (row: string) => {
  const g = row.split(" ");
  const card = (i: number) => i + 4 <= g.length && isCard(g.slice(i, i + 4).join(""));
  return g.some((_, i) => card(i) && card(i + 4));
};

describe("a row of six or more number groups is a column, not a card (#3108, user decision)", () => {
  it("leaves the reported six-ID row unchanged", () => {
    for (const out of outputs("ids 4624 4625 4634 4672 4688 4689 y"))
      expect(out).toBe("ids 4624 4625 4634 4672 4688 4689 y");
  });

  it.each([6, 8])("never mints a card from a %i-group event-ID row", (n) => {
    const rows = eventRows(n, 400)
      .filter((r) => hasCardWindow(r) && !hasCardPair(r))
      .slice(0, 40);
    expect(rows.length).toBeGreaterThan(10);
    for (const row of rows) {
      for (const text of [`ids ${row} y`, `ids ${row.replace(/ /g, "-")} y`, `ids${row} y`])
        for (const out of outputs(text)) expect(out).toBe(text);
    }
  });

  it("keeps today's reading of 4- and 5-group rows (an accepted over-mask)", () => {
    expect(isCard("4624462546344672")).toBe(true);
    for (const text of ["ids 4624 4625 4634 4672 y", "ids 4624 4625 4634 4672 4688 y"])
      for (const out of outputs(text)) expect(out).toMatch(/ANON_CARD_\d+/);
  });

  it("still masks a card next to one number group", () => {
    for (const text of [`Tel 555-0123 ${CARD}`, `x ${CARD} 2024 y`, `x 2024 ${CARD} y`])
      for (const out of outputs(text)) {
        expect(out).toMatch(/ANON_CARD_\d+/);
        expect(out).not.toContain(TAIL);
      }
  });

  it("leaves a card in a six-group row in clear (user decision 2026-11-28 on #3108)", () => {
    // ACCEPTED RESIDUALS: the owner chose "six or more groups is a column" over the event-ID over-mask,
    // so a card with two bare four-digit groups glued on one side goes out in clear. Pinned on purpose.
    for (const text of [`x ${CARD} 2024 1999 y`, `x 1234 5678 ${CARD} y`])
      for (const out of outputs(text)) expect(out).toBe(text);
  });

  it("leaves a card with one group on each side in clear (the column rule from before #3108)", () => {
    for (const out of outputs(`x 1234 ${CARD} 5678 y`)) expect(out).toBe(`x 1234 ${CARD} 5678 y`);
  });

  it("masks two cards side by side, an eight-group row (the owner's call on #3108)", () => {
    for (const sep of [" ", "-"]) {
      const [a, b] = [CARD, MC].map((c) => c.replace(/ /g, sep));
      for (const text of [
        `x ${a}${sep}${b} y`,
        `x 1234${sep}${a}${sep}${b} y`,
        `x ${a}${sep}${b} 2024 1999 y`,
      ])
        for (const out of outputs(text)) {
          expect(out).toMatch(new RegExp(`ANON_CARD_\\d+\\${sep}ANON_CARD_\\d+`));
          expect(out).not.toContain(a.slice(5));
          expect(out).not.toContain(b.slice(5));
        }
    }
  });
});
