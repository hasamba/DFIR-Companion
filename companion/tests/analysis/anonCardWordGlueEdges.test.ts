import { describe, expect, it } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// #3117 — three shapes #3108 left: a word-glued card before a local part (`svc<card>.lee@…`,
// `<card>lee@…`), a word-glued card glued to an address (`svc<card>10.0.0.5`), and a grouped card that
// a bare secret value runs into (`password=svc<card>`). Each still showed 12 card digits or an address
// tail. Every case runs fresh and seeded (a second call that gets the first call's saved values), with
// public masking on and off; restore is exact on every row without secret redaction. Cards are built at
// runtime; all values are synthetic.

type Opts = { card?: boolean; email?: boolean; ip?: boolean; secrets?: boolean };

function policy(maskPublicIps: boolean, o: Opts = {}): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: o.secrets ?? false,
    maskPublicIps,
    categories: {
      ...{ IP: o.ip ?? true, EMAIL: o.email ?? true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: o.card ?? true, PHONE: true, NATID: true },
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
/** `body` plus the one check digit that makes it pass Luhn. */
function withCheck(body: string): string {
  for (let d = 0; d < 10; d++) if (luhnOk(body + d)) return body + d;
  throw new Error("unreachable");
}
const VISA16 = withCheck("4" + "1".repeat(14));
const CARD = VISA16.replace(/(\d{4})(?=\d)/g, "$1 ");
const LAST = VISA16.slice(12);
const MID = "1111 1111"; // two middle groups: never left in clear when the card is masked
const BAD = "1234 5678 9012 3456"; // fails Luhn: not a card

type Run = { out: string; saved: CustomEntity[] };

/** Fresh and seeded runs of `text` under both public-masking settings. Restore is exact unless secrets are on. */
function runs(text: string, o: Opts = {}, custom: CustomEntity[] = []): Run[] {
  const all: Run[] = [];
  for (const mask of [true, false]) {
    const fresh = createAnonymizer(policy(mask, o), known(custom));
    const a = fresh.apply(text);
    if (!o.secrets) expect(fresh.restore(a)).toBe(text);
    const saved = fresh.discoveries();
    const seeded = createAnonymizer(policy(mask, o), known([...custom, ...saved]));
    const b = seeded.apply(text);
    if (!o.secrets) expect(seeded.restore(b)).toBe(text);
    all.push({ out: a, saved }, { out: b, saved: seeded.discoveries() });
  }
  return all;
}
const outs = (text: string, o: Opts = {}, custom: CustomEntity[] = []) =>
  runs(text, o, custom).map((r) => r.out);

function hides(
  text: string,
  hidden: string[],
  o: Opts = {},
  kept: string[] = [],
  custom: CustomEntity[] = [],
) {
  for (const out of outs(text, o, custom)) {
    for (const h of hidden) expect(out, `${out} must hide ${h}`).not.toContain(h);
    for (const k of kept) expect(out, `${out} must keep ${k}`).toContain(k);
  }
}

describe("item 2: a word-glued card glued to an address (#3117)", () => {
  for (const pre of ["svc", "svc_"]) {
    const row = `x ${pre}${CARD}10.0.0.5 y`;
    it(`masks the card and the whole address in ${pre}<card>10.0.0.5, CARD on`, () => {
      hides(row, ["0.0.5", MID], {}, [`x ${pre}ANON_CARD_`, "ANON_IP_"]);
    });
    it(`masks the whole address in ${pre}<card>10.0.0.5, CARD off`, () => {
      hides(row, ["0.0.5"], { card: false }, [`${pre}${CARD}ANON_IP_`]);
    });
  }
  it("keeps the reading with IP off", () => {
    for (const out of outs(`x svc${CARD}10.0.0.5 y`, { ip: false })) expect(out).not.toContain(MID);
  });
  // #3105: an analyst value still claims the pair, now that a word-glued card forms one.
  const claims: Array<[string, CustomEntity]> = [
    ["equal to the address", { value: "10.0.0.5", category: "IP", analyst: true }],
    ["equal to the card", { value: CARD, category: "CARD", analyst: true }],
    ["across the join", { value: `${CARD.slice(10)}10`, category: "CARD", analyst: true }],
  ];
  for (const [name, value] of claims)
    it(`lets an analyst value ${name} claim svc<card>10.0.0.5`, () => {
      hides(`x svc${CARD}10.0.0.5 y`, ["0.0.5", MID], {}, ["x ", " y"], [value]);
    });
  it("leaves a run that fails the card check as it was", () => {
    const row = `x svc${BAD}10.0.0.5 y`;
    const fresh = createAnonymizer(policy(true), known());
    const before = fresh.apply(row);
    for (const out of outs(row)) expect(out).toBe(before);
    expect(before).toContain("svc1234 5678 9012");
  });
});

describe("item 3: a grouped card a bare secret value runs into (#3117)", () => {
  const rows = [`password=svc${CARD} y`, `password=${CARD} y`, `x --password svc${CARD} y`];
  for (const card of [true, false])
    for (const row of rows)
      it(`redacts the whole card in ${row.replace(CARD, "<card>")}, CARD ${card ? "on" : "off"}`, () => {
        hides(row, ["1111"], { secrets: true, card }, [" y", "[REDACTED_SECRET]"]);
      });
  it("keeps a number after the card", () => {
    hides(`password=${CARD} 2024 y`, [MID], { secrets: true }, [" 2024 y"]);
  });
  it("keeps a column of event IDs (#3108)", () => {
    hides(`password=4624 4625 4634 4672 4688 4689 y`, [], { secrets: true }, ["4625 4634 4672 4688 4689 y"]);
  });
  it("keeps groups that are no card", () => {
    hides(`password=hunter2 1234 5678 9012 y`, [], { secrets: true }, ["1234 5678 9012 y"]);
  });
  it("masks the card through the card pass with secrets off", () => {
    hides(`password=svc${CARD} y`, [MID], {}, ["svcANON_CARD_"]);
  });
});

describe("item 1: a word-glued card before a local part (#3117)", () => {
  const rows = [
    `x svc${CARD}.lee@lab.example y`,
    `x ${CARD}lee@lab.example y`,
    `x D:\\Shares\\svc${CARD}.lee@lab.example\\Desktop y`,
  ];
  for (const email of [true, false])
    for (const row of rows)
      it(`masks the card in ${row.replace(CARD, "<card>")}, EMAIL ${email ? "on" : "off"}`, () => {
        for (const r of runs(row, { email })) {
          expect(r.out).not.toContain(MID);
          expect(r.out).not.toContain(LAST);
          const values = r.saved.map((s) => s.value);
          expect(values).not.toContain(`${LAST}lee`);
          expect(values).not.toContain(`${LAST}.lee`);
        }
      });
  it("saves the local part as the user", () => {
    for (const r of runs(`x ${CARD}lee@lab.example y`, { email: false }))
      expect(r.saved.some((s) => s.category === "USER" && s.value === "lee")).toBe(true);
  });
  it("masks the card after a word in KB<card>lee@", () => {
    hides(`x KB${CARD}lee@lab.example y`, [MID, LAST], {}, ["KBANON_CARD_"]);
  });

  const stale: CustomEntity[][] = [
    [{ value: `${LAST}lee`, category: "USER" }],
    [
      { value: `${LAST}lee`, category: "USER" },
      { value: "lab.example", category: "DOMAIN" },
    ],
    [
      { value: `${LAST}.lee`, category: "USER" },
      { value: "lab.example", category: "DOMAIN" },
    ],
    [{ value: `${LAST}.lee`, category: "USER" }],
  ];
  for (const seed of stale)
    for (const email of [true, false]) {
      const name = seed.map((s) => s.value.replace(LAST, "NNNN")).join(" + ");
      it(`refuses a stale saved value (${name}), EMAIL ${email ? "on" : "off"}`, () => {
        for (const row of [`x ${CARD}lee@lab.example y`, `x svc${CARD}.lee@lab.example y`])
          for (const r of runs(row, { email }, seed)) {
            expect(r.out).not.toContain(MID);
            expect(r.out).not.toContain("lee");
            const fresh = r.saved.filter((x) => !seed.includes(x)).map((x) => x.value);
            expect(fresh).not.toContain(`${LAST}lee`);
            expect(fresh).not.toContain(`${LAST}.lee`);
          }
      });
    }

  // CARD off: the card digits the analyst chose to keep stay in clear, as #3092 reads `<card>.lee@`.
  const cardOff: Array<[string, string]> = [
    [`x ${CARD}lee@lab.example y`, `x ${CARD}ANON_USER_1@ANON_DOMAIN_1 y`],
    [`x svc${CARD}.lee@lab.example y`, `x svc${CARD}.ANON_USER_1@ANON_DOMAIN_1 y`],
  ];
  for (const [row, want] of cardOff)
    it(`CARD off masks only the local part in ${row.replace(CARD, "<card>")}, fresh = seeded`, () => {
      for (const out of outs(row, { card: false })) expect(out).toBe(want);
    });

  const guards: Array<[string, string]> = [
    [`x svc${BAD}.lee@lab.example y`, "x svc1234 5678 9012 ANON_USER_1@ANON_DOMAIN_1 y"],
    [`x abc1234lee@lab.example y`, "x ANON_USER_1@ANON_DOMAIN_1 y"],
    [`x a1b2c3d4-4111-1111-1111-${LAST}lee@lab.example y`, "x ANON_USER_1@ANON_DOMAIN_1 y"],
  ];
  for (const [row, want] of guards)
    it(`leaves ${row.replace(LAST, "NNNN")} as it was`, () => {
      const r = runs(row, { email: false });
      for (const x of r) expect(x.out).toBe(want);
      expect(r[0].saved.map((s) => s.value)).not.toContain("lee");
    });
  it("reads 3456.lee as the user behind a run that fails the card check", () => {
    const r = runs(`x svc${BAD}.lee@lab.example y`, { email: false });
    for (const x of r) expect(x.out).toContain("svc1234 5678 9012 ANON_USER_");
    expect(r[0].saved.some((s) => s.value === "3456.lee")).toBe(true);
  });
});
