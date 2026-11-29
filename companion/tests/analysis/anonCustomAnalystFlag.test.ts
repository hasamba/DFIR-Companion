import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3105: a value the ANALYST entered (flagged `analyst: true` in memory where the stores are merged)
// wins over the glued-pair split in every category, and a value equal to one part of a pair is hidden
// with public masking off. A saved discovery is not flagged and keeps the old behaviour: a saved IP,
// card or phone reading does not claim a pair on a seeded call. A claim never cuts a word (#3081
// regression). Every case runs fresh and seeded (the fresh call's discoveries passed back unflagged),
// with public masking on and off, and must restore exactly. Synthetic values only, built at runtime.

const ip = (...p: number[]) => p.join(".");
const CARD = ["4111", "1111", "1111", "1111"].join(" ");
const PUB = ip(8, 8, 8, 8);
const PAIR = `${PUB}${ip(10, 0, 0, 5)}`; // a public address glued to an internal one
const CROSS = ip(8, 8, 810); // runs over the join
const HOST = ["srv", "01"].join("");
const PHONE = ["555", "0123"].join("-");
const HOST_ROW = `${HOST}-${PHONE} ${CARD}${ip(8, 8, 8, 212)}-${PHONE}`;
const HOST_VALUE = `${CARD}8`; // crosses the card + address pair

type Custom = NonNullable<KnownEntities["custom"]>;
type Category = Custom[number]["category"];

function policy(mask: boolean): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps: mask,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
    },
  };
}
const known = (custom: Custom): KnownEntities => ({
  hosts: [HOST],
  accounts: [],
  usernames: [],
  internalDomains: [["lab", "example"].join(".")],
  custom,
});

function call(input: string, mask: boolean, custom: Custom) {
  const a = createAnonymizer(policy(mask), known(custom));
  const out = a.apply(input);
  return { out, back: a.restore(out), saved: a.discoveries() };
}
/** The fresh call, and a seeded call that gets the fresh call's discoveries back (unflagged). */
function both(input: string, mask: boolean, custom: Custom = []) {
  const fresh = call(input, mask, custom);
  const seeded = call(input, mask, [...custom, ...fresh.saved]);
  return [
    ["fresh", fresh],
    ["seeded", seeded],
  ] as const;
}
const analyst = (value: string, category: Category): Custom => [{ value, category, analyst: true }];
const tokens = (out: string) => out.match(/ANON_[A-Z]+_\d+/g) ?? [];

describe("#3105 item 1: an analyst value in a reading category claims the glued pair", () => {
  for (const category of ["IP", "CARD", "PHONE", "REG", "CMD"] as const)
    for (const mask of [false, true])
      it(`hides an analyst ${category} value across two glued addresses (public masking ${mask})`, () => {
        const input = `x ${PAIR} y`;
        for (const [name, r] of both(input, mask, analyst(CROSS, category))) {
          expect(r.out, name).not.toContain("8.8.8");
          expect(r.out, name).not.toContain("0.0.5");
          expect(r.back, name).toBe(input);
        }
      });

  it("keeps a saved reading unflagged: a seeded call reads the pair as the fresh call did", () => {
    for (const input of [
      `x ${ip(10, 0, 0, 5)}${ip(10, 0, 0, 212)} y`,
      `x ${CARD}${ip(10, 0, 0, 5)} y`,
      HOST_ROW,
    ])
      for (const mask of [false, true]) {
        const [[, fresh], [, seeded]] = both(input, mask);
        expect(seeded.out, input).toBe(fresh.out);
        expect(seeded.back, input).toBe(input);
      }
  });

  it("does not let an unflagged saved address claim the pair whole", () => {
    const input = `x ${ip(10, 0, 0, 5)}${ip(10, 0, 0, 212)} y`;
    const { out } = call(input, false, [{ value: ip(10, 0, 0, 510), category: "IP" }]);
    expect(tokens(out)).toHaveLength(2);
  });
});

describe("#3105 item 1b: an analyst value equal to one part of a glued pair", () => {
  for (const category of ["IP", "OTHER", "HOST"] as const)
    for (const mask of [false, true])
      it(`hides an analyst ${category} value equal to the public part (public masking ${mask})`, () => {
        const input = `x ${PAIR} y`;
        for (const [name, r] of both(input, mask, analyst(PUB, category))) {
          expect(r.out, name).not.toContain(PUB);
          expect(r.out, name).not.toContain("0.0.5");
          expect(tokens(r.out), name).toHaveLength(2);
          expect(r.back, name).toBe(input);
        }
      });

  for (const input of [`x ${CARD}${PUB} y`, `x ${PUB}${CARD} y`])
    it(`hides the public part and keeps the card masked: ${input}`, () => {
      for (const mask of [false, true])
        for (const [name, r] of both(input, mask, analyst(PUB, "IP"))) {
          expect(r.out, name).not.toContain(PUB);
          expect(r.out, name).not.toContain("1111");
          expect(r.back, name).toBe(input);
        }
    });

  it("leaves the other public part in clear by policy, after its own token", () => {
    const input = `x ${PUB}${ip(8, 8, 4, 4)} y`;
    for (const [name, r] of both(input, false, analyst(PUB, "OTHER"))) {
      expect(r.out, name).not.toContain(PUB);
      expect(r.back, name).toBe(input);
    }
  });
});

describe("#3105 item 1d: a claim never starts or ends inside a word", () => {
  for (const category of ["OTHER", "CARD"] as const)
    for (const mask of [false, true])
      it(`keeps the host whole before an analyst ${category} value (public masking ${mask})`, () => {
        for (const [name, r] of both(HOST_ROW, mask, analyst(HOST_VALUE, category))) {
          expect(r.out, name).not.toContain("srv");
          expect(r.out, name).not.toContain("01-");
          expect(r.out, name).not.toContain("1111");
          expect(r.out, name).toMatch(/^ANON_HOST_\d+-/);
          expect(r.back, name).toBe(HOST_ROW);
        }
      });

  it("still claims an address glued after a word, which the address pass reads off it", () => {
    const input = `user9${ip(10, 0, 0, 5)}.6, ${CARD}${ip(10, 0, 0, 212)}-${PHONE}`;
    for (const mask of [false, true])
      for (const [name, r] of both(input, mask, analyst(`5.6, ${CARD.slice(0, 4)}`, "IP"))) {
        expect(r.out, name).not.toContain("10.0.0");
        expect(r.out, name).not.toContain("0123");
        expect(r.back, name).toBe(input);
      }
  });

  it("still claims a phone number glued before a word", () => {
    const input = `+${["9725", "0123", "4567"].join("")}${ip(10, 0, 0, 212)}-${PHONE}x`;
    for (const mask of [false, true])
      for (const [name, r] of both(input, mask, analyst(`${ip(0, 212)}-555`, "OTHER"))) {
        expect(r.out, name).not.toContain("0123");
        expect(r.back, name).toBe(input);
      }
  });
});

describe("#3105 item 2: a card after a phone reading after glued addresses (covered by #3092)", () => {
  for (const mask of [false, true])
    it(`masks the whole card (public masking ${mask})`, () => {
      const input = `x ${ip(10, 0, 0, 5)}${ip(10, 0, 0, 212)} 555 0123 ${CARD} y`;
      for (const [name, r] of both(input, mask)) {
        expect(r.out, name).not.toMatch(/4111|1111/);
        expect(r.back, name).toBe(input);
      }
    });
});
