import { describe, expect, it } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// Regressions of the 2026-11-28 anonymizer batch against master: rows master masked that the batch left
// (partly) in clear. Each row runs fresh and seeded (a second call given the first call's saved values),
// with public masking on and off, and restore is exact on every run. Each row asserts that what master
// hides stays hidden, on the fresh and the seeded call alike. Cards are built at runtime; all values are
// synthetic.

type Opts = { card?: boolean; email?: boolean; phone?: boolean };

function policy(maskPublicIps: boolean, o: Opts = {}): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: o.email ?? true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: o.card ?? true, PHONE: o.phone ?? true, NATID: true },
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
function withCheck(body: string): string {
  for (let d = 0; d < 10; d++) if (luhnOk(body + d)) return body + d;
  throw new Error("unreachable");
}
const VISA16 = withCheck("4" + "1".repeat(14));
const CARD = VISA16.replace(/(\d{4})(?=\d)/g, "$1 ");
const GROUP = "1111"; // every group of the card but its first and last: hidden whenever the card is
const PHONE = ["555", "010", "0123"].join(" ");
const B64 = ["SQBFAFgAIAAo", "AE4AZQB3AC0ATwBi"].join("");
const TOKEN = /ANON_[A-Z]+_\d+/g;
const clear = (out: string) => out.replace(TOKEN, "").replaceAll("·", " ");

type Cell = { mask: boolean; fresh: string; seeded: string };
function cells(text: string, o: Opts = {}): Cell[] {
  return [false, true].map((mask) => {
    const a = createAnonymizer(policy(mask, o), known());
    const fresh = a.apply(text);
    expect(a.restore(fresh)).toBe(text);
    const b = createAnonymizer(policy(mask, o), known(a.discoveries()));
    const seeded = b.apply(text);
    expect(b.restore(seeded)).toBe(text);
    return { mask, fresh, seeded };
  });
}
/** Every cell (fresh and seeded, both masking settings, or only `mask`) hides each of `hidden`. */
function hides(text: string, hidden: string[], o: Opts = {}, mask?: boolean) {
  for (const c of cells(text, o).filter((x) => mask === undefined || x.mask === mask))
    for (const out of [c.fresh, c.seeded])
      for (const h of hidden) expect(clear(out), `${out} must hide ${h}`).not.toContain(h);
}

describe("R1: a grouped card or phone before a double-@ address (regression of #3076, #3093)", () => {
  it("masks a card before <user>@<domain> whole", () => {
    hides(`x ${CARD}@bob@lab.example y`, [GROUP, VISA16.slice(12), "bob", "lab.example"]);
  });
  it("masks a phone before <user>@<domain> whole", () => {
    hides(`x ${PHONE}@bob@lab.example y`, ["555", "010", "0123", "bob"]);
  });
  it("masks a phone before a public address with a glued number before an internal domain", () => {
    hides(`x (555) 010-0123@example.com5@lab.example y`, ["555", "010", "0123", "example.com"]);
  });
  it("masks the phone with EMAIL off", () => {
    hides(`x ${PHONE}@x.co5@lab.example y`, ["555", "010", "0123"], { email: false });
  });
  it("keeps the number's digits inside the address token with PHONE or CARD off", () => {
    hides(`x ${PHONE}@bob@lab.example y`, ["0123", "bob"], { phone: false });
    for (const c of cells(`x ${CARD}@bob@lab.example y`, { card: false }))
      for (const out of [c.fresh, c.seeded]) {
        expect(clear(out)).not.toContain("bob");
        expect(clear(out).replace(/\D/g, "").length, out).toBeLessThanOrEqual(12); // the last group hidden
      }
  });
  it("still reads a digit-led lead name that is no number's group", () => {
    hides("x 1 2bob@bob@lab.example y", ["2bob", "bob@"]);
  });
});

describe("R1b: a seeded call cuts the same card or phone as a fresh one", () => {
  it("masks a phone before an internal domain with a glued number", () => {
    hides("x ab(555) 010-0123@lab.example5 y", ["555", "010", "0123"]);
  });
  it("masks a word-glued card before an internal domain with a glued number on a seeded call", () => {
    for (const c of cells(`x ab${CARD}@lab.example5 y`)) {
      expect(clear(c.fresh)).not.toContain(GROUP);
      expect(clear(c.seeded), c.seeded).not.toContain(GROUP);
    }
  });
});

describe("R2: an address with a card and an address glued after its TLD", () => {
  for (const d of ["lab.example", "example.com"])
    it(`masks the card and the address after bob@${d}`, () => {
      hides(`x bob@${d}${CARD}10.0.0.5 y`, [GROUP, "10.0.0.5"]);
      hides(`x bob@${d}${CARD}10.0.0.5.212-555-0123 y`, [GROUP, "555-0123"]);
    });
});

describe("R3: a card glued after a dotted run (regression of #3089)", () => {
  it("leaves the card to the card pass", () => {
    hides(`x ab10.0.0.5.6${CARD} y`, [GROUP]);
  });
  it("keeps the address token over the card's first group with CARD off", () => {
    hides(`x ab10.0.0.5.6${CARD} y`, ["10.0.0.5", ".6"], { card: false });
  });
});

describe("R5: a dotted run after an IPv6 head with a glued public address (regression of #3073)", () => {
  it("masks the internal address in front of the glued reading with public masking on", () => {
    hides("x fd00::ab:12cd10.0.0.5.68.8.8.810.0.0.212-555-0123 y", ["10.0.0.5", "8.8.8.8"], {}, true);
  });
});

describe("R4: a number and an address glued after a padded encoded blob (regression of #3081)", () => {
  it("masks the address", () => {
    hides(`x -enc ${B64}==04${"1".repeat(14)}10.0.0.5 y`, ["10.0.0.5", "0.0.5"]);
  });
  it("still masks a card or a phone a reader takes before a dotted run", () => {
    hides(`x -enc ${B64}==${VISA16}.0.0.5 y`, [VISA16]);
    hides(`x -enc ${B64}==0501234567.0.0.5 y`, ["0501234567"]);
  });
});

describe("#3117 follow-up: a saved user name glued after a card", () => {
  it("masks the name on a seeded call as on a fresh one", () => {
    hides(`x ${CARD}lee@CORP\\bob y`, ["lee", "bob", GROUP]);
  });
});
