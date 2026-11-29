import { describe, expect, it } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// #3092 — card-shaped runs glued to an address, after a number group, or before an e-mail local part
// left card or address digits in clear. Every case runs fresh and seeded (a second call that gets the
// first call's saved values), and restore is exact. Cards are built at runtime; all values synthetic.

function policy(maskPublicIps = true, over: Partial<AnonPolicy["categories"]> = {}): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: true,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
      ...over,
    },
  };
}
const INTERNAL = "lab.example";
const PROFILE = ["C:", "Users", "user1"].join("\\"); // a synthetic profile folder
const known = (custom: CustomEntity[] = [], internalDomains = [INTERNAL]): KnownEntities => ({
  hosts: [],
  accounts: [],
  internalDomains,
  usernames: [],
  suppressed: [],
  custom,
});
const ip = (...parts: Array<number | string>) => parts.join(".");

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
const group = (digits: string, widths: number[]) => {
  let at = 0;
  return widths.map((w) => digits.slice(at, (at += w))).join(" ");
};
const CARD16 = withCheck("4" + "1".repeat(14));
const CARD = group(CARD16, [4, 4, 4, 4]);
const MC16 = withCheck("5" + "2".repeat(14));
const CARD17 = withCheck("51234567890123" + "45"); // 17 digits: card for the issuer + Luhn check
const CARD18 = withCheck("4" + "1".repeat(16));
const FIRST = CARD.slice(0, 4);
const LAST = CARD.slice(-4);
const MID = CARD.slice(5, 14); // the two middle groups, as they show in clear

/** A 17-digit card whose first sixteen digits also pass the card check (item 2). */
const LONG17 = withCheck(CARD16);
/** A 16-digit card whose run with a public address's first octet also reads as a 19-digit card. */
function cardThatGrowsBy(octet: string): string {
  for (let n = 0; n < 1e6; n++) {
    const c = withCheck("4" + String(n).padStart(14, "7"));
    if (luhnOk(c + octet)) return c;
  }
  throw new Error("unreachable");
}
const GROWS = cardThatGrowsBy("110");

const hide = (out: string) => out.replace(/ANON_[A-Z]+_\d+/g, "#");

interface Run {
  readonly mask?: boolean;
  readonly over?: Partial<AnonPolicy["categories"]>;
  readonly custom?: CustomEntity[];
  readonly domains?: string[];
}
/** Run `text` fresh, then seeded with the first call's saved values; `check` sees both outputs. */
function both(text: string, run: Run, check: (out: string, label: string) => void) {
  const p = policy(run.mask ?? true, run.over);
  const first = createAnonymizer(p, known(run.custom, run.domains));
  const out = first.apply(text);
  expect(first.restore(out)).toBe(text);
  check(out, "fresh");
  const seed = [...(run.custom ?? []), ...first.discoveries()];
  const later = createAnonymizer(p, known(seed, run.domains));
  const again = later.apply(text);
  expect(later.restore(again)).toBe(text);
  check(again, "seeded");
  return first;
}
/** None of `bad` shows in clear, fresh or seeded. */
function hides(text: string, bad: string[], run: Run = {}) {
  return both(text, run, (out, label) => {
    for (const b of bad) expect(hide(out), `${label}: ${b} in ${out}`).not.toContain(b);
  });
}
const MASKS = [true, false];

describe("a grouped card after a number group (#3092 item 3)", () => {
  it("a phone or a 4-digit group in front does not hide the card", () => {
    for (const mask of MASKS) {
      hides(`x 555 0123 ${CARD} y`, [MID, FIRST], { mask });
      hides(`Tel 555-0123 ${CARD}`, [MID, FIRST], { mask });
      hides(`x 212-555-0123 ${CARD} y`, [MID, FIRST], { mask });
      hides(`x 0123 ${CARD} y`, [MID, FIRST], { mask });
      hides(`x 2024 ${CARD} y`, [MID, FIRST], { mask });
      hides(`x ${ip(10, 0, 0, 5)}${ip(10, 0, 0, 212)} 555 0123 ${CARD} y`, [MID, FIRST], { mask });
    }
  });

  it("a card with a date or a short number after it, and a 19-digit grouping that fails", () => {
    for (const mask of MASKS) {
      hides(`Tel 555-0123 ${CARD} 12/26`, [MID, FIRST], { mask });
      hides(`Tel 555-0123 ${CARD} 123`, [MID, FIRST], { mask });
      hides(`x ${CARD} 123 y`, [MID, FIRST], { mask });
    }
  });

  it("a window inside a column of number groups stays as it is", () => {
    both(`x 1234 ${CARD} 5678 y`, {}, (out) => expect(out).toBe(`x 1234 ${CARD} 5678 y`));
  });

  it("only a group of four on each side makes a column", () => {
    for (const text of [`x 12 ${CARD} 2026 y`, `srv01 ${CARD} 2027`, `x 0123 ${CARD16} 2024 y`])
      hides(text, [MID, FIRST, CARD16.slice(4, 12)]);
  });
});

describe("a grouped card after three dotted numbers (#3092 item 4b)", () => {
  it("an internal head: the card is not read as the address's last part", () => {
    for (const mask of MASKS) hides(`x ${ip(10, 0, 0)}.${CARD} y`, [MID, ` ${LAST}`, FIRST], { mask });
  });

  it("a public head, and the dotted run before it", () => {
    for (const mask of MASKS) {
      hides(`x ${ip(8, 8, 8)}.${CARD} y`, [MID, ` ${LAST}`], { mask });
      hides(`ref 648.152192.168.6.194.${CARD} y`, [MID, ` ${LAST}`], { mask });
      hides(`v ${ip(2, 4, 1)}.${CARD.replace(/ /g, "-")} y`, [MID.replace(/ /g, "-")], { mask });
    }
    hides(`, ${CARD}.0.0.58.8.8.8127.0.0.1`, [MID, FIRST], { mask: true });
  });

  it("CARD off: the address before the card stays masked", () => {
    for (const mask of MASKS)
      hides(`x ${ip(10, 0, 0)}.${CARD} y`, ["10.0.0", "0.0."], { mask, over: { CARD: false } });
  });

  it("an address with a 4-digit last part and no card after it is still masked", () => {
    for (const mask of MASKS) hides(`x ${ip(10, 0, 0)}.5555 y`, ["5555", "0.0"], { mask });
  });
});

describe("a bare card whose shorter prefix also reads as a card (#3092 item 2)", () => {
  it("before a public address: no card digit lands in the address", () => {
    for (const mask of MASKS) {
      const a = hides(`a ${LONG17}${ip(8, 8, 8, 8)} b`, [LONG17.slice(-1) + "8.8.8", LONG17.slice(0, 8)], {
        mask,
      });
      expect(a.pairs().filter((p) => p.category === "CARD" && p.value === CARD16)).toEqual([]);
      hides(`a ${CARD18}${ip(8, 8, 8, 8)} b`, [CARD18.slice(-2) + "8.8.8", CARD18.slice(0, 8)], { mask });
    }
  });

  it("a card whose run with the address's first octet also reads as a card: the address is hidden", () => {
    const text = `x ${GROWS}${ip(110, 0, 0, 5)} y`;
    hides(text, ["0.0.5", GROWS.slice(0, 8)], { mask: true });
    // Public masking off: the public address may show, as #3062 left it; no card digit does.
    hides(text, [GROWS.slice(0, 8), GROWS.slice(-8)], { mask: false });
  });
});

describe("CARD off, IP on: an address glued after a card-shaped run (#3092 item 1)", () => {
  const over = { CARD: false };
  it("the address is masked; the card digits stay in clear by policy", () => {
    for (const mask of MASKS) {
      const run = { mask, over };
      both(`a ${CARD16}${ip(10, 0, 0, 5)} b`, run, (out) => expect(out).toMatch(/^a \d{16}ANON_IP_\d+ b$/));
      hides(`a ${MC16}${ip(192, 168, 1, 7)} b`, ["168.1.7"], run);
      hides(`a ${CARD17}${ip(10, 0, 0, 5)} b`, ["0.0.5"], run);
      hides(`a ${CARD18}${ip(172, 16, 0, 9)} b`, ["16.0.9"], run);
      both(`a ${CARD}${ip(10, 0, 0, 5)} b`, run, (out) => expect(out).toMatch(/^a [\d ]{19}ANON_IP_\d+ b$/));
    }
  });
});

describe("a grouped card before an e-mail local part (#3092 item 4a)", () => {
  it("the local part starts after the card", () => {
    for (const domains of [[INTERNAL], []]) hides(`x ${CARD}.lee@${INTERNAL} y`, [MID, FIRST], { domains });
  });

  it("inside a profile path, IP on and off", () => {
    const text = `x ${PROFILE}\\-5555.${CARD}.lee@${INTERNAL}\\Desktop`;
    hides(text, [FIRST, MID]);
    hides(text, [FIRST, MID], { over: { IP: false } });
    hides(text, [FIRST, MID], { over: { EMAIL: false } });
  });

  it("a local part that opens with digits and no card is still masked whole", () => {
    hides(`x ${LAST}.lee@${INTERNAL} y`, [LAST]);
  });
});

describe("values saved by older calls do not cut the card again (#3092)", () => {
  const stale: CustomEntity[] = [
    { value: `${ip(10, 0, 0)}.${FIRST}`, category: "IP" },
    { value: `${ip(8, 8, 8)}.${FIRST}`, category: "EXTIP" },
    { value: `${LAST}.lee`, category: "USER" },
    { value: `${LAST}.lee@${INTERNAL}`, category: "EMAIL" },
  ];
  it("a saved address or local part cut from a card", () => {
    for (const mask of MASKS) {
      hides(`x ${ip(10, 0, 0)}.${CARD} y`, [MID, ` ${LAST}`], { mask, custom: stale });
      hides(`x ${ip(8, 8, 8)}.${CARD} y`, [MID, ` ${LAST}`], { mask, custom: stale });
      hides(`x ${CARD}.lee@${INTERNAL} y`, [MID, FIRST], { mask, custom: stale });
    }
  });

  it("CARD off: a saved address still masks the address", () => {
    for (const mask of MASKS)
      hides(`x ${ip(10, 0, 0)}.${CARD} y`, ["10.0.0", "0.0."], {
        mask,
        custom: stale,
        over: { CARD: false },
      });
  });

  it("a saved value still matches where no card is cut", () => {
    hides(`x ${ip(10, 0, 0)}.${FIRST} y`, [FIRST], { custom: stale });
    hides(`x ${LAST}.lee@${INTERNAL} y`, [LAST], { custom: stale });
  });

  it("a saved value glued to a word before a card still matches: no card reader starts there", () => {
    const glued: CustomEntity[] = [{ value: `svc${FIRST}`, category: "USER" }];
    hides(`x svc${CARD} y`, [`svc${FIRST}`], { custom: glued });
    hides(`x ${ip(10, 0, 0)}.12345678${CARD} y`, ["0.0.1234"]);
  });
});
