import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3081: batch regressions left after #3077. Each shape below was masked on master before the batch
// and went out in clear after it: a value glued after a padded encoded blob, a phone number running
// into a glued card, a custom value crossing a glued pair, and digits after a token inside a profile
// name. Every case runs fresh and seeded (the first call's discoveries passed back as custom values),
// with public masking on and off, and must restore exactly. Synthetic values only, built at runtime.

const DOMAIN = ["corp", "local"].join(".");
const BLOB = ["SQBFAFgAIAAo", "AE4AZQB3AC0ATwBi"].join("");
const SID = ["S-1-5-21", "1", "2", "3", "4"].join("-");
const CARD = ["4111", "1111", "1111", "1111"].join(" ");
const BARE_CARD = "4" + "1".repeat(15);
const ip = (...p: number[]) => p.join(".");
const nanp = (sep: string, ...p: string[]) => p.join(sep);

type Custom = NonNullable<KnownEntities["custom"]>;
interface Opts {
  readonly IP?: boolean;
  readonly secrets?: boolean;
  readonly custom?: Custom;
}

function policy(mask: boolean, o: Opts): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: o.secrets ?? false,
    maskPublicIps: mask,
    categories: {
      ...{ IP: o.IP ?? true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
    },
  };
}
const known = (custom: Custom): KnownEntities => ({
  hosts: ["srv01"],
  accounts: ["jdoe"],
  usernames: ["someuser"],
  internalDomains: [DOMAIN],
  custom,
});

function call(input: string, mask: boolean, o: Opts, custom: Custom) {
  const a = createAnonymizer(policy(mask, o), known(custom));
  const out = a.apply(input);
  return { out, back: a.restore(out), saved: a.discoveries() };
}
/** The fresh call, and a seeded call that gets the fresh call's discoveries back as custom values. */
function both(input: string, mask: boolean, o: Opts = {}) {
  const custom = o.custom ?? [];
  const fresh = call(input, mask, o, custom);
  const seeded = call(input, mask, o, [...custom, ...fresh.saved]);
  return [
    ["fresh", fresh],
    ["seeded", seeded],
  ] as const;
}
/** The text left in clear: every token (and its digit delimiter) removed. */
const visible = (out: string) => out.replace(/ANON_[A-Z]+_\d+\u00B7?/g, "#");

function expectHidden(input: string, bad: readonly (string | RegExp)[], o: Opts = {}) {
  for (const mask of [true, false])
    for (const [kind, r] of both(input, mask, o)) {
      const shown = visible(r.out);
      for (const b of bad)
        if (typeof b === "string") expect(shown, `${kind} mask=${mask}: ${r.out}`).not.toContain(b);
        else expect(shown, `${kind} mask=${mask}: ${r.out}`).not.toMatch(b);
      expect(r.back, `${kind} mask=${mask}`).toBe(input);
    }
}

describe("#3081 item 1 (fixed in #3088): a phone number before a glued international number", () => {
  it("keeps the North American number masked after an e-mail address and a public address", () => {
    const input = `x jdoe@${DOMAIN}${ip(8, 8, 8, 212)}-555-0123+972507654321 y`;
    expectHidden(input, ["555-0123"]);
  });
});

describe("#3081 item 2: a value glued after a padded encoded blob", () => {
  it("masks a SID glued after the padding, after a phone number", () => {
    expectHidden(`x 555-0123-enc ${BLOB}==${SID} y`, ["S-1-5-21"]);
  });

  it("masks a phone number glued after one padding character, after a phone and an address", () => {
    const input = `ref ${nanp("-", "955", "555", "0158")}.${ip(10, 7, 3, 48)}-enc ${BLOB}=${nanp("-", "498", "555", "0160")} y`;
    expectHidden(input, ["0160"]);
  });

  it("masks a dotted phone number glued after the padding, after an international number", () => {
    expectHidden(`x +97256041550-enc ${BLOB}=${nanp(".", "693", "555", "5556")} y`, ["5556"]);
  });

  it("masks an international number glued after the padding", () => {
    expectHidden(`-5556-enc ${BLOB}==+97256027573`, ["97256027573"]);
  });

  it("keeps the padding out of the token before a glued address (#3060)", () => {
    for (const mask of [true, false])
      for (const [, r] of both(`x -enc ${BLOB}==${ip(10, 0, 0, 5)} y`, mask)) {
        expect(r.out).toMatch(/-enc ANON_CMD_\d+==ANON_IP_\d+ y$/);
        expect(r.back).toBe(`x -enc ${BLOB}==${ip(10, 0, 0, 5)} y`);
      }
  });
});

describe("#3081 item 3: a phone number that runs into a glued card", () => {
  it("masks the number's first groups before a card glued to an address", () => {
    expectHidden(`x 212.155 ${CARD}${ip(10, 0, 0, 5)} y`, ["212.155"]);
  });

  it("masks the number's first groups in a longer glued run", () => {
    const input = `someuser${ip(10, 0, 0, 212)}-555-0123${ip(8, 8, 8, 8)}${ip(10, 0, 212, 155)} ${CARD}${ip(2, 0, 0, 1024)}`;
    expectHidden(input, ["212.155"]);
  });

  it("masks the number's first groups with the IP category off and an IPv6 range", () => {
    const input = `|-enc ${BLOB}== \n2001:db8::1fd00::2${ip(10, 0, 212, 155)} ${CARD}${ip(127, 0, 0, 1)}`;
    const custom: Custom = [{ value: "2001:db8::/32", category: "IP", match: "pattern" }];
    expectHidden(input, ["212.155"], { IP: false, custom });
  });

  it("leaves a card standing alone as before: the number in front is not read", () => {
    for (const mask of [true, false])
      for (const [, r] of both(`x 212.155 ${CARD} y`, mask))
        expect(r.out).toMatch(/^x 212\.155 ANON_CARD_\d+ y$/);
  });
});

describe("#3081 item 4: a custom value that crosses a glued pair wins over the split", () => {
  it("hides a custom value across two glued addresses", () => {
    const custom: Custom = [{ value: "8.8.810", category: "OTHER" }];
    expectHidden(`x ${ip(8, 8, 8, 810)}.0.0.5 y`, ["8.8.8"], { custom });
  });

  it("hides a custom host value across two glued addresses", () => {
    const custom: Custom = [{ value: ip(8, 8, 8, 810), category: "HOST" }];
    expectHidden(`x ${ip(8, 8, 8, 810)}.0.0.212 y`, ["8.8.8"], { custom });
  });

  it("hides a custom value that runs past a card + address pair into a phone number", () => {
    const input = ` ${ip(8, 8, 8, 8)}${ip(8, 8, 8, 212)}-555-0123|0::ffff:a00:5${ip(10, 0, 0, 212)}.555.0123, ${BARE_CARD}${ip(10, 0, 0, 212)} 555 0123fd00::1-555-0123`;
    const custom: Custom = [{ value: "0.212 555", category: "HOST" }];
    expectHidden(input, ["555 0123"], { custom });
  });

  it("hides a custom value that starts inside a card + address pair", () => {
    const input = `${ip(10, 0, 0, 5)}5@${DOMAIN}|${BARE_CARD}5.${ip(10, 0, 1)} jdoe.0.0.5`;
    const custom: Custom = [{ value: "1 jdoe.0", category: "OTHER" }];
    expectHidden(input, ["jdoe.0"], { custom });
  });

  it("still splits the pair when the custom value sits inside one part", () => {
    const custom: Custom = [{ value: ip(10, 0, 0, 5), category: "HOST" }];
    const input = `x ${CARD}${ip(10, 0, 0, 5)} y`;
    for (const mask of [true, false])
      for (const [kind, r] of both(input, mask, { custom })) {
        expect(r.out, `${kind} mask=${mask}`).toMatch(/^x ANON_CARD_\d+ANON_(?:IP|HOST)_\d+ y$/);
        expect(r.back, `${kind} mask=${mask}`).toBe(input);
      }
  });
});

describe("#3081 item 5: digits after a token inside a profile name", () => {
  it("masks the address's first number after a padded blob, IP off", () => {
    const input = `C:\\Users\\jdoe -enc ${BLOB}==${ip(192, 168, 1, 212)} 555-0123 z`;
    expectHidden(input, [/\d/], { IP: false });
  });

  it("masks an address's first number after a padded blob in a profile name, IP off", () => {
    const input = `|C:\\Users\\jdoe23456789, -enc ${BLOB}==${ip(10, 0, 0, 212)}-555-0123`;
    expectHidden(input, [/\d/], { IP: false });
  });

  it("masks a digit glued after the domain of an e-mail address in a profile name", () => {
    const input = `|C:\\Users\\jdoe${ip(10, 0, 0, 5)}, -enc ${BLOB}-555-0123, jdoe@${DOMAIN}5\n${DOMAIN}.168.1.5`;
    expectHidden(input, [/\d\n/]);
  });

  it("masks a digit glued after the domain of an e-mail address with secrets on", () => {
    const input = `C:\\Users\\jdoe0jdoe@${DOMAIN}1, ${DOMAIN}5 ${BARE_CARD}.168.1.5`;
    expectHidden(input, [/\d/], { secrets: true });
  });
});
