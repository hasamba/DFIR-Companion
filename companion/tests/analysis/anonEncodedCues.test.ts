import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy } from "../../src/analysis/anonymize.js";

// #3060: an encoded command after a JSON `\n` or glued to a number, an address glued after the
// blob's padding, a keyed value swallowing the registry command after it, and an e-mail domain with
// `_` or a number glued on (also with e-mail masking off). Values are synthetic and built at runtime.
const BLOB = ["SQBFAFgAIAAo", "AE4AZQB3AC0ATwBiAGoAZQBjAHQA"].join("");
const PW = ["Hunt", "er2", "Value77"].join("");
const IP = ["10", "0", "0", "5"].join(".");
const AT = "@";
const DOM = ["corp", "local"].join(".");
const NL = "\\n"; // a JSON-escaped newline: a backslash and an n

function policy(over: Partial<AnonPolicy["categories"]> = {}, maskPublicIps = true): AnonPolicy {
  const categories = { IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true };
  return {
    enabled: true,
    redactSecrets: true,
    maskPublicIps,
    categories: { ...categories, CMD: true, REG: true, CARD: true, PHONE: true, NATID: true, ...over },
  };
}
function run(text: string, over: Partial<AnonPolicy["categories"]> = {}, maskPublicIps = true) {
  const an = createAnonymizer(policy(over, maskPublicIps), {
    hosts: [],
    accounts: [],
    internalDomains: [DOM],
    usernames: ["jdoe"],
  });
  const out = an.apply(text);
  const held = an.pairs().map((p) => p.value);
  return { out, back: an.restore(out), held };
}

describe("an encoded command after a JSON newline or a number (#3060)", () => {
  for (const pm of [true, false]) {
    it(`gives the blob a CMD token (maskPublicIps=${pm})`, () => {
      for (const text of [
        `{"m":"ab${NL}-enc ${BLOB}"}`,
        `{"m":"ab${NL}FromBase64String('${BLOB}')"}`,
        `{"m":"x${NL}-EncodedCommand ${BLOB}"}`,
        `ran 1-enc ${BLOB} x`,
      ]) {
        const r = run(text, {}, pm);
        expect(r.out).toMatch(/ANON_CMD_\d/);
        expect(r.out).not.toContain(BLOB);
        expect(r.back).toBe(text);
      }
    });
  }

  it("still masks the word before the JSON newline as it did", () => {
    const r = run(`{"m":"ab${NL}-enc ${BLOB}"}`);
    expect(r.out).not.toMatch(/\bab\\n/);
  });

  it("keeps real accounts that start with n, t or r masked", () => {
    for (const user of ["nancy", "tsmith", "rjones"]) {
      const r = run(`logon CORP\\${user} ok`);
      expect(r.out).not.toContain(user);
      expect(r.back).toBe(`logon CORP\\${user} ok`);
    }
  });

  it("does not read a short cue inside a word", () => {
    for (const cue of ["e", "ec"]) expect(run(`ran x-${cue} ${BLOB} y`).out).not.toMatch(/ANON_CMD_\d/);
  });
});

describe("an address glued after an encoded blob (#3060)", () => {
  for (const pm of [true, false]) {
    it(`masks the address (maskPublicIps=${pm})`, () => {
      for (const text of [
        `ran -enc ${BLOB}==${IP} x`,
        `ran 1-enc ${BLOB}=${IP} x`,
        `-enc ${BLOB}==${IP}23456789|x`,
      ]) {
        const r = run(text, {}, pm);
        expect(r.out).not.toContain(BLOB);
        expect(r.out).not.toContain(IP);
        expect(r.back).toBe(text);
      }
    });
  }

  it("keeps a number after the padding readable as itself", () => {
    const text = `-enc ${BLOB}==5 x`;
    const r = run(text);
    expect(r.out).toMatch(/ANON_CMD_1(?:==|\u00B7)5 x/);
    expect(r.back).toBe(text);
  });
});

describe("a keyed value before a registry command (#3060)", () => {
  it("hides the value the command writes one way", () => {
    for (const text of [
      `x password=v|sp HKLM:\\x DefaultPassword '${PW}'`,
      `password=v|Set-ItemProperty HKLM:\\x -Name DefaultPassword -Value '${PW}'`,
    ]) {
      const r = run(text);
      expect(r.out).not.toContain(PW);
      expect(r.held.some((v) => v.includes(PW))).toBe(false);
    }
  });

  it("hides a blob after a registry value when a later key is redacted", () => {
    const text = `sp HKLM:\\x DefaultPassword "C:\\Users\\jdoe FromBase64String(""${BLOB}"")": password= Set-ItemProperty HKLM:\\x -Name DefaultPassword -Value 'v'`;
    expect(run(text).out).not.toContain(BLOB);
  });
});

describe("an e-mail domain with text glued after its TLD (#3060)", () => {
  it("masks the domain with an underscore glued on", () => {
    for (const text of [
      `mail jdoe${AT}${DOM}_x ok`,
      `mail zed${AT}${DOM}_x ok`,
      `mail bob${AT}example.com_x ok`,
    ]) {
      const r = run(text);
      expect(r.out).not.toContain(DOM);
      expect(r.out).not.toContain("example.com");
      expect(r.back).toBe(text);
    }
  });

  it("masks a glued internal address as an account with e-mail masking off", () => {
    for (const text of [`mail jdoe${AT}${DOM}0|x`, `mail jdoe${AT}${DOM}_x`]) {
      const r = run(text, { EMAIL: false });
      expect(r.out).not.toContain(DOM);
      expect(r.back).toBe(text);
    }
  });

  it("leaves an external address alone with e-mail masking off", () => {
    const text = `mail bob${AT}example.com0 x`;
    expect(run(text, { EMAIL: false }).out).toContain("example.com");
  });
});

describe("a suppressed encoded blob (#3060)", () => {
  for (const pm of [true, false]) {
    it(`shows only the blob; an address glued after it keeps its token (maskPublicIps=${pm})`, () => {
      for (const text of [`x -enc ${BLOB}==${IP} y`, `x -enc ${BLOB}=${IP} y`, `x 1-enc ${BLOB}==${IP} y`]) {
        const an = createAnonymizer(policy({}, pm), {
          hosts: [],
          accounts: [],
          internalDomains: [DOM],
          suppressed: [BLOB],
        });
        const out = an.apply(text);
        expect(out).toContain(BLOB);
        expect(out).not.toContain(IP);
        expect(an.restore(out)).toBe(text);
      }
    });
  }
});

describe("a second registry write later on the same line (#3060)", () => {
  it("is read after the first one", () => {
    const pw3 = ["Zq9", "pw", "Q44"].join("");
    const text = `sp HKLM:\\x DefaultPassword '${PW}' {"CommandLine":"powershell sp HKLM:\\\\x DefaultPassword ${pw3}"}`;
    const r = run(text);
    expect(r.out).not.toContain(PW);
    expect(r.out).not.toContain(pw3);
    expect(r.held.some((v) => v.includes(pw3))).toBe(false);
  });
});

// #3095: a long cue (-enc, -EncodedCommand) glued after a letter: after a glued address, a public domain
// or a plain word. The short -e/-ec keep the word boundary. Blobs are synthetic and built at runtime.
const b64 = (t: string) => Buffer.from(t, "utf16le").toString("base64").replace(/=+$/, "");
const B1 = b64("Write-Output synthetic-test-payload");
const B2 = b64("Get-Date -Format o; echo marker");
const IDOM = ["internal", "example"].join(".");

function runLetter(text: string, maskPublicIps: boolean, seeded: boolean) {
  const known = { hosts: [], accounts: [], usernames: ["jdoe"], internalDomains: [IDOM] };
  const first = createAnonymizer(policy({}, maskPublicIps), known);
  const fresh = first.apply(text);
  if (!seeded) return { out: fresh, back: first.restore(fresh) };
  const an = createAnonymizer(policy({}, maskPublicIps), { ...known, custom: first.discoveries() });
  const out = an.apply(text);
  return { out, back: an.restore(out) };
}

describe("a long encoded-command cue glued after a letter (#3095)", () => {
  const masked = [
    `-enc ${B1}5${AT}${IDOM}-enc ${B2}==`,
    `x -enc ${B1}5${AT}${IDOM}-enc ${B2} y`,
    `x ${IDOM}-enc ${B2}== y`,
    `x -enc ${B1}5${AT}evil.test-enc ${B2}== y`,
    `x abc-enc ${B2}== y`,
    `x abc-EncodedCommand ${B2} y`,
    `x aBc-ENC ${B2}= y`,
  ];
  const working = [`x jdoe${AT}${IDOM} -enc ${B2}== y`, `x ${IP}-enc ${B2}== y`, `x -enc ${B2} y`];
  for (const pm of [true, false])
    for (const seeded of [false, true]) {
      const tag = `maskPublicIps=${pm}, ${seeded ? "seeded" : "fresh"}`;
      it(`gives the blob a CMD token (${tag})`, () => {
        for (const text of [...masked, ...working]) {
          const r = runLetter(text, pm, seeded);
          expect(r.out).not.toContain(B2.slice(0, 16));
          expect(r.out).toMatch(/ANON_CMD_\d/);
          expect(r.back).toBe(text);
        }
      });

      it(`gives each encoded command its own token (${tag})`, () => {
        const text = masked[0];
        const r = runLetter(text, pm, seeded);
        // The first blob, `5@` glued on, reads as the address's local part; the second is a CMD token.
        const after = [...r.out.matchAll(/-enc (ANON_[A-Z]+_\d+)/g)].map((m) => m[1]);
        expect(after).toHaveLength(2);
        expect(after[1]).toMatch(/^ANON_CMD_\d+$/);
        expect(after[0]).not.toBe(after[1]);
        expect(r.out).not.toContain(B1.slice(0, 16));
        expect(r.back).toBe(text);
      });

      it(`leaves a short cue after a word unread (${tag})`, () => {
        for (const text of [`x abc-e ${B2} y`, `x abc-ec ${B2} y`, `x abc-EC ${B2} y`]) {
          const r = runLetter(text, pm, seeded);
          expect(r.out).not.toMatch(/ANON_CMD_\d/);
          expect(r.back).toBe(text);
        }
      });
    }
});

// #4182: an importer clips a long description, and the clip takes the closing quote with it. The block
// was then never read as one and went out in clear, also in a row that is not shortened for the AI.
describe("a FromBase64String block whose closing quote was cut off (#4182)", () => {
  for (const quote of ["'", '"', "''", '""', '\\"']) {
    it(`masks the block after ${quote}`, () => {
      for (const after of ["", " ", " … and more", "\nnext row", "=", "\\"]) {
        const text = `x [Convert]::FromBase64String(${quote}${BLOB}${after}`;
        const r = run(text);
        expect(r.out).not.toContain(BLOB.slice(0, 9));
        expect(r.out).toContain("FromBase64String(");
        expect(r.back).toBe(text);
        expect(run(r.out).out).toBe(r.out); // masking twice changes nothing more
      }
    });
  }

  it("leaves a value under 16 characters", () => {
    const text = `x FromBase64String('${BLOB.slice(0, 15)}`;
    expect(run(text).out).toBe(text);
  });

  it("reads a closed block as before", () => {
    const text = `x FromBase64String('${BLOB}') y`;
    expect(run(text).out).toBe("x FromBase64String('ANON_CMD_1') y");
  });

  it("keeps a closed block the analyst suppressed readable whole", () => {
    const an = createAnonymizer(policy(), {
      hosts: [],
      accounts: [],
      internalDomains: [DOM],
      suppressed: [BLOB],
    });
    const text = `x FromBase64String('${BLOB}') y`;
    expect(an.apply(text)).toBe(text);
  });
});
