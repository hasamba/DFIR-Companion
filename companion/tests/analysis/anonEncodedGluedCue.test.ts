import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type CustomEntity } from "../../src/analysis/anonymize.js";

// #3110: a second encoded command glued straight onto the first blob (`-enc <B1>-enc <B2>`) went out
// in clear: the first token read `<B1>-enc` and `<B2>` was never read. With secret redaction on, a
// secret glued before a long cue (`zz<key>abc-EncodedCommand <B2>`, `password=hunter2abc-enc <B2>`)
// swallowed the cue, and the blob went out in clear too. Every value is synthetic and built at runtime.
const b64 = (t: string) => Buffer.from(t, "utf16le").toString("base64");
const B1 = b64("Write-Output synthetic-first-payload").replace(/=+$/, "");
const B2 = b64("Get-Date -Format o; echo marker").replace(/=+$/, "");
const B3 = b64("Write-Host third-sample").replace(/=+$/, "");
const SHORT = "Zm9vYmFy"; // 8 characters: too short to be a blob
const KEY = ["AK", "IA"].join("") + "QZ7X".repeat(4);
const GH = ["gh", "p_"].join("") + "aB3dE5fG7hJ9".repeat(3);
const DOM = ["internal", "example"].join(".");
const PW = ["hun", "ter2"].join("");

function policy(redactSecrets: boolean, maskPublicIps: boolean): AnonPolicy {
  const categories = { IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true };
  return {
    enabled: true,
    redactSecrets,
    maskPublicIps,
    categories: { ...categories, CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
  };
}
function once(text: string, p: AnonPolicy, custom: CustomEntity[] = []) {
  const an = createAnonymizer(p, { hosts: [], accounts: [], usernames: [], internalDomains: [DOM], custom });
  const out = an.apply(text);
  return { out, back: an.restore(out), saved: an.discoveries() };
}
/** The fresh call, then a call seeded with the fresh call's discoveries. */
function both(text: string, secrets: boolean, mask: boolean) {
  const p = policy(secrets, mask);
  const fresh = once(text, p);
  return [fresh, once(text, p, fresh.saved)];
}
const cmdTokens = (out: string) => new Set(out.match(/ANON_CMD_\d+/g) ?? []).size;
const shows = (out: string, blob: string) => out.includes(blob.slice(0, 16)) || out.includes(blob.slice(-16));

const CONFIGS = [true, false].flatMap((secrets) => [true, false].map((mask) => ({ secrets, mask })));

describe("a second encoded command glued onto the first blob (#3110)", () => {
  const shapes: [string, string[], number][] = [
    [`-enc ${B1}-enc ${B2}==`, [B1, B2], 2],
    [`x -enc ${B1}-enc ${B2}== y`, [B1, B2], 2],
    [`x -enc ${B1}-enc ${B2} y`, [B1, B2], 2],
    [`x -EncodedCommand ${B1}-EncodedCommand ${B2} y`, [B1, B2], 2],
    [`x -e ${B1}-enc ${B2} y`, [B1, B2], 2],
    [`x -enc ${B1}-enc ${B2}-enc ${B3} y`, [B1, B2, B3], 3],
  ];
  for (const { secrets, mask } of CONFIGS) {
    it(`gives each command its own token (secrets=${secrets}, maskPublicIps=${mask})`, () => {
      for (const [text, blobs, n] of shapes) {
        for (const r of both(text, secrets, mask)) {
          for (const blob of blobs) expect(shows(r.out, blob), `${text} -> ${r.out}`).toBe(false);
          expect(cmdTokens(r.out), r.out).toBe(n);
          expect(r.back).toBe(text);
        }
      }
    });
  }
});

describe("a secret glued before a long cue never swallows it (#3110)", () => {
  const glued = [`x zz${KEY}abc-EncodedCommand ${B2} y`, `x jdoe${GH}@${DOM}-enc ${B2}== y`];
  const bare = [`password=${PW}abc-enc ${B2} y`, `password=${PW}|abc-enc ${B2} y`];
  for (const mask of [true, false]) {
    it(`keeps the blob out of the secret (maskPublicIps=${mask})`, () => {
      for (const text of [...glued, ...bare]) {
        for (const r of both(text, true, mask)) {
          expect(shows(r.out, B2), `${text} -> ${r.out}`).toBe(false);
          expect(r.out).toMatch(/-(?:enc|EncodedCommand) ANON_CMD_\d+/);
          expect(r.out).toContain("[REDACTED_SECRET]");
          expect(r.out).not.toContain(PW);
        }
      }
    });
  }
});

describe("guards (#3110)", () => {
  for (const { secrets, mask } of CONFIGS) {
    it(`keeps two spaced commands as two tokens (secrets=${secrets}, maskPublicIps=${mask})`, () => {
      const text = `x -enc ${B1} -enc ${B2} y`;
      for (const r of both(text, secrets, mask)) {
        expect(shows(r.out, B1) || shows(r.out, B2)).toBe(false);
        expect(cmdTokens(r.out)).toBe(2);
        expect(r.back).toBe(text);
      }
    });

    it(`reads a short text after a glued cue as part of the first blob (secrets=${secrets}, maskPublicIps=${mask})`, () => {
      const text = `x -enc ${B1}-enc ${SHORT} y`;
      for (const r of both(text, secrets, mask)) {
        expect(r.out).toBe(`x -enc ANON_CMD_1 ${SHORT} y`);
        expect(r.back).toBe(text);
      }
    });
  }

  for (const mask of [true, false]) {
    it(`masks a password before a spaced cue as before (maskPublicIps=${mask})`, () => {
      const text = `password=${PW} -enc ${B2} y`;
      for (const r of both(text, true, mask)) {
        expect(r.out).toBe("password=[REDACTED_SECRET] -enc ANON_CMD_1 y");
      }
    });
  }

  // A short `-e`/`-ec` cue keeps the word boundary #3095 set on purpose: `<word>-e <long token>` is a
  // plausible hyphenated word. So a short cue glued onto a blob is still read into the first blob,
  // and the second blob stays visible. This pins that design; changing it is a #3095 decision.
  it("leaves a short cue glued onto a blob as designed (#3095)", () => {
    const text = `x -enc ${B1}-e ${B2} y`;
    for (const r of both(text, false, true)) {
      expect(r.out).toBe(`x -enc ANON_CMD_1 ${B2} y`);
      expect(r.back).toBe(text);
    }
  });
});
