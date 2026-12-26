import { describe, it, expect } from "vitest";
import sharp from "sharp";
import { ocrRedactImage, type OcrWord } from "../../src/analysis/ocrRedact.js";
import type { AnonPolicy, KnownEntities } from "../../src/analysis/anonymize.js";
import { SECRET_PLACEHOLDER } from "../../src/analysis/anonSecrets.js";

// #4285: words of one line, and lines of one key block, are judged together. Every value is invented
// and built at run time. The screen is a monospace grid: 10px per character, 16px words, 28px rows.
const CW = 10;
const ROW = 28;
const HEIGHT = 16;

function screen(rows: string[], confidence = 90): OcrWord[] {
  return rows.flatMap((row, line) =>
    Array.from(row.matchAll(/\S+/g), (m) => ({
      text: m[0],
      line,
      confidence,
      bbox: { x: 10 + m.index * CW, y: 10 + line * ROW, w: m[0].length * CW - 2, h: HEIGHT },
    })),
  );
}

const CATEGORIES = {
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
};
const POLICY: AnonPolicy = {
  enabled: true,
  categories: CATEGORIES,
  redactSecrets: true,
  maskPublicIps: true,
};
const NOBODY: KnownEntities = { hosts: [], accounts: [], internalDomains: [] };

/** The texts of the words that are black on the sent copy. */
async function painted(words: OcrWord[], policy = POLICY, known = NOBODY, margin = 10): Promise<string[]> {
  const width = Math.max(...words.map((w) => w.bbox.x + w.bbox.w)) + margin;
  const height = Math.max(...words.map((w) => w.bbox.y + w.bbox.h)) + 10;
  const image = await sharp({ create: { width, height, channels: 3, background: "#fff" } })
    .png()
    .toBuffer();
  const result = await ocrRedactImage(image, policy, known, { recognize: async () => words });
  const { data, info } = await sharp(result.buffer).raw().toBuffer({ resolveWithObject: true });
  const black = (x: number, y: number) => data[(y * info.width + x) * info.channels] === 0;
  return words
    .filter((w) => black(w.bbox.x + Math.floor(w.bbox.w / 2), w.bbox.y + Math.floor(w.bbox.h / 2)))
    .map((w) => w.text);
}

const dashes = "-".repeat(5);
const marker = (edge: string, kind: string) => `${dashes}${edge} ${kind}${dashes}`;
const RSA = `RSA ${"PRIVATE"} KEY`;
const SSH = `OPENSSH ${"PRIVATE"} KEY`;
const BODY1 = "Ab1c/Ef3+".repeat(7);
const BODY2 = "Gh5iJk7Lm".repeat(7);
const BODY3 = "Np9qRs2Tu".repeat(3) + "Xw==";
const SPLIT = `${"Vx4yZa6Bc".repeat(3)}] ${"De8fGh0Jk".repeat(3)}`; // OCR injects a stray character
const PW = "pass" + "word";
const VALUE = "Zq7" + "mVk2" + "pLx9";
const TOKEN = "Ab1cd".repeat(5);
const TAIL = "Ef2gh".repeat(5);
const BEARER = "Bear" + "er";

describe("private key blocks", () => {
  for (const kind of [RSA, SSH]) {
    it(`paints every line of a ${kind} block, whatever the confidence`, async () => {
      const words = screen(
        ["PS C:\\> type id_file", marker("BEGIN", kind), BODY1, SPLIT, marker("END", kind), "PS C:\\> dir"],
        10,
      );
      const got = await painted(words);
      const block = words.filter((w) => w.line! >= 1 && w.line! <= 4).map((w) => w.text);
      expect(got).toEqual(block);
    });
  }

  it("paints the key lines when the END line is off screen, and stops at the next prompt", async () => {
    const words = screen([marker("BEGIN", RSA), BODY1, BODY2, "PS C:\\Users> whoami /all"], 10);
    const got = await painted(words);
    expect(got).toEqual(words.filter((w) => w.line! <= 2).map((w) => w.text));
  });

  it("paints the key lines above an END line when BEGIN is scrolled off", async () => {
    const words = screen(["$ cat id_file", BODY1, BODY2, BODY3, marker("END", RSA)], 10);
    const got = await painted(words);
    expect(got).toEqual(words.filter((w) => w.line! >= 1).map((w) => w.text));
  });

  const SHORT = "q83vEjRWeJ"; // the last line of a key can be any length, with no padding

  it("paints a short last key line above an END line when BEGIN is scrolled off", async () => {
    const words = screen(["$ cat id_file", BODY1, BODY2, SHORT, marker("END", RSA)], 10);
    const got = await painted(words);
    expect(got).toEqual(words.filter((w) => w.line! >= 1).map((w) => w.text));
  });

  it("paints a short last key line when the END line is misread", async () => {
    const words = screen([marker("BEGIN", RSA), BODY1, SHORT, "##### ### ### #######", "PS C:\\> dir"], 10);
    const got = await painted(words);
    expect(got).toEqual(words.filter((w) => w.line! <= 2).map((w) => w.text));
  });

  it("finds a marker line with misread dashes and letters, and a header line", async () => {
    const rows = [
      `—-—BEG1N RSA PR1VATE KEY--`,
      "Proc-Type: 4,ENCRYPTED",
      "DEK-Info: AES-128-CBC,0A1B2C",
      BODY1,
    ];
    const words = screen(rows, 30);
    expect(await painted(words)).toEqual(words.map((w) => w.text));
  });

  it("paints only the key when a certificate stands above it", async () => {
    const rows = [
      marker("BEGIN", "CERTIFICATE"),
      BODY1,
      marker("END", "CERTIFICATE"),
      marker("BEGIN", RSA),
      BODY2,
      marker("END", RSA),
    ];
    const words = screen(rows);
    expect(await painted(words)).toEqual(words.filter((w) => w.line! >= 3).map((w) => w.text));
  });

  it("leaves a certificate, a public key block and a public key line visible", async () => {
    const rows = [
      marker("BEGIN", "CERTIFICATE"),
      BODY1,
      marker("END", "CERTIFICATE"),
      marker("BEGIN", "PUBLIC KEY"),
      BODY2,
      marker("END", "PUBLIC KEY"),
      `ssh-rsa AAAA${BODY1} lab`,
    ];
    expect(await painted(screen(rows))).toEqual([]);
  });

  it("does not paint the other window beside a key block", async () => {
    const left = (s: string) => s.padEnd(80, " ");
    const words = screen([
      `${left(marker("BEGIN", RSA))}Process list`,
      `${left(BODY1)}lsass.exe running`,
      `${left(marker("END", RSA))}svchost.exe running`,
    ]);
    const got = await painted(words);
    expect(got).not.toContain("lsass.exe");
    expect(got).not.toContain("Process");
    expect(got).toContain(BODY1);
  });
});

describe("a secret known by the words around it", () => {
  const cases: [string, string][] = [
    [`C:\\> tool.exe --${PW} ${VALUE}`, VALUE],
    [`$ sshpass -p ${VALUE} ssh root@srv`, VALUE],
    [`${PW}: ${VALUE}`, VALUE],
    [`${PW[0].toUpperCase()}${PW.slice(1)}          : ${VALUE}`, VALUE],
    [`${PW}:            ${VALUE}`, VALUE],
    [`Authorization: ${BEARER} ${TOKEN}`, TOKEN],
  ];
  for (const [row, secret] of cases) {
    it(`paints the value in "${row.slice(0, 22)}..."`, async () => {
      const got = await painted(screen([row], 25));
      expect(got).toContain(secret);
      expect(got).not.toContain("tool.exe");
    });
  }

  it("paints the tail of a token that wraps at the right edge", async () => {
    const got = await painted(
      screen([`curl -s -H "Authorization: ${BEARER} ${TOKEN}`, `${TAIL}" x.test`], 25),
    );
    expect(got).toContain(TOKEN);
    expect(got.join()).toContain(TAIL);
    expect(got).not.toContain("x.test");
  });

  for (const end of [`Authorization: ${BEARER} ${TOKEN}`, `C:\\> tool.exe --host db1 --${PW} ${VALUE}`]) {
    it(`does not read the next line into "${end.slice(0, 18)}..." that stops short of the edge`, async () => {
      const got = await painted(screen([end, "Owner of this host"]), POLICY, NOBODY, 400);
      expect(got).not.toContain("Owner");
    });
  }

  it("paints a value that wraps away from its option", async () => {
    const got = await painted(screen([`C:\\> tool.exe --host db1 --${PW}`, `${VALUE} --verbose`]));
    expect(got).toContain(VALUE);
    expect(got).not.toContain("--verbose");
  });

  it("keeps the recorded word text of a painted secret out of the result", async () => {
    const words = screen([`${PW}: ${VALUE}`]);
    const image = await sharp({ create: { width: 400, height: 60, channels: 3, background: "#fff" } })
      .png()
      .toBuffer();
    const result = await ocrRedactImage(image, POLICY, NOBODY, { recognize: async () => words });
    expect(result.redactions.map((w) => w.text)).toEqual([SECRET_PLACEHOLDER]);
    expect(result.discovered).toEqual([]);
  });

  it("does not list a secret found in one word either", async () => {
    const words = screen([`${PW}=${VALUE}`]);
    const image = await sharp({ create: { width: 400, height: 60, channels: 3, background: "#fff" } })
      .png()
      .toBuffer();
    const result = await ocrRedactImage(image, POLICY, NOBODY, { recognize: async () => words });
    expect(result.redactions.map((w) => w.text)).toEqual([SECRET_PLACEHOLDER]);
  });

  it("paints nothing for these when secret redaction is off", async () => {
    const words = screen([marker("BEGIN", RSA), BODY1, marker("END", RSA), `${PW}: ${VALUE}`]);
    expect(await painted(words, { ...POLICY, redactSecrets: false })).toEqual([]);
  });
});

describe("what stays visible", () => {
  const rows: [string, string[]][] = [
    ["a hash", [`SHA256 : ${"ab12".repeat(16)}`]],
    ["a file listing", ["-rw------- 1 root root 2602 Jan 10 12:00 id_rsa"]],
    [
      "an encoded command",
      [`powershell -nop -enc ${Buffer.from("Get-ChildItem C:\\Temp", "utf16le").toString("base64")}`],
    ],
    [
      "a wrapped encoded command",
      [`powershell -nop -w hidden -enc ${BODY1.slice(0, 30)}`, `${BODY2.slice(0, 20)}`],
    ],
    ["port options", ["ssh -p 2222 host1", "nmap -p 445 srv01", "Key Length: 128"]],
    ["account fields", [`${PW} last set 1/10/2026`, `${PW} required      Yes`, `Enter ${PW} for key:`]],
    ["a table header", [`Username      ${PW}      Host`, `guest         -             srv01`]],
    ["two windows", [`tool --${PW}            svchost.exe`, "notes                 lsass.exe"]],
    ["a bare label above a table", [`${PW}:`, "User      Role"]],
  ];
  for (const [name, lines] of rows) {
    it(`leaves ${name} alone`, async () => {
      expect(await painted(screen(lines))).toEqual([]);
    });
  }
});

describe("known names and custom values of several words", () => {
  const known: KnownEntities = {
    ...NOBODY,
    accounts: ["CORP Admin", "LAB\\Jane Roe"],
    custom: [{ value: "Blue Heron", category: "OTHER" }],
  };

  it("paints them when OCR splits them into words", async () => {
    const got = await painted(
      screen(["Owner CORP Admin and LAB\\Jane Roe on Blue Heron today"], 20),
      POLICY,
      known,
    );
    expect(got).toEqual(["CORP", "Admin", "LAB\\Jane", "Roe", "Blue", "Heron"]);
  });

  it("does not join them across two windows", async () => {
    expect(await painted(screen(["sky Blue            Heron nest"]), POLICY, known)).toEqual([]);
  });

  it("follows the USER setting for accounts, and keeps custom values", async () => {
    const policy = { ...POLICY, categories: { ...CATEGORIES, USER: false } };
    const got = await painted(screen(["CORP Admin opened Blue Heron"]), policy, known);
    expect(got).toEqual(["Blue", "Heron"]);
  });

  it("paints nothing when anonymisation is off", async () => {
    const words = screen(["CORP Admin Blue Heron"]);
    expect(await painted(words, { ...POLICY, enabled: false }, known)).toEqual([]);
  });
});
