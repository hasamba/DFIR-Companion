import { describe, expect, it } from "vitest";
import {
  cutKeepingMasks,
  cutMiddle,
  cutStart,
  keyBeginAbove,
  maskForCut,
} from "../../src/analysis/cutMasked.js";
import { headAndTail, plainHeadAndTail } from "../../src/analysis/ai/promptDescription.js";
import {
  BLOB,
  FORMS,
  KEY_HEADERS,
  leak,
  masked,
  PASSWORD,
  pemKey,
  puttyKey,
  words,
} from "./cutMaskingFixtures.js";

// #4182: masking runs on the finished prompt and knows a value by the text around it. A cut that parts
// the two sent the rest of the value to the AI in clear.

const MAX = 240;

describe("a cut never leaves part of a masked value (#4182)", () => {
  for (const [name, text, value] of FORMS) {
    it(`start and end kept: ${name}`, () => {
      for (let before = 0; before <= 230; before += 3) {
        for (const after of [0, 1, 7, 20, 33, 39, 41, 60, 150]) {
          const row = `${words(before)} ${text} ${words(after)}`;
          const out = headAndTail(row, MAX);
          expect(out.length).toBeLessThanOrEqual(MAX);
          expect(leak(masked(out), value), `before ${before} after ${after}`).toBe("");
        }
      }
    });

    it(`only the start kept: ${name}`, () => {
      for (let before = 0; before <= 260; before++) {
        const out = cutStart(`${words(before)} ${text} ${words(80)}`, MAX);
        expect(out.length).toBeLessThanOrEqual(MAX);
        expect(leak(masked(out), value), `before ${before}`).toBe("");
      }
    });
  }

  it("the plain cut does leak, so the sweep tests something", () => {
    const row = `${words(300)} --password=${PASSWORD} ${words(20)}`;
    expect(leak(masked(plainHeadAndTail(row, MAX)), PASSWORD)).not.toBe("");
  });
});

describe("a cut that drops the name of a database client hides the password (#4243)", () => {
  // The option in front of the password says nothing without the client's name.
  const command = `mysqldump -h db.example.com ${"--ignore-table=shop.log ".repeat(30)}-uroot`;

  it("start and end kept", () => {
    for (let after = 0; after <= 100; after++) {
      const row = `${words(200)} ${command} -p${PASSWORD} ${words(after)}`;
      expect(leak(masked(headAndTail(row, MAX)), PASSWORD), `after ${after}`).toBe("");
    }
  });

  it("only the middle kept", () => {
    const row = `${command} -p${PASSWORD} shop ${words(400)}`;
    const place = row.indexOf(PASSWORD);
    for (let at = place - 80; at <= place + 80; at += 2) {
      expect(leak(masked(cutMiddle(row, at, 120).text), PASSWORD), `at ${at}`).toBe("");
    }
  });

  it("the start kept, cut inside the password", () => {
    for (let before = 150; before <= 240; before++) {
      const out = cutStart(`${words(before)} mysql -uroot -p${PASSWORD} ${words(80)}`, MAX);
      expect(leak(masked(out), PASSWORD, 3), `before ${before}`).toBe("");
    }
  });
});

describe("a cut inside a command or statement with a password (#4256, #4265)", () => {
  it.each([
    ["net user", `net user svcweb ${PASSWORD} /add`],
    ["IDENTIFIED BY", `CREATE USER svcweb IDENTIFIED BY '${PASSWORD}'`],
    ["net use", `net use \\\\srv01\\c$ ${PASSWORD} /user:svcweb`],
    // The mark stands behind the password.
    ["chpasswd", `echo svcweb:${PASSWORD} | chpasswd`],
  ])("%s, at every cut position", (_name, text) => {
    for (let before = 0; before <= 260; before++) {
      const row = `${words(before)}; ${text} ; ${words(120)}`;
      for (const out of [headAndTail(row, MAX), cutStart(row, MAX), cutMiddle(row, before + 20, 60).text])
        expect(leak(masked(out), PASSWORD, 4), `before ${before}`).toBe("");
    }
  });
});

describe("a cut that parts nothing is left as it was (#4182)", () => {
  it("a text that fits is returned as it is, secret included", () => {
    const text = `tool --password=${PASSWORD}`;
    expect(headAndTail(text, MAX)).toBe(text);
    expect(cutStart(text, MAX)).toBe(text);
  });

  it("a text with no secret gets the plain cut", () => {
    const text = `${words(400)} done`;
    expect(headAndTail(text, MAX)).toBe(plainHeadAndTail(text, MAX));
    expect(cutStart(text, MAX)).toBe(text.slice(0, MAX));
  });

  it("a short block whole in the start keeps its own reversible token", () => {
    const text = `powershell -enc ${BLOB.slice(0, 40)} ${words(400)}`;
    expect(headAndTail(text, MAX)).toBe(plainHeadAndTail(text, MAX));
    expect(masked(headAndTail(text, MAX))).toContain("ANON_CMD_1");
  });

  it("a text that holds the shortening mark itself is judged by its own pieces", () => {
    const text = `a … --password=${PASSWORD} … ${words(300)} … end`;
    expect(headAndTail(text, MAX)).toBe(plainHeadAndTail(text, MAX));
    const parted = `a … b ${words(300)} --password=${PASSWORD} … ${words(20)}`;
    expect(leak(headAndTail(parted, MAX), PASSWORD)).toBe("");
  });
});

describe("cutMasked helpers (#4182)", () => {
  it("maskForCut replaces a secret and a block one way", () => {
    expect(maskForCut(`x -enc ${BLOB} password=${PASSWORD}`)).toBe(
      "x -enc [ENCODED_BLOCK] password=[REDACTED_SECRET]",
    );
  });

  it("cutStart adds its mark only to a text it cut", () => {
    expect(cutStart("abcdef", 4, "…", 3)).toBe("abc…");
    expect(cutStart("abcd", 4, "…", 3)).toBe("abcd");
  });

  it("cutKeepingMasks cuts the masked text when the plain cut parts a value", () => {
    const cut = (t: string) => ({ text: t.slice(-12), head: "", tail: t.slice(-12) });
    expect(cutKeepingMasks(`password=${PASSWORD}`, cut)).toBe("[REDACTED_SECRET]".slice(-12));
  });
});

describe("keyBeginAbove (#4222)", () => {
  const row = (lines: readonly string[], n: number): [number, number] => {
    const start = lines.slice(0, n).join("\n").length + (n > 0 ? 1 : 0);
    return [start, start + lines[n].length];
  };
  const above = (lines: readonly string[], n: number): number =>
    keyBeginAbove(lines.join("\n"), ...row(lines, n));

  it.each(Object.entries(KEY_HEADERS))(
    "finds the BEGIN line of a %s over its header lines",
    (what, headers) => {
      const lines = ["log start", ...pemKey(what, 5, headers)];
      for (let n = headers.length + 2; n < lines.length - 1; n++) expect(above(lines, n)).toBe(10);
    },
  );

  it("is -1 for a row that is no key text, and below any other row", () => {
    const key = pemKey("RSA PRIVATE KEY", 5);
    expect(above(key, 0)).toBe(-1);
    expect(above(key, 6)).toBe(-1);
    expect(above([...key, key[1]], 7)).toBe(-1);
    expect(above([...key.slice(0, 3), "Error: cut", key[3]], 4)).toBe(-1);
    expect(above(key.slice(1), 2)).toBe(-1);
  });

  it("finds the row in front of the private rows of a PuTTY key, and not for its public rows (#4236)", () => {
    const { lines, publicRows, privateRows } = puttyKey();
    const begin = lines.join("\n").indexOf("Private-Lines");
    for (const r of privateRows.slice(0, -1)) expect(above(lines, lines.indexOf(r))).toBe(begin);
    for (const r of publicRows) expect(above(lines, lines.indexOf(r))).toBe(-1);
    expect(above(lines, lines.length - 1)).toBe(-1);
  });

  it("looks back a limited way", () => {
    const key = pemKey("RSA PRIVATE KEY", 400);
    expect(above(key, 100)).toBe(0);
    expect(above(key, 399)).toBe(-1);
  });
});

describe("a cut inside a password in a list of arguments (#4261)", () => {
  it.each([
    ["JSON list", `["mysqldump","-uroot","-p${PASSWORD}","shop"]`],
    ["repeated key", `process.args=mysqldump - process.args=-uroot - process.args=-p${PASSWORD}`],
    ["comma list", `mysqldump,-uroot,-p${PASSWORD},shop`],
    ["audit line", `a0="mysqldump" a1="-uroot" a2="-p${PASSWORD}" a3="shop"`],
    ["YAML list", `\ncommand:\n- mysqldump\n- -uroot\n- -p${PASSWORD}\n- shop\n`],
    ["sysdig field", `exe=mysqldump args=-uroot.-p${PASSWORD}.shop. tid=41`],
  ])("%s, at every cut position", (_name, text) => {
    for (let before = 0; before <= 260; before++) {
      const row = `${words(before)} ${text} ${words(120)}`;
      for (const out of [headAndTail(row, MAX), cutStart(row, MAX), cutMiddle(row, before + 20, 60).text])
        expect(leak(masked(out), PASSWORD, 4), `before ${before}`).toBe("");
    }
  });
});
