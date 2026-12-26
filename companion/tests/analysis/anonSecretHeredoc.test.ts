import { describe, expect, it } from "vitest";
import { redactSecretText } from "../../src/analysis/anonSecrets.js";
import { heredocFollower, heredocInput } from "../../src/analysis/anonSecretHeredoc.js";
import { boundedDescription } from "../../src/analysis/aggKey.js";
import { parseShellHistoryFile } from "../../src/analysis/bashHistoryImport.js";
import { expectLinearScan } from "../helpers/growth.js";
import { leak, masked } from "./cutMaskingFixtures.js";

// #4286: the lines of a here-document for chpasswd. Every value is made up.
const PW = ["Zk9!", "fed", "Qx7+", "Lm4vTr2"].join("");
const SECOND = ["Wp3#", "two", "Rt8=", "Hn6bVc1"].join("");
const SPACED = ["Zk9!fed", "Qx7+Lm4vTr2"].join(" ");

const DOCS: readonly string[] = [
  `chpasswd <<EOF\nsvc:${PW}\nEOF\nid`,
  `chpasswd <<'EOF'\nsvc:${PW}\nEOF`,
  `chpasswd <<"END"\nsvc:${PW}\nEND`,
  `chpasswd <<-EOF\n\tsvc:${PW}\n\tEOF`,
  `sudo chpasswd -e << EOF\nsvc:${PW}\nEOF`,
  `/usr/sbin/chpasswd <<\\EOF\nsvc:${PW}\nEOF`,
  `cat <<EOF | chpasswd\nsvc:${PW}\nEOF`,
  `cat <<'EOF' | sudo /usr/sbin/chpasswd\nsvc:${PW}\nEOF`,
  `chpasswd <<EOF\\nsvc:${PW}\\nEOF`,
  `chpasswd <<EOF svc:${PW} EOF`,
  `cat <<EOF | chpasswd svc:${PW} EOF`,
  `chpasswd <<EOF svc:${PW}`,
  `chpasswd <<EOF svc:${PW} … @ web01`,
  JSON.stringify({ cmd: `chpasswd <<EOF\nsvc:${PW}\nEOF` }),
  JSON.stringify({ cmd: `chpasswd <<'EOF' svc:${PW} EOF` }),
  JSON.stringify(["bash", "-c", `chpasswd <<"EOF"\nsvc:${PW}\nEOF`]),
];

const KEPT: readonly string[] = [
  "cat <<EOF > /etc/x.conf\nkey:value\nEOF",
  "cat <<EOF | tee /etc/x.conf\nkey:value\nEOF",
  "chpasswd <<EOF\nEOF\necho next:step",
  "chpasswd <<EOF EOF; echo next:step",
  "chpasswd <<EOF\nsvc:$PW\nEOF",
  "grep chpasswd notes.txt <<EOF\nkey:value\nEOF",
  "man chpasswd; cat <<EOF\nkey:value\nEOF",
];

describe("a chpasswd here-document in one row (#4286)", () => {
  it.each(DOCS)("masks %j", (text) => {
    const out = redactSecretText(text);
    expect(leak(out, PW)).toBe("");
    expect(redactSecretText(out)).toBe(out);
  });

  it("masks each user and keeps the names, the mark and the next command", () => {
    const lines = redactSecretText(`chpasswd <<EOF\nsvc:${PW}\nops:${SECOND}\nEOF\nid -u`);
    expect(lines).toBe("chpasswd <<EOF\nsvc:[REDACTED_SECRET]\nops:[REDACTED_SECRET]\nEOF\nid -u");
    const joined = redactSecretText(`chpasswd <<EOF svc:${PW} ops:${SECOND} EOF id -u`);
    expect(joined).toBe("chpasswd <<EOF svc:[REDACTED_SECRET] ops:[REDACTED_SECRET] EOF id -u");
  });

  it("masks a password with a blank in it", () => {
    for (const text of [`chpasswd <<EOF\nsvc:${SPACED}\nEOF`, `chpasswd <<EOF svc:${SPACED} EOF`]) {
      expect(redactSecretText(text)).not.toContain("Lm4vTr2");
    }
  });

  it.each(KEPT)("leaves %j", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  const parts = [
    "[input of chpasswd <<Q] a:b ",
    "chpasswd <<Q a:b ",
    "a:b ",
    "a:b\n",
    "<< ",
    "cat <<Q ",
    "chpasswd -a ",
    "x ",
    "a:b\\n",
  ];
  it.each(["", "chpasswd <<Q a:b ", "chpasswd <<Q\n"])(
    "scans 200,000 characters in linear time after %j",
    (head) => {
      for (const part of parts) {
        const run = (n: number) => redactSecretText(head + part.repeat(n));
        expectLinearScan(head + part, run, Math.ceil(25_000 / part.length), 2);
      }
    },
    60_000,
  );
});

const described = (history: string): string[] =>
  parseShellHistoryFile(history).events.map((e) => e.description);

describe("a chpasswd here-document split over shell history lines (#4286)", () => {
  const HISTORIES: readonly (readonly [string, string])[] = [
    ["bash", `chpasswd <<EOF\nsvc:${PW}\nops:${SECOND}\nEOF\ndate`],
    ["bash with times", `#1717200000\nchpasswd <<EOF\nsvc:${PW}\nops:${SECOND}\nEOF\ndate`],
    ["zsh", `: 1717200000:0;chpasswd <<EOF\\\nsvc:${PW}\\\nops:${SECOND}\\\nEOF\ndate`],
    ["cat", `cat <<'END' | sudo chpasswd\nsvc:${PW}\nops:${SECOND}\nEND\ndate`],
  ];

  it.each(HISTORIES)("%s: the AI gets no password, the stored row keeps it", (_name, history) => {
    const rows = described(history);
    for (const value of [PW, SECOND]) {
      expect(rows.some((d) => d.includes(value))).toBe(true);
      for (const row of rows) {
        expect(leak(masked(row), value)).toBe("");
        const inPrompt = JSON.stringify({ description: `${row} - @ web01`, severity: "Info" });
        expect(leak(masked(inPrompt), value)).toBe("");
        expect(masked(inPrompt)).toContain('- @ web01","severity":"Info"}');
      }
    }
    expect(masked(rows.join("\n"))).toContain("date");
  });

  it("labels only the data lines and keeps the row count, times and counts", () => {
    const parsed = parseShellHistoryFile(`#1717200000\nchpasswd <<EOF\nsvc:${PW}\nEOF\nnote: done`);
    expect(parsed.total).toBe(4);
    expect(parsed.kept).toBe(4);
    expect(parsed.events.map((e) => [e.description, e.severity])).toEqual(
      expect.arrayContaining([
        ["Shell command: chpasswd <<EOF", "Info"],
        [`Shell command: [input of chpasswd <<EOF] svc:${PW}`, "Info"],
        ["Shell command: EOF", "Info"],
        ["Shell command: note: done", "Info"],
      ]),
    );
  });

  it("folds the same data line of two here-documents into one row", () => {
    const doc = `chpasswd <<EOF\nsvc:${PW}\nEOF\n`;
    const parsed = parseShellHistoryFile(doc + doc);
    expect(parsed.total).toBe(6);
    expect(parsed.events.map((e) => e.count)).toEqual([2, 2, 2]);
  });

  it("an unclosed here-document ends at the first line that is no entry", () => {
    const rows = described(`chpasswd <<EOF\nsvc:${PW}\nls -la\nops:later`);
    expect(rows).toContain("Shell command: ls -la");
    expect(rows).toContain("Shell command: ops:later");
  });

  it("an unclosed here-document of entries only is followed for a limited number of lines", () => {
    const rows = described(
      ["chpasswd <<EOF", ...Array.from({ length: 150 }, (_, i) => `u${i}:x`)].join("\n"),
    );
    expect(rows).toContain("Shell command: u0:x".replace(": u0", ": [input of chpasswd <<EOF] u0"));
    expect(rows).toContain("Shell command: u149:x");
  });

  it("a here-document whole on one line does not label the lines behind it", () => {
    expect(described("chpasswd <<EOF svc:x EOF\nnote:y")).toContain("Shell command: note:y");
  });

  it("the label takes none of the room of the command", () => {
    const long = `svc:${"a".repeat(560)}`;
    const rows = described(`chpasswd <<EOF\n${long}\nEOF`);
    expect(rows).toContain(`Shell command: [input of chpasswd <<EOF] ${long}`);
    expect(boundedDescription(`Shell command: ${long}`, 600)).toBe(`Shell command: ${long}`);
  });
});

describe("the line by line follower (#4290)", () => {
  it("labels a history one line at a time as heredocInput does", () => {
    const commands = [
      ...["chpasswd <<EOF", `svc:${PW}`, "EOF", "note:x"],
      ...["chpasswd <<EOF\\", `svc:${PW}\\`, "ls -la", "ops:later"],
      ...["cat <<END | chpasswd", `ops:${SECOND}`, `two:${SECOND}`, "END", "chpasswd <<EOF EOF", "a:b"],
    ];
    const follow = heredocFollower();
    const labels = commands.map((c) => follow(c));
    expect(labels).toEqual(heredocInput(commands));
    expect(labels.filter(Boolean)).toHaveLength(4);
  });
});
