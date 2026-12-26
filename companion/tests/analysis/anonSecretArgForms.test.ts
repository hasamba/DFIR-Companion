import { describe, expect, it } from "vitest";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { pasteHead } from "../../src/analysis/ai/watson/pasteSearch.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { parseSyslog } from "../../src/analysis/syslogImport.js";
import { parseSysdig } from "../../src/analysis/sysdigImport.js";
import { expectLinearScan } from "../helpers/growth.js";
import { leak, masked, PASSWORD } from "./cutMaskingFixtures.js";

// #4278: a password in a raw audit EXECVE line, a YAML block list or a sysdig argument field reached
// the AI in clear. Every command is made up.

const dump = ["mysqldump", "-uroot", `-p${PASSWORD}`, "shop"];
const audit = (items: readonly string[]): string =>
  `type=EXECVE msg=audit(1700000000.123:42): argc=${items.length} ${items.map((w, i) => `a${i}="${w}"`).join(" ")}`;
const sysdig = (exe: string, args: string): string =>
  `execve res=0 exe=${exe} args=${args}. tid=41(${exe}) pid=41(${exe})`;
const yaml = (key: string, items: readonly string[], indent = "    "): string =>
  [`${indent}${key}:`, ...items.map((w) => `${indent}- ${w}`)].join("\n");

const hidden = (text: string): void => {
  const out = redactSecretText(text);
  expect(leak(out, PASSWORD)).toBe("");
  expect(out).toContain(PH);
  expect(redactSecretText(out)).toBe(out);
};

describe("the rows the importers really write (#4278)", () => {
  const rows: readonly (readonly [string, () => string])[] = [
    [
      "SIEM message with a raw audit line",
      () =>
        parseSiemExport(JSON.stringify([{ host: { name: "HOST-A" }, message: audit(dump) }])).events[0]
          .description,
    ],
    [
      "syslog-forwarded audit line",
      () => parseSyslog(`Jan  5 10:00:00 web01 audispd: node=web01 ${audit(dump)}`).events[0].description,
    ],
    [
      "sysdig evt.info",
      () =>
        parseSysdig(
          JSON.stringify([
            {
              "evt.num": 1,
              "evt.time": 1700000000000000000,
              "evt.type": "execve",
              "evt.info": `res=0 exe=mysqldump args=-uroot.-p${PASSWORD}.shop. tid=41(mysqldump)`,
              "proc.name": "mysqldump",
            },
          ]),
        ).events[0].description,
    ],
    [
      "Falco custom output with args=",
      () =>
        parseSysdig(
          JSON.stringify([
            {
              rule: "Custom process rule",
              priority: "Warning",
              time: "2026-01-05T10:00:00Z",
              output: `10:00:00.000: Warning exe=mysqldump args=-uroot.-p${PASSWORD}.shop. user=root`,
            },
          ]),
        ).events[0].description,
    ],
  ];

  it.each(rows)("%s", (_name, row) => {
    const text = row();
    expect(text).toContain(PASSWORD);
    expect(leak(masked(text), PASSWORD)).toBe("");
  });
});

describe("a raw audit argument line (#4278)", () => {
  it("changes only the password", () => {
    expect(redactSecretText(audit(dump))).toBe(audit(["mysqldump", "-uroot", `-p${PH}`, "shop"]));
  });

  it.each([
    ["separate password", ["sshpass", "-p", PASSWORD, "ssh", "web1.example.com"]],
    ["net user", ["net", "user", "svcweb", PASSWORD, "/add"]],
    ["password with a dot", ["mysql", `-p${PASSWORD}.Zz9`, "shop"]],
  ])("%s", (_name, items) => hidden(audit(items)));

  it("reads past a hex-encoded argument", () => {
    hidden(`type=EXECVE argc=3 a0="mysqldump" a1=2D2D77686572653D612062 a2="-p${PASSWORD}"`);
  });

  it("reads the escaped quotes of a JSON string", () => {
    hidden(JSON.stringify({ log: audit(dump) }));
  });
});

describe("a YAML block list (#4278)", () => {
  it("changes only the password", () => {
    expect(redactSecretText(yaml("command", dump))).toBe(
      yaml("command", ["mysqldump", "-uroot", `-p${PH}`, "shop"]),
    );
  });

  const texts: readonly (readonly [string, string])[] = [
    [
      "quoted items",
      yaml(
        "command",
        dump.map((w) => `"${w}"`),
      ),
    ],
    [
      "single quotes",
      yaml(
        "args",
        dump.map((w) => `'${w}'`),
      ),
    ],
    ["a comment after an item", yaml("command", ["mysqldump", `"-p${PASSWORD}" # db`, "shop"])],
    ["entrypoint", yaml("entrypoint", dump)],
    ["items indented under the key", `    command:\n      - mysqldump\n      - -p${PASSWORD}`],
    ["after a list marker", `  - command:\n    - mysqldump\n    - -p${PASSWORD}`],
    ["CRLF", yaml("command", dump).replace(/\n/g, "\r\n")],
    ["command then args", `${yaml("command", ["mysqldump"])}\n${yaml("args", dump.slice(1))}`],
    ["args then command", `  - args:\n    - -uroot\n    - -p${PASSWORD}\n${yaml("command", ["mysqldump"])}`],
    ["separate password", yaml("command", ["sqlcmd", "-U", "sa", "-P", PASSWORD])],
  ];

  it.each(texts)("%s", (_name, text) => hidden(text));

  it.each([0, 6, 8])("Watson's numbered paste rows, after %i lines", (lines) => {
    const block = `${"kind: Pod\n".repeat(lines)}${yaml("command", dump)}\n`;
    const rows = pasteHead(block);
    expect(rows).toContain(PASSWORD);
    hidden(rows);
  });
});

describe("a sysdig argument field (#4278)", () => {
  it.each([
    ["mysqldump", `-uroot.-p${PASSWORD}.-h.db1`, `-uroot.-p${PH}.-h.db1`],
    ["mysqldump", `-uroot.-p.-P.3306.-p${PASSWORD}`, `-uroot.-p.-P.3306.-p${PH}`],
    ["sshpass", `-p.${PASSWORD}.ssh.web1.example.com`, `-p.${PH}.ssh.web1.example.com`],
    ["curl", `-u.svc:${PASSWORD}.http://web1.example.com/`, `-u.svc:${PH}.http://web1.example.com/`],
    ["psexec", `\\\\host1.-u.svc.-p.${PASSWORD}.cmd`, `\\\\host1.-u.svc.-p.${PH}.cmd`],
    ["kubectl", `--token.${PASSWORD}.get.pods`, `--token.${PH}.get.pods`],
  ])("%s: the rest of the command stays readable", (exe, args, out) => {
    expect(redactSecretText(sysdig(exe, args))).toBe(sysdig(exe, out));
  });

  it("an attached password with a dot is masked whole", () => {
    hidden(sysdig("mysql", `-uroot.-p${PASSWORD}.Zz9`));
    expect(redactSecretText(sysdig("mysql", `-p${PASSWORD}.Zz9`))).not.toContain("Zz9");
  });

  // The limit: the dot is also what parts the arguments, so a separate value ends at the first one.
  it("a separate password with a dot keeps the part behind the dot", () => {
    expect(redactSecretText(sysdig("sshpass", `-p.${PASSWORD}.Zz9.ssh.h1`))).toBe(
      sysdig("sshpass", `-p.${PH}.Zz9.ssh.h1`),
    );
  });

  it.each([
    ["a line break after the field", `exe=mysql args=-p${PASSWORD}.\nnext line`],
    ["the end of the text", `exe=mysql args=-p${PASSWORD}.`],
    ["a blank inside an argument", sysdig("sshpass", `-p.${PASSWORD}.ssh.h1.ls -l`)],
  ])("%s", (_name, text) => hidden(text));
});

describe("text with nothing to hide stays as it is (#4278)", () => {
  it.each([
    audit(["mysql", "-p", "shop"]),
    audit(["docker", "run", "-p3306:3306", "mysql:8"]),
    "type=SYSCALL a0=7ffd a1=0 a2=1b comm=mysql",
    yaml("args", ["-h", "db.example.com", "mysql"]),
    yaml("command", ["ssh", "-p2222", "mysql.example.com"]),
    "mysql options:\n- -h <host>\n- -p<password>",
    "-mysqldump -p3306\n- -p3306\n+ -p3307",
    `${yaml("command", ["mysql"])}\n    env:\n    - -p3306`,
    sysdig("mysql", "-p.shop"),
    sysdig("mysqldump", "-h.db1.-P.3306.--single-transaction.shop"),
  ])("%s", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });
});

describe("the new list forms stay linear (#4278)", () => {
  it.each([
    ["audit heads", ` a0="`],
    ["escaped audit heads", ` a0=\\"`],
    ["audit run", ` a0="a`],
    ["key lines", `command:\n`],
    ["item lines", `command:\n- a\n- b\n`],
    ["items", `- -a\n`],
    ["sysdig heads", `exe=a args=-a.`],
    ["sysdig dots", `.-a`],
  ])("%s", (name, part) => {
    expectLinearScan(name, (n) => redactSecretText(`mysql\ncommand:\n- ${part.repeat(n)}`), 3000);
  });

  it.each([
    ["one item with a long blank run", (n: number) => `mysql\ncommand:\n- a${" ".repeat(n)}b`],
    ["one quoted item with blank runs", (n: number) => `mysql\ncommand:\n- "a"${" #".repeat(n)}`],
    ["one sysdig field", (n: number) => `mysql exe=a args=${"-x.".repeat(n)} tid=1`],
    ["one audit run", (n: number) => `mysql ${Array.from({ length: n }, () => `a0="b"`).join(" ")}`],
  ])("%s", (name, text) => {
    expectLinearScan(name, (n) => redactSecretText(text(n)), 3000);
  });
});
