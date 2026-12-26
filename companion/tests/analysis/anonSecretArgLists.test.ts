import { describe, expect, it } from "vitest";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { expectLinearScan } from "../helpers/growth.js";
import { leak, masked, PASSWORD } from "./cutMaskingFixtures.js";

// #4261: a password in a command stored as a list of arguments (or repeated "key=value" pieces of a
// row, or a comma-joined list) reached the AI in clear. Every command is made up.

/** [name, the program and its arguments]; "PW" stands for the password. */
const COMMANDS: readonly (readonly [string, readonly string[]])[] = [
  ["mysqldump -p<pw>", ["mysqldump", "-uroot", "-pPW", "shop"]],
  ["sqlcmd -P <pw>", ["sqlcmd", "-S", "db1", "-U", "sa", "-P", "PW"]],
  ["mongodump -p <pw>", ["mongodump", "-u", "admin", "-p", "PW", "--out", "/tmp/d"]],
  ["--password <pw>", ["backup-tool", "--user", "svc", "--password", "PW"]],
  ["--token <pw>", ["kubectl", "--token", "PW", "get", "pods"]],
  ["net user", ["net", "user", "svcweb", "PW", "/add"]],
  ["psexec -p", ["psexec", "\\\\host1", "-u", "svc", "-p", "PW", "cmd"]],
  ["sshpass -p", ["sshpass", "-p", "PW", "ssh", "web1.example.com"]],
  ["curl -u", ["curl", "-u", "svc:PW", "http://web1.example.com/"]],
];

const fill = (words: readonly string[]): string[] => words.map((w) => w.replace("PW", PASSWORD));
const json = (items: readonly string[]): string => JSON.stringify(items);

/** [name, the text that stores a command]. */
const FORMS: readonly (readonly [string, (items: readonly string[]) => string])[] = [
  ["JSON compact", (i) => `{"Cmd":${json(i)}}`],
  ["JSON pretty", (i) => `{"Cmd": ${JSON.stringify(i, null, 2)}}`],
  ["JSON escaped", (i) => JSON.stringify({ log: `run ${json(i)}` })],
  ["Python list", (i) => `CalledProcessError: Command [${i.map((w) => `'${w}'`).join(", ")}] failed`],
  ["comma", (i) => `args: ${i.join(",")}`],
  ["comma and space", (i) => `args: ${i.join(", ")}`],
  ["command and args", (i) => `"command":${json(i.slice(0, 1))},"args":${json(i.slice(1))}`],
  ["Path and Args", (i) => `"Path":${JSON.stringify(i[0])},"Args":${json(i.slice(1))}`],
  ["repeated key", (i) => `${i.map((w) => `process.args=${w}`).join(" - ")} @ HOST-A`],
  [
    "command then args",
    (i) =>
      `c.command=${i[0]} - ${i
        .slice(1)
        .map((w) => `c.args=${w}`)
        .join(" - ")}`,
  ],
];

describe("a password in a stored list of arguments is masked (#4261)", () => {
  for (const [form, render] of FORMS) {
    it.each(COMMANDS)(`${form}: %s`, (_name, words) => {
      const out = redactSecretText(render(fill(words)));
      expect(leak(out, PASSWORD)).toBe("");
      expect(out).toContain(PH);
      expect(redactSecretText(out)).toBe(out);
    });
  }

  it("changes only the password", () => {
    const text = `{"Cmd":["mysqldump","-uroot","-p${PASSWORD}","shop"]}`;
    expect(redactSecretText(text)).toBe(`{"Cmd":["mysqldump","-uroot","-p${PH}","shop"]}`);
  });

  it.each([`my ${PASSWORD}`, `${PASSWORD} - x;y`, `${PASSWORD}&next`])(
    "a password with blanks or shell signs is masked whole: %s",
    (value) => {
      const out = redactSecretText(json(["mysql", "-uroot", `-p${value}`, "shop"]));
      expect(out).toBe(json(["mysql", "-uroot", `-p${PH}`, "shop"]));
    },
  );
});

describe("the rows the importers really write (#4261)", () => {
  const command = ["mysqldump", "-uroot", `-p${PASSWORD}`, "shop"];
  const rows: readonly (readonly [string, () => string])[] = [
    [
      "ECS process.args",
      () =>
        parseSiemExport(JSON.stringify([{ host: { name: "HOST-A" }, process: { args: command } }])).events[0]
          .description,
    ],
    [
      "k8s pod command",
      () =>
        parseSiemExport(
          JSON.stringify([
            { kind: "Pod", metadata: { name: "db" }, spec: { containers: [{ name: "c", command }] } },
          ]),
        ).events[0].description,
    ],
    [
      "Velociraptor Command",
      () => parseVelociraptorJson(JSON.stringify([{ Command: command }])).events[0].description,
    ],
  ];

  it.each(rows)("%s", (_name, row) => {
    const text = row();
    expect(text).toContain(PASSWORD);
    expect(leak(masked(text), PASSWORD)).toBe("");
  });
});

describe("a list with nothing to hide stays as it is (#4261)", () => {
  it.each([
    `["docker","run","--name","mysql","-p3306:3306","mysql:8"]`,
    `["docker","run","--name","mongo","-p","27017:27017"]`,
    `["ssh","-p2222","mysql.example.com"]`,
    `["mysql","-p","shop"]`,
    `["mysql","-h","db.example.com","-P","3306"]`,
    `["nmap","--script","mysql-info","-p3306"]`,
    `["net","user","svcweb","/delete"]`,
    `databases=mongo,mysql,redis`,
    `{"Image":"mysql","Names":["/db"],"Args":["-h","db"]}`,
    `process.args=ssh - process.args=- - process.args=-p - process.args=22 mysql`,
    `image=mysql - tags=-p3306 - tags=web`,
    `"a.mysql", "b", "c"`,
  ])("%s", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });
});

describe("the list step stays linear (#4261)", () => {
  it.each([
    ["quotes", `"`],
    ["quoted items", `"a",`],
    ["comma run", `-a,`],
    ["backslashes", `\\`],
    ["escaped quotes", `\\"`],
    ["repeated keys", ` - args=-a`],
    ["keys with no end", ` args=`],
    ["one long list", `"-pab cd",`],
  ])("%s", (name, part) => {
    expectLinearScan(name, (n) => redactSecretText(`mysql ${part.repeat(n)}`), 3000);
  });
});
