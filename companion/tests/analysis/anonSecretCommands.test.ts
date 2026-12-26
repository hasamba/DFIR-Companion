import { describe, expect, it } from "vitest";
import { createAnonymizer, type AnonPolicy } from "../../src/analysis/anonymize.js";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { expectLinearScan } from "../helpers/growth.js";
import { masked, PASSWORD } from "./cutMaskingFixtures.js";

// #4256: a password that a command takes by its place or after a short option went to the AI in clear.
// Every command, account and password is made up.

const WORD_PASSWORD = ["Winter", "2031"].join("");
const PASSWORDS = [PASSWORD, WORD_PASSWORD];
type Shape = (value: string) => string;

const NET_USER: readonly Shape[] = [
  (v) => `net user svcweb ${v} /add`,
  (v) => `net  user svcweb ${v} /add`,
  (v) => `net user svcweb /add ${v}`,
  (v) => `net user /add svcweb ${v}`,
  (v) => `NET USER svcweb ${v} /ADD /Y`,
  (v) => `C:\\Windows\\system32\\net1 user svcweb ${v} /add`,
  (v) => `"C:\\Windows\\system32\\net.exe" user svcweb ${v}`,
  (v) => `net user "svc web" "${v}" /add`,
  (v) => `net user svcweb ${v} /domain`,
  (v) => `net user svcweb ${v}`,
  (v) => `cmd.exe /c net user svcweb ${v}`,
  (v) => `cmd.exe /c "net user svcweb ${v} /add && net localgroup administrators svcweb /add"`,
  (v) => `net user svcweb ${v} /add & net localgroup administrators svcweb /add`,
  (v) => `{"CommandLine":"net user svcweb ${v} /add","pid":4}`,
  (v) => `{"c":"cmd /c \\"net user svcweb ${v} /add\\""}`,
  (v) => `net user svcweb ${v} /add /comment:"help desk"`,
  (v) => `psexec \\\\srv01 -s net user svcweb ${v}`,
  (v) => `powershell net user svcweb ${v}`,
  (v) => `EID 4688 - bob - CommandLine=net  user svcweb ${v} - NewProcessName=C:\\Windows\\net.exe @ srv01`,
  (v) => `EID 4688 - bob - CommandLine=… user svcweb ${v} - NewProcessName=C:\\Windows\\net.exe @ srv01`,
];

const OPTIONS: readonly Shape[] = [
  (v) => `sshpass -p ${v} ssh -p 2222 root@srv01`,
  (v) => `sshpass -p${v} scp -P 2222 a srv01:/`,
  (v) => `sshpass -p '${v}' ssh -p2222 root@srv01`,
  (v) => `sshpass -v -p "${v}" rsync -a /x srv01:/`,
  (v) => `curl -u svcweb:${v} http://srv01/`,
  (v) => `curl --user svcweb:${v} http://srv01/`,
  (v) => `curl --user=svcweb:${v} http://srv01/`,
  (v) => `curl -s -usvcweb:${v} http://srv01/`,
  (v) => `curl -k -u 'svcweb:${v}' https://srv01/`,
  (v) => `curl -sku "svcweb:${v}" -T /tmp/a ftp://srv01/`,
  (v) => `curl -x http://p:3128 -U svcweb:${v} http://srv01/`,
  (v) => `curl.exe -u svcweb:${v} "http://srv01/a?x=1&y=2" -o C:\\a.exe`,
  (v) => `redis-cli -h srv01 -p 6379 -a ${v} keys '*'`,
  (v) => `redis-cli -a "${v}" INFO`,
  (v) => `redis-cli --pass ${v} --no-auth-warning INFO`,
  (v) => `sqlplus svcweb/${v}@srv01`,
  (v) => `sqlplus -s svcweb/${v}@//srv01:1521/ORCL @q.sql`,
  (v) => `sqlplus "sys/${v}@ORCL as sysdba"`,
  (v) => `sqlplus -S svcweb/${v} @/tmp/q.sql`,
  (v) => `MYSQL_PWD=${v} mysql -uroot`,
  (v) => `export MYSQL_PWD='${v}'`,
  (v) => `docker run -e MYSQL_PWD=${v} -u 1000:1000 app`,
];

/** [program, its arguments around a password]: a stored process row can drop the program's path. */
const TOOLS: readonly (readonly [string, Shape])[] = [
  ["net.exe", (v) => `user svcweb ${v} /add`],
  ["curl.exe", (v) => `-u svcweb:${v} http://srv01/`],
  ["sqlplus.exe", (v) => `svcweb/${v}@db1`],
  ["redis-cli.exe", (v) => `-a ${v} INFO`],
  ["mysql.exe", (v) => `-uroot -p${v} shop`],
  ["sqlcmd.exe", (v) => `-U sa -P ${v} -Q x`],
];

/** Command lines and sentences with nothing to hide (guards: they were readable before too). */
const KEPT: readonly string[] = [
  "net user",
  "net user /domain",
  "net user svcweb",
  "net user svcweb /domain",
  "net user svcweb * /add",
  "net user svcweb *",
  "net user svcweb /active:no",
  "net user svcweb /delete",
  'net user "svc web" /domain',
  "net users",
  "net user bob 2>&1 /domain",
  "`net user /domain` alone stays out",
  "net user /add is a command that adds an account",
  "net use Z: \\\\srv01\\share /persistent:yes",
  "net user svcweb > out.txt",
  "net user bob & net user carol /domain",
  'nltest /dclist:x && net user /domain && net group "Domain Admins" /domain',
  "nltest + net user /domain enumeration.",
  "The attacker ran net user to enumerate accounts",
  "He used net user for discovery",
  "net localgroup administrators svcweb /add",
  "net user svcweb - NewProcessName=C:\\Windows\\System32\\net.exe @ srv01",
  "CommandLine=… user svcweb /domain - NewProcessName=C:\\x",
  "Failed logon … user svcweb @ srv01 (EID 4625)",
  "CommandLine=… -u svcweb:x http://srv01/ - NewProcessName=C:\\t\\other.exe @ srv01",
  "CommandLine=… -p2222 srv01 - NewProcessName=C:\\t\\ssh.exe @ srv01",
  "sshpass -e ssh -p 2222 srv01",
  "sshpass -f /tmp/pw ssh -p2222 srv01",
  "sshpass: command not found",
  "ssh -p 2222 srv01",
  "curl -u svcweb http://srv01/",
  "curl -u svcweb: http://srv01/",
  "curl -X PUT http://srv01/a -o out:put",
  "docker run -u 1000:1000 app",
  "curl http://srv01/user:x",
  "curl -A Mozilla -s http://srv01:8080/",
  "redis-cli -p 6379 INFO",
  "redis-cli -h srv01 -n 2 keys *",
  "sqlplus /nolog",
  "sqlplus / as sysdba",
  "sqlplus -s / as sysdba @/u01/x.sql",
  "sqlplus svcweb@srv01",
  "sqlplus svcweb @/tmp/a.sql",
];

const each = (shapes: readonly Shape[]): (readonly [string, Shape])[] => shapes.map((s) => [s("<pw>"), s]);

function hidesOnlyTheValue(shape: Shape): void {
  for (const value of PASSWORDS) {
    const out = redactSecretText(shape(value));
    expect(out).toBe(shape(PH));
    expect(redactSecretText(out)).toBe(out);
  }
}

describe("a password in a command (#4256)", () => {
  it.each(each([...NET_USER, ...OPTIONS]))("hides only the value: %s", (_name, shape) => {
    hidesOnlyTheValue(shape);
  });

  it.each(each([...NET_USER, ...OPTIONS]))("never reaches the AI or the saved values: %s", (_name, shape) => {
    const policy: AnonPolicy = {
      enabled: true,
      redactSecrets: true,
      maskPublicIps: true,
      categories: {
        ...{ IP: true, HOST: true, USER: true, EMAIL: true, PATH: true, DOMAIN: true },
        ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
      },
    };
    const a = createAnonymizer(policy, { hosts: [], accounts: [], internalDomains: [] });
    expect(a.apply(shape(PASSWORD))).not.toContain(PASSWORD);
    expect(a.discoveries().filter((d) => d.value.includes(PASSWORD))).toEqual([]);
  });

  it.each(KEPT)("leaves %j as it is", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  it("hides each password of several commands in one text", () => {
    const text = (v: string) => `net user a1 ${v} /add & net user b1 ${v} /add\ncurl -u c1:${v} -U d1:${v} x`;
    expect(redactSecretText(text(PASSWORD))).toBe(text(PH));
  });
});

describe("a stored process row that dropped the program's path (#4256, #4243)", () => {
  describe.each(TOOLS)("%s", (program, args) => {
    it.each([
      [
        "a 4688 row",
        (v: string) => `EID 4688 - bob - CommandLine=… ${args(v)} - NewProcessName=C:\\t\\${program} @ srv01`,
      ],
      [
        "a Sysmon row",
        (v: string) => `EID 1 - Image=C:\\t\\${program} - CommandLine=… ${args(v)} - ParentImage=C:\\x.exe`,
      ],
      [
        "a parent command",
        (v: string) =>
          `EID 1 - Image=C:\\x.exe - CommandLine=x - ParentImage=C:\\t\\${program} - ParentCommandLine=… ${args(v)} @ srv01`,
      ],
    ])("%s hides only the value", (_name, row) => {
      hidesOnlyTheValue(row);
    });

    it.each([
      ["Security 4688", 4688, "NewProcessName"],
      ["Sysmon 1", 1, "Image"],
    ])("a real %s import does not show it to the AI", (_name, id, field) => {
      const image = `C:\\tools\\${program}`;
      const record = {
        "@timestamp": "2031-03-01T08:00:00.000Z",
        winlog: {
          event_id: id,
          channel: id === 1 ? "Microsoft-Windows-Sysmon/Operational" : "Security",
          computer_name: "srv01.example.com",
          event_data: {
            [field]: image,
            CommandLine: `${image} ${args(PASSWORD)}`,
            [id === 1 ? "ParentImage" : "ParentProcessName"]: "C:\\Windows\\explorer.exe",
          },
        },
      };
      const [event] = parseSiemExport(JSON.stringify(record)).events;
      expect(event.description).toContain(PASSWORD);
      expect(event.description).toContain("CommandLine=…");
      expect(masked(event.description)).not.toContain(PASSWORD);
    });
  });

  it("adds nothing to the row and keeps a private-use character that was there", () => {
    const row = (v: string) =>
      `\uE010kept CommandLine=… -u svcweb:${v} - NewProcessName=C:\\t\\curl.exe @ srv01 \uE011also`;
    expect(redactSecretText(row(PASSWORD))).toBe(row(PH));
  });
});

describe("reads a command in linear time (#4256)", () => {
  it.each([
    ["net user", "net user "],
    ["net user switches", "net user /a "],
    ["net user with an open quote", 'net user "'],
    ["switches", "/add "],
    ["sshpass", "sshpass "],
    ["sshpass options", "sshpass -v "],
    ["curl", "curl "],
    ["curl options", "curl -u a:b "],
    ["curl open quotes", `curl -u "a:' `],
    ["redis-cli", "redis-cli -a "],
    ["sqlplus", "sqlplus "],
    ["sqlplus options", "sqlplus -s "],
    ["escaped quotes", 'curl \\" '],
    ["stored rows", "CommandLine=… user a b - Image=C:\\net.exe\n"],
    ["stored fields on one line", "CommandLine=… user a b - Image=C:\\net.exe "],
  ])("repeated %s", (_name, unit) => {
    expectLinearScan(`commands: ${unit}`, (n) => redactSecretText(`net ${unit.repeat(n)}`), 1000);
  });
});
