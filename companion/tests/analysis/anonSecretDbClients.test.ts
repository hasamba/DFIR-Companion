import { describe, expect, it } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { expectLinearScan } from "../helpers/growth.js";
import { PASSWORD } from "./cutMaskingFixtures.js";

// #4243: a database client takes its password directly after a short option (mysql -p<password>), and
// that password went to the AI in clear. Every command is made up.

/** [name, the command line around a value]. Only the value may change. */
const COMMANDS: readonly (readonly [string, (value: string) => string])[] = [
  ["mysql", (v) => `mysql -uroot -p${v} shop`],
  ["mysql, last word", (v) => `mysql -h db.example.com -u app -p${v}`],
  ["mysql, single quotes", (v) => `mysql -uroot -p'${v}' shop`],
  ["mysql, double quotes", (v) => `mysql -uroot -p"${v}" shop`],
  ["the whole argument quoted", (v) => `mysql -uroot "-p${v}" shop`],
  ["mysqldump into a file", (v) => `mysqldump -u backup -p${v} --all-databases > /tmp/all.sql`],
  ["mysqldump into a pipe", (v) => `mysqldump -u backup -p${v} shop | gzip > /tmp/shop.gz`],
  ["mysqladmin", (v) => `mysqladmin -uroot -p${v} status`],
  ["mysqlimport", (v) => `mysqlimport -uroot -p${v} shop /tmp/rows.txt`],
  ["mariadb", (v) => `mariadb -uroot -p${v}`],
  ["mariadb-dump", (v) => `mariadb-dump -uroot -p${v} shop`],
  ["a Linux path", (v) => `/usr/bin/mysql -uroot -p${v} shop`],
  ["mysql.exe", (v) => `C:\\mysql\\bin\\mysql.exe -uroot -p${v} shop`],
  ["a quoted path", (v) => `"C:\\Program Files\\MySQL\\bin\\mysql.exe" -uroot -p${v} shop`],
  ["sh -c", (v) => `sh -c "mysql -uroot -p${v}"`],
  ["sh -c, quoted value", (v) => `sh -c "mysql -uroot -p'${v}' shop"`],
  ["docker exec", (v) => `docker exec -it db1 mysql -uroot -p${v} shop`],
  ["kubectl exec", (v) => `kubectl exec db-0 -- mysql -uroot -p${v} -e "show databases"`],
  ["over ssh", (v) => `ssh web1.example.com mysql -uroot -p${v} shop`],
  ["sudo", (v) => `sudo -E mysql -uroot -p${v} shop`],
  ["JSON", (v) => `{"cmd":"mysql -uroot -p${v}","pid":41}`],
  ["JSON, escaped quotes", (v) => `{"cmd":"sh -c \\"mysql -uroot -p${v} shop\\"","pid":41}`],
  ["JSON, escaped line break", (v) => `{"log":"start\\nmysql -uroot -p${v} shop"}`],
  ["a continued line", (v) => `mysql -uroot \\\n  -p${v} \\\n  shop`],
  ["SQL with ; in front", (v) => `mysql -uroot -e "select 1; select 2" -p${v} shop`],
  ["sqlcmd, no space", (v) => `sqlcmd -S db1 -U sa -P${v} -Q "select 1"`],
  ["sqlcmd, space", (v) => `sqlcmd.exe -S db1 -U sa -P ${v} -Q "select 1"`],
  ["sqlcmd, quoted", (v) => `sqlcmd -S db1 -U sa -P "${v}" -Q "select 1"`],
  ["bcp", (v) => `bcp shop.dbo.cards out C:\\temp\\c.txt -c -U sa -P ${v} -S db1`],
  ["mongodump, space", (v) => `mongodump --host db1 -u admin -p ${v} --out /tmp/d`],
  ["mongosh, quoted", (v) => `mongosh -u admin -p '${v}' admin`],
];

/** Command lines and sentences with nothing to hide. */
const KEPT: readonly string[] = [
  "mysql -uroot -p shop",
  "mysql -uroot -p",
  "mysql -h db.example.com -P3306 -uroot",
  "mysql -h db.example.com -P 3306 -uroot",
  "mysql -uroot -p; ls -p1",
  "nmap --script mysql-info -p3306 192.0.2.7",
  "nmap -p3306 --script mysql-info 192.0.2.7",
  "docker run --name mysql -p3306:3306 mysql:8",
  "docker run --name=mysql -p3306:3306 mysql:8",
  "docker run --name mongo -p 27017:27017 mongo:7",
  "docker run --network mysql -p8080:80 nginx",
  "ssh -p2222 mysql.example.com",
  "ssh mysql -p2222",
  "pgrep mysql; ps -p1234",
  "pgrep mysql && ps -p1234",
  "pidof mysql | xargs ps -p1234",
  "pgrep mysql\nps -p1234",
  "The host runs mysql. Then ssh -p2222 was used",
  "sqlcmd -S db1 -U sa -p1",
  "sqlcmd -S db1 -U sa -P",
  "sqlcmd -S db1 -U sa -P -Q x",
  "mongodump -p --out /tmp/d",
  "mkdir -p /var/lib/mysql",
  "/var/lib/mysql/data -p1234",
  "tar -pxf mysql.tar",
  "netstat -p tcp",
];

const ALL_ON: AnonPolicy = {
  enabled: true,
  redactSecrets: true,
  maskPublicIps: true,
  categories: {
    ...{ IP: true, HOST: true, USER: true, EMAIL: true, PATH: true, DOMAIN: true },
    ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
  },
};
const known = (custom: CustomEntity[] = []): KnownEntities => ({
  hosts: [],
  accounts: [],
  internalDomains: [],
  custom,
});

describe("a password after the short option of a database client (#4243)", () => {
  describe.each(COMMANDS)("%s", (_name, command) => {
    it.each([PASSWORD, "12345678"])("hides only the value (%#)", (value) => {
      const out = redactSecretText(command(value));
      expect(out).toBe(command(PH));
      expect(redactSecretText(out)).toBe(out);
    });

    it("does not reach the AI or the list of discovered values", () => {
      const a = createAnonymizer(ALL_ON, known());
      const out = a.apply(command(PASSWORD));
      expect(out).toContain(PH);
      expect(out).not.toContain(PASSWORD);
      expect(a.discoveries().filter((d) => d.value.includes(PASSWORD))).toEqual([]);
    });
  });

  it("hides a quoted value that holds a space or a shell sign", () => {
    expect(redactSecretText(`mysql -p"made up;${PASSWORD}" shop`)).toBe(`mysql -p"${PH}" shop`);
    expect(redactSecretText(`mysql "-pmade up ${PASSWORD}" shop`)).toBe(`mysql "-p${PH}" shop`);
  });

  it.each([" ; ", " && ", " | ", "\n"])("hides the value of two commands joined by %j", (join) => {
    const two = (v: string): string => `mysqldump -uroot -p${v} shop${join}sqlcmd -U sa -P ${v} -Q x`;
    expect(redactSecretText(two(PASSWORD))).toBe(two(PH));
  });

  it("hides a custom value that overlaps the password together with it", () => {
    const custom: CustomEntity[] = [{ value: `${PASSWORD} admin`, category: "OTHER" }];
    const a = createAnonymizer(ALL_ON, known(custom));
    const out = a.apply(`mongosh -u app -p ${PASSWORD} admin now`);
    expect(out).toBe(`mongosh -u app -p ${PH} now`);
    expect(a.restore(out)).toBe(out);
    expect(a.pairs()).toEqual([]);
  });

  it("makes no token of a custom value inside a password written against the option", () => {
    const part = PASSWORD.split("!")[1];
    const a = createAnonymizer(ALL_ON, known([{ value: part, category: "OTHER" }]));
    const out = a.apply(`mysql -uroot -p${PASSWORD} shop now`);
    // The option goes with the password here: the anonymizer hides any text glued to a secret (#3028).
    expect(out).toBe(`mysql -uroot ${PH} shop now`);
    expect(a.pairs()).toEqual([]);
  });

  it.each(KEPT)("leaves %j as it is", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  it.each([
    ["client names", "mysql "],
    ["quoted client names", "mysql '"],
    ["options", "-pX "],
    ["options with an open quote", '-p" '],
    ["quoted options", ` "-pX`],
    ["backslashes", "\\"],
    ["continued lines", "\\\n"],
    ["escaped quotes", '\\" '],
  ])("scans repeated %s in linear time", (_name, unit) => {
    expectLinearScan(`database clients: ${unit}`, (n) => redactSecretText(`mysql ${unit.repeat(n)}`), 2000);
  });
});
