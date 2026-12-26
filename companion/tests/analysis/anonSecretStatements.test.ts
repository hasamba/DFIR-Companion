import { describe, expect, it } from "vitest";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { expectLinearScan } from "../helpers/growth.js";
import { masked, PASSWORD } from "./cutMaskingFixtures.js";

// #4256: a password in a database statement or after a PowerShell option. Every value is made up.

type Shape = (value: string) => string;

const SQL: readonly Shape[] = [
  // Guards: the plain spelling was hidden before.
  (v) => `CREATE LOGIN svcweb WITH PASSWORD = '${v}'`,
  (v) => `CREATE LOGIN svcweb WITH PASSWORD='${v}', CHECK_POLICY=OFF`,
  (v) => `CREATE LOGIN [svcweb] WITH PASSWORD = N'${v}', CHECK_POLICY = OFF`,
  (v) => `CREATE LOGIN svcweb WITH PASSWORD=N'${v}'`,
  (v) => `{"statement":"CREATE LOGIN [svcweb] WITH PASSWORD = N'${v}'"}`,
  (v) => `CREATE USER 'svcweb'@'%' IDENTIFIED BY '${v}'`,
  (v) => `GRANT ALL ON *.* TO 'svcweb'@'%' IDENTIFIED BY "${v}" WITH GRANT OPTION`,
  (v) => `CREATE USER svcweb IDENTIFIED BY ${v}`,
  (v) => `ALTER USER 'root'@'localhost' IDENTIFIED WITH mysql_native_password BY '${v}'; FLUSH PRIVILEGES`,
  (v) => `CREATE USER svcweb WITH PASSWORD '${v}'`,
  (v) => `CREATE ROLE svcweb LOGIN ENCRYPTED PASSWORD '${v}'`,
  (v) => `SET PASSWORD FOR 'svcweb'@'%' = PASSWORD('${v}')`,
  (v) => `mysql -uroot -e "CREATE USER 'svcweb'@'%' IDENTIFIED BY '${v}'; GRANT ALL ON *.* TO 'svcweb'@'%'"`,
];

const POWERSHELL: readonly Shape[] = [
  (v) => `Invoke-Sqlcmd -ServerInstance db1 -Username sa -Password ${v} -Query "select 1"`,
  (v) => `Invoke-Sqlcmd -Username sa -Password '${v}'`,
  (v) => `Invoke-Sqlcmd -Password:"${v}" -Query x`,
  (v) => `New-LocalUser svcweb -Password (ConvertTo-SecureString "${v}" -AsPlainText -Force)`,
  (v) => `$p = ConvertTo-SecureString -String '${v}' -AsPlainText -Force`,
  (v) => `ConvertTo-SecureString -AsPlainText '${v}' -Force`,
  (v) => `'${v}' | ConvertTo-SecureString -AsPlainText -Force`,
  (v) => `{"ScriptBlockText":"$p = ConvertTo-SecureString \\"${v}\\" -AsPlainText -Force"}`,
];

/** Text with nothing to hide (guards: it was readable before too). */
const KEPT: readonly string[] = [
  "Malware identified by Defender on srv01",
  "The rule was identified by 'Example Rule' today",
  "User created; the change was identified by the analyst",
  "GRANT SELECT ON shop TO svcweb",
  "CREATE USER svcweb WITHOUT LOGIN",
  "ALTER LOGIN sa ENABLE",
  "CREATE USER svcweb IDENTIFIED EXTERNALLY",
  "CREATE USER svcweb IDENTIFIED BY RANDOM PASSWORD",
  "ALTER USER svcweb PASSWORD EXPIRE",
  'grant: "Password", "old"',
  "Invoke-Sqlcmd -Password $pw -Query x",
  "New-LocalUser svcweb -Password $pw",
  "Get-ADUser -Filter * -Properties PasswordLastSet",
  "Set-LocalUser svcweb -PasswordNeverExpires $true",
  "ConvertTo-SecureString $pw -AsPlainText -Force",
  "ConvertTo-SecureString -String $pw -Key (1..16)",
  "ConvertTo-SecureString",
  "Read-Host -AsSecureString | ConvertFrom-SecureString",
  "Import-Module x -Pass",
];

describe.each([
  ["a database statement", SQL],
  ["PowerShell", POWERSHELL],
])("a password in %s (#4256)", (_kind, shapes) => {
  it.each(shapes.map((s) => [s("<pw>"), s] as const))("hides only the value: %s", (_name, shape) => {
    for (const value of [PASSWORD, ["Winter", "2031"].join("")]) {
      const out = redactSecretText(shape(value));
      expect(out).toBe(shape(PH));
      expect(redactSecretText(out)).toBe(out);
    }
    expect(masked(shape(PASSWORD))).not.toContain(PASSWORD);
  });
});

describe("statements (#4256)", () => {
  it.each(KEPT)("leaves %j as it is", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  it("hides a doubled quote inside the literal, and a literal that was cut before its end", () => {
    expect(redactSecretText("CREATE USER a IDENTIFIED BY 'made''up9' now")).toBe(
      `CREATE USER a IDENTIFIED BY '${PH}' now`,
    );
    expect(redactSecretText("CREATE USER a IDENTIFIED BY 'madeup9… @ srv01")).toBe(
      `CREATE USER a IDENTIFIED BY '${PH}… @ srv01`,
    );
  });

  it.each([
    ["statements", "CREATE USER a IDENTIFIED BY 'b' "],
    ["statement heads", "GRANT "],
    ["open literals", "GRANT PASSWORD '"],
    ["escaped literals", 'GRANT PASSWORD \\"x '],
    ["doubled quotes", "GRANT PASSWORD ''"],
    ["spaces", "CREATE  "],
    ["password calls", "PASSWORD( "],
    ["secure strings", 'ConvertTo-SecureString "'],
    ["secure string options", "ConvertTo-SecureString -a "],
    ["piped strings", "'a'|"],
    ["password options", '-Password "'],
    ["escaped password options", '-Password \\" '],
  ])("reads repeated %s in linear time", (_name, unit) => {
    expectLinearScan(`statements: ${unit}`, (n) => redactSecretText(`GRANT ${unit.repeat(n)}`), 1000);
  });
});
