import { describe, expect, it } from "vitest";
import { createAnonymizer, type AnonPolicy } from "../../src/analysis/anonymize.js";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { expectLinearScan } from "../helpers/growth.js";
import { masked, PASSWORD } from "./cutMaskingFixtures.js";

// #4265: a password given to a remote-access, scheduled-task, archive or download tool, or piped into an
// account tool, went to the AI in clear. Every command, account and password is made up.

const WORD_PASSWORD = ["Winter", "2031"].join("");
const PASSWORDS = [PASSWORD, WORD_PASSWORD];
type Shape = (value: string) => string;

const NET_USE: readonly Shape[] = [
  (v) => `net use Z: \\\\srv01\\share ${v} /user:corp\\svcweb`,
  (v) => `net use \\\\srv01\\c$ ${v} /user:svcweb`,
  (v) => `net use \\\\srv01\\c$ /user:svcweb ${v}`,
  (v) => `net use * \\\\srv01\\c$ "${v}" /u:svcweb /persistent:no`,
  (v) => `net use /user:svcweb \\\\srv01\\IPC$ ${v}`,
  (v) => `NET USE \\\\192.0.2.5\\ADMIN$ ${v} /USER:svcweb`,
  (v) => `cmd.exe /c net use \\\\srv01\\c$ ${v}`,
  (v) => `cmd.exe /c "net use \\\\srv01\\c$ ${v} /user:svcweb && copy a.exe \\\\srv01\\c$\\"`,
  (v) => `"C:\\Windows\\system32\\net.exe" use \\\\srv01\\c$ ${v} /user:svcweb`,
  (v) => `net use "\\\\srv01\\my share" ${v} /user:svcweb`,
  (v) => `{"CommandLine":"net use \\\\\\\\srv01\\\\c$ ${v} /user:svcweb","pid":4}`,
  (v) => `net use z: https://srv01/dav ${v} /user:svcweb`,
  (v) =>
    `CommandLine=… use \\\\srv01\\c$ ${v} /user:svcweb - NewProcessName=C:\\Windows\\System32\\net.exe @ srv01`,
];

const REMOTE: readonly Shape[] = [
  (v) => `psexec \\\\srv01 -u corp\\svcweb -p ${v} cmd.exe`,
  (v) => `PsExec64.exe -accepteula \\\\srv01 -u svcweb -p ${v} -s cmd /c whoami`,
  (v) => `"C:\\Tools\\PsExec.exe" \\\\srv01 -u svcweb -p "${v}" -i 1 -d cmd`,
  (v) => `psexec @hosts.txt -i 2 -u svcweb -p ${v} net user a1 ${v} /add`,
  (v) => `CommandLine=… \\\\srv01 -u svcweb -p ${v} cmd - Image=C:\\t\\PsExec.exe`,
  (v) => `plink.exe -ssh svcweb@srv01 -pw ${v} -R 4444:127.0.0.1:3389`,
  (v) => `echo y | plink -P 22 -l root -pw ${v} srv01 id`,
  (v) => `pscp -pw ${v} a svcweb@srv01:/tmp`,
];

const SCHTASKS: readonly Shape[] = [
  (v) => `schtasks /create /s srv01 /u svcweb /p ${v} /tn t /tr c:\\a.exe /sc once /st 00:00`,
  (v) => `schtasks.exe /create /tn t /tr "c:\\a b.exe" /ru svcweb /rp ${v}`,
  // A command inside the quoted argument of another one is read too.
  (v) =>
    `schtasks /create /tn t /tr "cmd /c net use \\\\srv01\\c$ ${v} /user:a" /ru corp\\svcweb /rp "${v}" /f`,
  (v) => `schtasks /create /tn t /tr "net user a1 ${v} /add" /ru SYSTEM`,
];

const ARCHIVE: readonly Shape[] = [(v) => `zip -r -P ${v} out.zip /data`, (v) => `unzip -P ${v} out.zip`];

const PIPED: readonly Shape[] = [
  (v) => `echo svcweb:${v} | chpasswd`,
  (v) => `echo 'svcweb:${v}' | sudo chpasswd`,
  (v) => `echo -e "svcweb:${v}"|/usr/sbin/chpasswd`,
  (v) => `echo "${v}" | passwd --stdin svcweb`,
  (v) => `echo ${v} | passwd svcweb --stdin`,
];

const NAMED: readonly Shape[] = [
  (v) => `wget --http-user=svcweb --http-password=${v} http://srv01/a`,
  (v) => `wget --http-user svcweb --http-passwd ${v} http://srv01/a`,
  (v) => `wget --ftp-password='${v}' ftp://srv01/a`,
  (v) => `SSHPASS=${v} sshpass -e ssh root@srv01`,
  (v) => `export SSHPASS='${v}'`,
  (v) => `{"SSHPASS":"${v}"}`,
  (v) => `REDISCLI_AUTH=${v} redis-cli INFO`,
  (v) => `$pw = '${v}'`,
  (v) => `$pw="${v}"; id`,
  (v) => `$script:pw = '${v}' + '${v}'`,
];

/** Command lines and sentences with nothing to hide (guards: they were readable before too). */
const KEPT: readonly string[] = [
  "net use",
  "net use Z: /delete",
  "net use * /delete /y",
  "net use \\\\srv01\\c$",
  "net use Z: \\\\srv01\\share /persistent:yes",
  "net use \\\\srv01\\c$ * /user:svcweb",
  "net use \\\\srv01\\c$ /user:svcweb",
  "net use Z: \\\\srv01\\share /savecred /persistent:yes",
  "The attacker ran net use \\\\srv01\\c$ to map the share",
  "net use \\\\srv01\\c$ was blocked",
  "net use \\\\srv01\\c$ /user:svcweb was blocked by EDR",
  "net use \\\\srv01\\c$ - NewProcessName=C:\\Windows\\System32\\net.exe @ srv01",
  "net use \\\\srv01\\c$ @ srv02",
  "net use \\\\srv01\\c$ & dir",
  "net use Z: \\\\srv01\\share /d x",
  "psexec \\\\srv01 -s cmd.exe",
  "psexec \\\\srv01 ssh -p 2222 srv02",
  "psexec -accepteula \\\\srv01 -c -f a.exe -p 80",
  "PsExec was used with -p",
  "psexec \\\\srv01 -u svcweb -p",
  "psexec.py corp/svcweb@srv01",
  "schtasks /create /tn t /tr c:\\a.exe /ru SYSTEM /sc onlogon",
  "schtasks /query /fo list /v",
  "schtasks /create /tn t /ru svcweb /rp *",
  "schtasks /run /tn p",
  "schtasks /delete /tn t /f",
  "plink.exe -N -T -R 0.0.0.0:1251:127.0.0.1:3389 192.0.2.4 -P 22 -no-antispoof",
  "plink -pwfile c:\\p.txt srv01",
  "putty -P 22 srv01",
  "-pw",
  "rar a -r out.rar c:\\data",
  "rar a -p out.rar c:\\data",
  "unrar x -p- out.rar",
  "7z a -tzip -mx9 out.zip c:\\data",
  "7z x out.7z -oc:\\p",
  "7z a -p out.7z c:\\data",
  "out.rar -p2222",
  "zip -r out.zip /p",
  "unzip -p out.zip a.txt",
  "echo hello | grep passwd",
  "cat /etc/passwd | grep root",
  "echo done | tee /etc/passwd",
  "echo test | passwd.log",
  "echo x | passwd-check",
  "echo $PW | passwd --stdin svcweb",
  "sshpass: command not found",
  "sshpass -e ssh -p 2222 srv01",
  "ssh -p 2222 srv01",
  "wget --http-user=svcweb http://srv01/",
  "wget --passive-ftp ftp://srv01/",
  "$pwsh = 'C:\\x'",
  "power: 5 pW",
  "PW=1",
  "$pw = Get-Content x",
  "$pw = 'C:\\u.exe'",
  "the gateway pw reset",
];

/** [program, its arguments around a password]: a stored process row can drop the program's path. */
const TOOLS: readonly (readonly [string, Shape])[] = [
  ["net.exe", (v) => `use \\\\srv02\\c$ ${v} /user:svcweb`],
  ["PsExec.exe", (v) => `\\\\srv02 -u svcweb -p ${v} cmd`],
  ["schtasks.exe", (v) => `/create /s srv02 /u svcweb /p ${v} /tn t /tr c:\\a.exe`],
  ["plink.exe", (v) => `-ssh svcweb@srv02 -pw ${v} id`],
  ["rar.exe", (v) => `a -hp${v} out.rar c:\\data`],
  ["7z.exe", (v) => `a -p${v} out.7z c:\\data`],
];

const POLICY: AnonPolicy = {
  enabled: true,
  redactSecrets: true,
  maskPublicIps: true,
  categories: {
    ...{ IP: true, HOST: true, USER: true, EMAIL: true, PATH: true, DOMAIN: true },
    ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
  },
};

const each = (shapes: readonly Shape[]): (readonly [string, Shape])[] => shapes.map((s) => [s("<pw>"), s]);
const ALL = [...NET_USE, ...REMOTE, ...SCHTASKS, ...ARCHIVE, ...PIPED, ...NAMED];

describe("a password given to a tool (#4265)", () => {
  it.each(each(ALL))("hides only the value: %s", (_name, shape) => {
    for (const value of PASSWORDS) {
      const out = redactSecretText(shape(value));
      expect(out).toBe(shape(PH));
      expect(redactSecretText(out)).toBe(out);
    }
  });

  it.each(each(ALL))("never reaches the AI or the saved values: %s", (_name, shape) => {
    const a = createAnonymizer(POLICY, { hosts: [], accounts: [], internalDomains: [] });
    expect(a.apply(shape(PASSWORD))).not.toContain(PASSWORD);
    expect(a.discoveries().filter((d) => d.value.includes(PASSWORD))).toEqual([]);
  });

  it("hides a password that is typed twice into passwd", () => {
    const text = `echo -e "${PASSWORD}\\n${PASSWORD}" | passwd svcweb`;
    expect(redactSecretText(text)).toBe(`echo -e "${PH}" | passwd svcweb`);
    expect(masked(text)).not.toContain(PASSWORD);
  });

  it.each(KEPT)("leaves %j as it is", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });
});

describe("a stored process event of such a tool (#4265)", () => {
  describe.each(TOOLS)("%s", (program, args) => {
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
      expect(masked(event.description)).not.toContain(PASSWORD);
    });
  });
});

describe("reads such a command in linear time (#4265)", () => {
  it.each([
    ["net use", "net use "],
    ["net use shares", "net use \\\\a\\b "],
    ["net use switches", "net use \\\\a\\b /user:x "],
    ["shares", "use \\\\a\\b "],
    ["psexec", "psexec "],
    ["psexec options", "psexec -u a "],
    ["schtasks", "schtasks "],
    ["schtasks options", "schtasks /p a "],
    ["schtasks open quotes", 'schtasks /tr "'],
    ["plink", "plink -pw "],
    ["rar", "rar a -hpx "],
    ["rar open quotes", `rar a -hp"x' `],
    ["7z", "7z -p "],
    ["zip", "zip -P a "],
    ["echo", "echo a "],
    ["echo and pipe", "echo a | "],
    ["echo into passwd", "echo a:b | chpasswd "],
    ["the variable", "$pw = "],
    ["joined values", "$pw = 'a' + "],
    ["values joined", "'a' + "],
  ])("repeated %s", (_name, unit) => {
    expectLinearScan(`tools: ${unit}`, (n) => redactSecretText(`net $pw = ${unit.repeat(n)}passwd`), 1000);
  });
});
