// A password in these command and log shapes goes; the command around it stays readable.
import { describe, expect, it } from "vitest";
import { redactSecretText } from "../../src/analysis/anonSecrets.js";

const P = ["Wq7", "kiloTango9"].join("!");
const KEY = "HKLM\\SOFTWARE\\App\\Password";

const CASES: readonly [name: string, line: (pw: string) => string, kept?: (mark: string) => string][] = [
  ["docker pipe", (p) => `echo ${p} | docker login -u alice --password-stdin registry.acme.example`],
  ["quoted docker pipe", (p) => `echo '${p}' | sudo docker login -u alice --password-stdin`],
  ["helm pipe", (p) => `printf ${p} | helm registry login -u alice --password-stdin registry.acme.example`],
  ["docker here-string", (p) => `docker login -u alice --password-stdin <<< ${p}`],
  ["reg add /ve", (p) => `reg add ${KEY} /ve /d ${p} /f`],
  ["reg add quoted key /ve", (p) => `reg add "${KEY}" /t REG_SZ /d ${p} /ve /f`],
  ["Sysmon one line", (p) => `TargetObject: ${KEY}, Details: ${p}`],
  // One PowerShell string, the quote doubled inside it: the whole of it is the password.
  ["PowerShell variable", (p) => `$pw = 'o''${p}'`, (m) => `$pw = '${m}'`],
  ["PowerShell flag", (p) => `Connect-Acme -Password 'o''${p}'`, (m) => `Connect-Acme -Password '${m}'`],
  ["net user", (p) => `net user svc-backup 'o''${p}' /add`, (m) => `net user svc-backup '${m}' /add`],
];

describe("secret shapes", () => {
  it.each(CASES)("%s", (_name, line, kept) => {
    const mark = "[REDACTED_SECRET]";
    expect(redactSecretText(line(P))).toBe(kept ? kept(mark) : line(mark));
  });

  it.each([
    "cat token.txt | docker login --password-stdin",
    "echo $TOKEN | docker login -u alice --password-stdin",
    "aws ecr get-login-password | docker login -u AWS --password-stdin registry.acme.example",
    `reg add ${KEY} /v Enabled /d 1 /f`,
    "reg add HKLM\\SOFTWARE\\App\\Run /ve /d C:\\tools\\agent.exe /f",
  ])("leaves %s alone", (line) => {
    expect(redactSecretText(line)).toBe(line);
  });
});
