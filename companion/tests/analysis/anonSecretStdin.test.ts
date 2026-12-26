import { describe, expect, it } from "vitest";
import { keepBeforeFed, redactCutPipe } from "../../src/analysis/anonSecretStdin.js";
import { redactSecretText } from "../../src/analysis/anonSecrets.js";
import { expectLinearScan } from "../helpers/growth.js";
import { leak } from "./cutMaskingFixtures.js";

// #4271: a password given to passwd/chpasswd or "sudo -S" on standard input. Every value is made up.
const PW = ["Zk9!", "fed", "Qx7+", "Lm4vTr2"].join("");

const FED: readonly string[] = [
  `echo '${PW}' | sudo -S id`,
  `echo ${PW} | sudo -S id`,
  `echo "${PW}" | sudo -kS -p "" id`,
  `echo '${PW}' | sudo --stdin id`,
  `echo '${PW}' | sudo -u root -S id`,
  `echo '${PW}' | sudo -p prompt -S id`,
  `echo '${PW}' | /usr/bin/sudo -S id`,
  `printf '%s\\n' '${PW}' | sudo -S id`,
  `printf '${PW}\\n' | sudo -S id`,
  `sudo -S id <<< '${PW}'`,
  `sudo -S id <<<${PW}`,
  `chpasswd <<< 'admin:${PW}'`,
  `chpasswd <<<admin:${PW}`,
  `sudo chpasswd <<< "admin:${PW}"`,
  `passwd --stdin admin <<< '${PW}'`,
  `echo 'admin:${PW}' | chpasswd`,
  `echo 'admin:${PW}' | sudo chpasswd`,
  `echo 'admin:${PW}' | sudo -S chpasswd`,
  `echo '${PW}' | passwd --stdin admin`,
  JSON.stringify({ cmd: `bash -c "echo '${PW}' | sudo -S id"` }),
  JSON.stringify({ cmd: `chpasswd <<< "admin:${PW}"` }),
  // The command as the last item of a list of arguments (#4261).
  JSON.stringify(["sh", "-c", `echo '${PW}' | sudo -S id`]),
  `process.args=sh - process.args=-c - process.args=echo '${PW}' | sudo -S id`,
  `command:\n- sh\n- -c\n- echo '${PW}' | sudo -S id`,
];

const KEPT: readonly string[] = [
  "echo done | sudo tee /etc/motd",
  'echo "deb http://repo.example.com/apt stable main" | sudo tee /etc/apt/sources.list.d/x.list',
  "printf 'y\\n' | apt install x",
  "printf 'y\\n' | sudo -S apt-get install x",
  "echo yes | sudo -S apt-get upgrade",
  "cat install.sh | sudo sh",
  "echo start; curl https://repo.example.com/setup.sh | sudo -S bash",
  "sudo -S systemctl restart nginx",
  'echo "$SUDO_PW" | sudo -S id',
  'chpasswd <<< "$LINE"',
  'sudo -S id <<< "$PW"',
  "grep passwd <<< 'the service was restarted'",
  "cat /etc/passwd <<< 'unused text'",
  "sudo cat /etc/hosts <<< 'unused text'",
  "echo restarted | sudo systemctl reload -q nginx",
];

describe("a password fed to an account tool or to sudo (#4271)", () => {
  it.each(FED)("masks %s", (command) => {
    const out = redactSecretText(command);
    expect(leak(out, PW)).toBe("");
    expect(redactSecretText(out)).toBe(out);
  });

  it("keeps the rest of the command", () => {
    expect(redactSecretText(`echo '${PW}' | sudo -S rm -rf /var/log/audit`)).toContain(
      "| sudo -S rm -rf /var/log/audit",
    );
    expect(redactSecretText(`chpasswd <<< 'admin:${PW}'; id`)).toMatch(/admin:\[REDACTED_SECRET\]'; id$/);
  });

  it.each(KEPT)("leaves %s", (command) => {
    expect(redactSecretText(command)).toBe(command);
    for (let keep = 1; keep < command.length; keep++) expect(keepBeforeFed(command, keep)).toBe(keep);
  });

  it.each(["", "…", " … seen", "#0123456789abcdef", " @ web01", " - @ web01"])(
    "masks a stored chpasswd pipe whose tool name was cut: end %j",
    (end) => {
      for (const tool of ["", " c", " chpas", " sudo c"]) {
        const out = redactCutPipe(`echo 'admin:${PW}' |${tool}${end}`, "[X]");
        expect(leak(out, PW)).toBe("");
      }
    },
  );

  it("scans long runs in linear time", () => {
    for (const part of ["echo ", 'echo "a" ', "sudo -n ", "<<< ", "chpasswd <<< a:", "echo a | sudo -a "]) {
      expectLinearScan(part, (n) => redactSecretText(`passwd sudo <<<\n${part.repeat(n)}`), 3000);
    }
  });
});

// #4286: the same for su, and for the lines of a chpasswd here-document.
const SU_FED: readonly string[] = [
  `echo ${PW} | su - root -c id`,
  `echo '${PW}' | su`,
  `echo "${PW}" | su -`,
  `echo ${PW} | su -c id svc`,
  `echo ${PW} | su - -c id`,
  `echo ${PW} | /bin/su root`,
  `echo ${PW}|/usr/bin/su`,
  `echo -n ${PW} | su root`,
  `printf '%s\\n' ${PW} | su - svc`,
  `printf "%s" '${PW}' | su`,
  `printf '${PW}\\n' | su`,
  `su root <<< ${PW}`,
  `su - <<<'${PW}'`,
  `/bin/su -c id svc <<< "${PW}"`,
  JSON.stringify({ cmd: `bash -c "echo '${PW}' | su - root -c id"` }),
  JSON.stringify({ cmd: `su root <<< "${PW}"` }),
];

const SU_KEPT: readonly string[] = [
  "echo id | su -",
  'echo "id" | su - svc',
  "echo whoami | su - svc",
  "echo exit | su",
  'echo "bash /tmp/x.sh" | su - svc',
  "echo restart | sudo su",
  "echo restart | sudo su - svc",
  "echo restart | sum",
  "echo restart | sort",
  "echo restart | sudo -u svc tee /etc/motd",
  "echo $PW | su",
  'echo "$PW" | su - svc',
  'su - svc <<< "$LINE"',
  'su - svc <<< "cat /etc/hosts"',
  "sudo su <<< restart",
  "grep su <<< 'restarted'",
  'echo "x" >> f && su - svc',
  "printf 'y\\n' | su -c 'apt-get install x'",
];

describe("a password fed to su (#4286)", () => {
  it.each(SU_FED)("masks %s", (command) => {
    const out = redactSecretText(command);
    expect(leak(out, PW)).toBe("");
    expect(redactSecretText(out)).toBe(out);
  });

  it("keeps the rest of the command", () => {
    expect(redactSecretText(`echo '${PW}' | su - root -c id`)).toBe(
      "echo '[REDACTED_SECRET]' | su - root -c id",
    );
  });

  it.each(SU_KEPT)("leaves %s", (command) => {
    expect(redactSecretText(command)).toBe(command);
    for (let keep = 1; keep < command.length; keep++) expect(keepBeforeFed(command, keep)).toBe(keep);
  });

  it("scans 200,000 characters in linear time", () => {
    for (const part of ["| su ", "echo a | su ", "su <<< ", "su -c x ", "echo 'a' ", "; su "]) {
      expectLinearScan(
        part,
        (n) => redactSecretText(`sudo <<<\n${part.repeat(n)}`),
        Math.ceil(25000 / part.length),
      );
    }
  });
});
