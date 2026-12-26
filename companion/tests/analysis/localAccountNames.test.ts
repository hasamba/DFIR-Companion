// #4239: the accounts that a log line about local accounts names. Synthetic data only.
import { describe, expect, it } from "vitest";
import { localAccountNames } from "../../src/analysis/localAccountNames.js";
import { signInNames } from "../../src/analysis/signInNames.js";

const COMMAND = "TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/id";

describe("localAccountNames", () => {
  it.each([
    ["sudo", `svc-01 : ${COMMAND}`, "svc-01", "root"],
    ["sudo", `   svc-01 : ${COMMAND}`, "svc-01", "root"],
    ["sudo", `svc-01 : 3 incorrect password attempts ; ${COMMAND}`, "svc-01", "root"],
    ["sudo", "svc-01 : PWD=/ ; USER=app-1 ; GROUP=web ; ENV=A=1 ; COMMAND=/usr/bin/id", "svc-01", "app-1"],
    ["useradd", "new user: name=ops1, UID=1001, GID=1001, home=/srv/ops1, shell=/bin/bash", "ops1"],
    ["groupadd", "new group: name=ops1, GID=1001", "ops1"],
    ["groupadd", "group added to /etc/group: name=ops1, GID=1001", "ops1"],
    ["groupadd", "group added to /etc/gshadow: name=ops1", "ops1"],
    ["usermod", "add 'ops1' to group 'sudo'", "ops1", "sudo"],
    ["usermod", "add 'ops1' to shadow group 'sudo'", "ops1", "sudo"],
    ["userdel", "delete 'ops1' from group 'web'", "ops1", "web"],
    ["usermod", "add 'dana' to group 'team-1'", "dana", "team-1"],
    ["usermod", "change user 'ops1' password", "ops1"],
    ["userdel", "delete user 'ops1'", "ops1"],
    ["usermod", "lock user 'ops1' password", "ops1"],
    ["usermod", "unlock user 'ops1' password", "ops1"],
    ["passwd", "pam_unix(passwd:chauthtok): password changed for ops1", "ops1"],
    ["sudo", "pam_unix(sudo:session): session opened for user root by ops1(uid=0)", "ops1", "root"],
    ["sudo", "pam_unix(sudo:session): session opened for user app-1(uid=0) by ops1(uid=7)", "ops1", "app-1"],
    ["su", "(to root) ops1 on pts/0", "ops1", "root"],
    ["su", "FAILED SU (to root) ops1 on pts/0", "ops1", "root"],
    ["su", "FAILED su for root by ops1", "ops1", "root"],
    // #4251: the successful switch and the tty line of an older `su`.
    ["su", "Successful su for root by ops1", "ops1", "root"],
    ["su", "+ /dev/pts/0 ops1:root", "ops1", "root"],
    ["su", "- pts/1 ops1:root", "ops1", "root"],
    ["su", "+ ??? ops1:root", "ops1", "root"],
  ])("%s: %s", (app, message, account, other?: string) => {
    const names = localAccountNames(app, message);
    expect(names?.account.text).toBe(account);
    expect(names?.other).toBe(other);
    expect(message.startsWith((names?.account.before ?? "") + account)).toBe(true);
  });

  it("says which lines name a group", () => {
    expect(localAccountNames("groupadd", "new group: name=ops1, GID=7")?.word).toBe("groups");
    expect(localAccountNames("useradd", "group added to /etc/group: name=ops1")?.word).toBe("groups");
    expect(localAccountNames("useradd", "new user: name=ops1, UID=7")?.word).toBe("accounts");
  });

  it.each([
    ["sudo", `dana : ${COMMAND.replace("root", "svc-01")}`],
    ["su", "(to svc-01) dana on pts/0"],
    ["su", "FAILED su for svc-01 by dana"],
    ["sudo", "pam_unix(sudo:session): session opened for user svc-01(uid=1001) by dana(uid=1000)"],
  ])("counts the other account when only that one has a number: %s: %s", (app, message) => {
    expect(localAccountNames(app, message)).toMatchObject({
      account: { text: "svc-01", before: message.slice(0, message.indexOf("svc-01")) },
      other: "dana",
    });
  });

  it("gives nothing when no name has a number", () => {
    for (const [app, message] of [
      ["sudo", `dana : ${COMMAND}`],
      ["useradd", "new user: name=dana, UID=1001, GID=1001, home=/srv/dana, shell=/bin/bash"],
      ["usermod", "add 'dana' to group 'sudo'"],
      ["passwd", "pam_unix(passwd:chauthtok): password changed for dana"],
      ["su", "(to root) dana on pts/0"],
      ["su", "pam_unix(su:session): session opened for user root(uid=0) by dana(uid=1000)"],
      ["sshd", "pam_unix(sshd:session): session opened for user ops1(uid=1001) by (uid=0)"],
    ])
      expect(localAccountNames(app, message), message).toBeNull();
  });

  it("reads the target of sudo only from the fields that sudo writes", () => {
    const target = (message: string) => localAccountNames("sudo", message)?.other;
    expect(target(`svc-01 : ${COMMAND} ; USER=svc-9`)).toBe("root");
    expect(target("svc-01 : PWD=/ ; USER=root ; ENV=A= ; USER=svc-9 ; COMMAND=/bin/x")).toBe("root");
    expect(target("svc-01 : PWD=/a ; USER=svc-9 ; USER=root ; COMMAND=/bin/x")).toBe("root");
    // After COMMAND= it is the command, which counts as such and names no account.
    expect(localAccountNames("sudo", `dana : ${COMMAND} ; USER=svc-9`)).toMatchObject({
      account: { text: "dana" },
      other: "root",
      command: { text: "/usr/bin/id ; USER=svc-9" },
    });
  });

  it("gives nothing for the same text from another program", () => {
    for (const message of [
      `svc-01 : ${COMMAND}`,
      "new user: name=ops1, UID=1001",
      "add 'ops1' to group 'sudo'",
      "delete user 'ops1'",
      "FAILED SU (to root) ops1 on pts/0",
    ])
      expect(localAccountNames("appd", message), message).toBeNull();
  });

  it("reads hostile lines of 64,000 characters in linear time", () => {
    const fill = (text: string) => text.repeat(Math.ceil(64_000 / text.length));
    const lines: [string, string][] = [
      ["sudo", fill("a1 : ")],
      ["sudo", `${fill("a1 : ")} ; COMMAND=/bin/x`],
      ["sudo", `svc-01 : ${fill("; USER=")}`],
      ["sudo", `pam_unix(sudo:session): session opened for user ${fill("a1 by ")}`],
      ["sudo", `pam_unix(sudo:session): session opened for user ${fill("a1 by (uid=1)")}`],
      ["su", `(to root) ${fill("a1 on ")}`],
      ["su", `FAILED su for ${fill("a1 by ")}`],
      ["useradd", `new user: name=${fill("a1")}`],
      ["usermod", `add '${fill("a1' to group ")}`],
      ["sshd", `error: PAM: ${fill("a for")}`],
      ["sshd", `User ${fill("from a1 not allowed because ")}`],
      ["sshd", `Connection closed by invalid user ${fill("a1 port 1 ")}`],
      ["sssd", `pam_sss(a:b): received for user ${fill("a1: 7 (")}`],
    ];
    const start = performance.now();
    for (const [app, message] of lines) signInNames(app, message);
    expect(performance.now() - start).toBeLessThan(1000);
  });
});

// #4251: the command of a `sudo` line, when it has a number.
describe("localAccountNames: sudo commands", () => {
  const sudo = (account: string, rest: string) => `${account} : TTY=pts/1 ; PWD=/srv/7 ; USER=root ; ${rest}`;

  it("returns a command with a number, also when no name has one", () => {
    const message = sudo("dana", "COMMAND=/usr/bin/ssh 10.0.0.1");
    expect(localAccountNames("sudo", message)).toMatchObject({
      account: { text: "dana" },
      other: "root",
      command: { text: "/usr/bin/ssh 10.0.0.1", before: message.slice(0, message.indexOf("/usr/bin")) },
    });
  });

  it("keeps the environment that the user set in the command", () => {
    const names = localAccountNames("sudo", sudo("dana", "ENV=A=1 ; COMMAND=/usr/bin/id"));
    expect(names?.command?.text).toBe("ENV=A=1 ; COMMAND=/usr/bin/id");
  });

  it("gives no command without a number, and reads nothing for another program", () => {
    expect(localAccountNames("sudo", sudo("svc-01", "COMMAND=/usr/bin/id"))?.command).toBeUndefined();
    expect(localAccountNames("sudo", sudo("dana", "COMMAND=/usr/bin/id"))).toBeNull();
    for (const message of ["Successful su for svc-01 by root", "+ pts/0 svc-01:root"])
      expect(localAccountNames("backup", message), message).toBeNull();
  });
});
