// #4223: what an SSH or PAM sign-in line names: the caller's address or host name, the account, and the
// local account that acts. Synthetic data only.
import { describe, expect, it } from "vitest";
import { signInNames } from "../../src/analysis/signInNames.js";

const A = "203.0.113.10";
const PAM = "authentication failure; logname= uid=0 euid=0 tty=ssh";

describe("signInNames: the account", () => {
  it.each([
    ["sshd", `Failed password for ops1 from ${A} port 41022 ssh2`],
    ["sshd", `Failed password for invalid user ops1 from ${A} port 41022 ssh2`],
    ["sshd", `Failed keyboard-interactive/pam for illegal user ops1 from ${A} port 41022 ssh2`],
    ["sshd-session", `Accepted publickey for ops1 from ${A} port 41022 ssh2: ED25519 SHA256:abc`],
    ["sshd", `Invalid user ops1 from ${A} port 41022`],
    ["sshd", `Invalid user ops1 from ${A}`],
    ["sshd", `error: maximum authentication attempts exceeded for ops1 from ${A} port 4 ssh2 [preauth]`],
    ["sshd", `Disconnecting invalid user ops1 ${A} port 4: Too many authentication failures [preauth]`],
    ["sshd", `Disconnecting authenticating user ops1 ${A} port 4: Too many authentication failures`],
    ["sshd", `error: PAM: Authentication failure for illegal user ops1 from ${A}`],
    ["sshd", `message repeated 5 times: [ Failed password for ops1 from ${A} port 41022 ssh2]`],
    ["sshd", "Failed password for ops1 from 127.0.0.1 port 41022 ssh2"],
    ["sshd", "Failed password for ops1 from UNKNOWN port 65535 ssh2"],
    ["sshd", `pam_unix(sshd:auth): ${PAM} ruser= rhost=${A}  user=ops1`],
    ["sshd", `message repeated 2 times: [ pam_unix(sshd:auth): ${PAM} ruser= rhost=${A}  user=ops1]`],
    ["sshd", `PAM 2 more authentication failures; logname= uid=0 tty=ssh ruser= rhost=${A}  user=ops1`],
    ["vsftpd", `pam_unix(vsftpd:auth): ${PAM} ruser=ops1 rhost=${A}`],
    // #4239
    ["sshd", `Connection closed by invalid user ops1 ${A} port 41022 [preauth]`],
    ["sshd", `Connection reset by invalid user ops1 ${A} port 41022 [preauth]`],
    ["sshd", `Disconnected from invalid user ops1 ${A} port 41022 [preauth]`],
    ["sshd", `Connection closed by authenticating user ops1 ${A} port 41022 [preauth]`],
    ["sshd", `message repeated 2 times: [ Connection closed by invalid user ops1 ${A} port 4 [preauth]]`],
    ["sshd", `Postponed keyboard-interactive for invalid user ops1 from ${A} port 41022 ssh2 [preauth]`],
    ["sshd", `error: PAM: User not known to the underlying module for illegal user ops1 from ${A}`],
    ["sshd", `error: PAM: Have exhausted maximum number of retries for service for ops1 from ${A}`],
    ["sshd", `User ops1 from ${A} not allowed because not listed in AllowUsers`],
    ["sshd", "User ops1 not allowed because account is locked"],
    ["sshd", "input_userauth_request: invalid user ops1 [preauth]"],
    ["sshd", "fatal: Access denied for user ops1 by PAM account configuration [preauth]"],
    ["sshd", "pam_sss(sshd:auth): received for user ops1: 7 (Authentication failure)"],
    ["sshd", "pam_sss(sshd:account): received for user ops1: 6 (Permission denied)"],
    ["vsftpd", "message repeated 2 times: [ pam_sss(vsftpd:auth): received for user ops1: 10 (Unknown)]"],
  ])("%s: %s", (app, message) => {
    expect(signInNames(app, message)?.account?.text).toBe("ops1");
  });

  it("reads the caller's text up to the last caller", () => {
    const line = `Failed password for invalid user x from 10.0.0.1 port 1 from ${A} port 41022 ssh2`;
    const names = signInNames("sshd", line);
    expect(names?.account?.text).toBe("x from 10.0.0.1 port 1");
    expect(names?.address).toBe(A);
  });

  it.each([
    ["Connection closed by invalid user x 10.0.0.1 port 1 203.0.113.10 port 4", "x 10.0.0.1 port 1", A],
    [
      `User x from 10.0.0.1 not allowed because from ${A} not allowed because not listed in AllowUsers`,
      "x from 10.0.0.1 not allowed because",
      A,
    ],
    ["input_userauth_request: invalid user x from 10.0.0.1 port 1 [preauth]", "x from 10.0.0.1 port 1", ""],
    [`error: PAM: Authentication failure for x for y from ${A}`, "x for y", A],
  ])("takes no address that the caller wrote: %s (#4239)", (line, account, address) => {
    expect(signInNames("sshd", line)).toMatchObject({ account: { text: account }, address });
  });

  it("gives none for an empty account, and no names for another line", () => {
    for (const message of [
      `Invalid user  from ${A} port 41022`,
      `Failed password for invalid user  from ${A} port 41022 ssh2`,
      `pam_unix(sshd:auth): ${PAM} ruser= rhost=${A} `,
      `Connection closed by invalid user  ${A} port 41022 [preauth]`,
    ]) {
      expect(signInNames("sshd", message)?.address, message).toBe(A);
      expect(signInNames("sshd", message)?.account, message).toBeUndefined();
    }
    expect(signInNames("kernel", `[UFW BLOCK] IN=eth0 SRC=${A} DST=192.0.2.1 SPT=4`)).toBeNull();
    expect(signInNames("sshd", `Connection closed by ${A} port 41022 [preauth]`)).toBeNull();
    expect(signInNames("appd", `login failed user=ops1 port=41022`)).toBeNull();
  });

  it("names the local account that acts only when PAM gives no caller", () => {
    const su = (rhost: string) => `pam_unix(su:auth): ${PAM} ruser=ops1 rhost=${rhost}  user=root`;
    expect(signInNames("su", su(""))).toMatchObject({ account: { text: "root" }, actor: "ops1" });
    expect(signInNames("su", su(A))?.actor).toBeUndefined();
  });
});

describe("signInNames: a host name as the caller", () => {
  it.each([
    ["sshd", `pam_unix(sshd:auth): ${PAM} ruser= rhost=Host-17.example.net  user=dana`],
    ["sshd", "error: PAM: Authentication failure for dana from Host-17.example.net"],
    ["sshd", "User dana from Host-17.example.net not allowed because listed in DenyUsers"],
  ])("%s: %s", (app, message) => {
    const names = signInNames(app, message);
    expect(names).toMatchObject({ address: "", hostName: { text: "Host-17.example.net" } });
    expect(names?.keyText).toBe(message);
  });

  it("gives none for a name without a number, for UNKNOWN and for an address", () => {
    for (const rhost of ["gateway.example.net", "UNKNOWN", "127.0.0.1", A, "::1"])
      expect(
        signInNames("sshd", `pam_unix(sshd:auth): ${PAM} ruser= rhost=${rhost}  user=dana`)?.hostName,
        rhost,
      ).toBeUndefined();
  });
});

// #4251: what older SSH servers write when a client had too many authentication failures.
describe("signInNames: older sshd disconnects", () => {
  const LEAD = "Disconnecting: Too many authentication failures for ";

  it.each([
    `${LEAD}svc-01 [preauth]`,
    `${LEAD}svc-01`,
    `error: ${LEAD}svc-01 [preauth]`,
    `message repeated 3 times: [ ${LEAD}svc-01 [preauth]]`,
  ])("reads the account of a line with no caller: %s", (message) => {
    expect(signInNames("sshd", message)).toMatchObject({ address: "", account: { text: "svc-01" } });
  });

  it("gives nothing for an empty account", () => {
    expect(signInNames("sshd", `${LEAD} [preauth]`)).toBeNull();
  });

  it.each(["", "invalid user "])("reads the account and the address of the 6.7 line: %s", (word) => {
    const message = `${LEAD}${word}svc-01 from 203.0.113.9 port 4 ssh2 [preauth]`;
    expect(signInNames("sshd", message)).toMatchObject({
      address: "203.0.113.9",
      account: { text: "svc-01" },
      keyText: `${LEAD}${word}svc-01 from <address> ssh2 [preauth]`,
    });
  });
});
