import { describe, it, expect } from "vitest";
import { printedSecrets } from "../../src/analysis/printedSecrets.js";
import {
  fakeAppSecret,
  fakeCertDer,
  fakePemBase64,
  fakePfxBer,
  fakePfxDer,
  fakeTicket,
  fakeToken,
  ordinaryBase64,
  wrap,
} from "../helpers/printedSecretSamples.js";
import { expectLinearScan } from "../helpers/growth.js";

// #4162: which secrets a printed line holds. Fake values, built at run time.

const kinds = (line: string) => printedSecrets(line).map((s) => [s.kind, s.severity, s.mitre[0]]);
const awsKeyId = (tail: string) => ["AK", "IA", "FAKEFAKEFAKE", tail].join("");
const dbUri = (pw: string) => ["post", "gres://app:", pw, "@db.example.com/x"].join("");

describe("printedSecrets: what is a secret", () => {
  it("names each kind with its grade and technique", () => {
    expect(kinds(fakeToken())).toEqual([["jwt", "Medium", "T1552.001"]]);
    expect(kinds(`secretText : ${fakeAppSecret()}`)).toEqual([["entra_app_secret", "Medium", "T1552.001"]]);
    expect(kinds(awsKeyId("WXYZ"))).toEqual([["aws_iam", "Medium", "T1552.001"]]);
    expect(kinds(fakePfxDer())).toEqual([["certificate_file", "Medium", "T1552.004"]]);
    expect(kinds(fakePfxBer())).toEqual([["certificate_file", "Medium", "T1552.004"]]);
    expect(kinds(`  ${fakeTicket()}`)).toEqual([["kerberos_ticket", "High", "T1558"]]);
  });

  it.each(["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "])("reads a base64 %sPRIVATE KEY", (type) => {
    expect(kinds(fakePemBase64(`${type}PRIVATE KEY`))).toEqual([["private_key", "Medium", "T1552.004"]]);
  });

  it.each([31, 34])("reads an application secret with %i characters after the mark", (n) => {
    expect(kinds(fakeAppSecret(1, n))).toEqual([["entra_app_secret", "Medium", "T1552.001"]]);
  });

  it.each([64, 76, 80])("needs only the first line of a value wrapped at %i characters", (width) => {
    for (const value of [fakePfxDer(), fakePfxBer(), fakeTicket(), fakePemBase64("RSA PRIVATE KEY")])
      expect(wrap(value, width).map((l) => printedSecrets(l).length)).toEqual([
        1,
        ...wrap(value, width)
          .slice(1)
          .map(() => 0),
      ]);
  });

  // #4176: the client key of a Kubernetes login file, in each form a transcript shows it.
  const CLIENT_KEY = ["kube_client_key", "High", "T1552.001"];
  const clientKeyLines = (key: string): Array<[string, string]> => [
    ["YAML", `    client-key-data: ${key}`],
    ["an equals sign", `client-key-data=${key}`],
    ["a quoted value after an equals sign", `client-key-data = "${key}"`],
    ["JSON", `"client-key-data": "${key}"`],
    ["one-line JSON", `{"users":[{"name":"a","user":{"client-key-data":"${key}"}}]}`],
    ["a PowerShell property list", `client-key-data${" ".repeat(9)}: ${key}`],
    ["JSON inside a JSON string", `{"file":"{\\"client-key-data\\":\\"${key}\\"}"}`],
    ["the first line of a wrapped value", `client-key-data: ${key.slice(0, 64)}`],
  ];

  it.each(clientKeyLines(fakePemBase64("EC PRIVATE KEY")))(
    "names a Kubernetes client key once, and as nothing else: %s",
    (_name, line) => expect(kinds(line)).toEqual([CLIENT_KEY]),
  );

  it("gives one client key one id in every form", () => {
    const whole = clientKeyLines(fakePemBase64("RSA PRIVATE KEY")).slice(0, -1);
    expect(new Set(whole.flatMap(([, line]) => printedSecrets(line).map((s) => s.id))).size).toBe(1);
  });

  it("reads another private key beside a client key as a private key", () => {
    const [key, other] = [fakePemBase64("EC PRIVATE KEY"), fakePemBase64("PRIVATE KEY", 2)];
    expect(kinds(`{"client-key-data":"${key}","other":"${other}"}`).sort()).toEqual([
      CLIENT_KEY,
      ["private_key", "Medium", "T1552.004"],
    ]);
    expect(kinds(`tls.key: ${key}`)).toEqual([["private_key", "Medium", "T1552.004"]]);
  });
});

describe("printedSecrets: what is not", () => {
  it.each([
    ["ordinary base64", ordinaryBase64()],
    ["a PEM certificate", fakePemBase64("CERTIFICATE")],
    ["a DER certificate", fakeCertDer()],
    ["a public key", fakePemBase64("PUBLIC KEY")],
    ["a Kubernetes client certificate", `client-certificate-data: ${fakePemBase64("CERTIFICATE")}`],
    ["a client key kubectl left out", "client-key-data: DATA+OMITTED"],
    ["a client key kubectl hid", "client-key-data: REDACTED"],
    ["PowerShell's own error echo", "+ $secret = Invoke-RestMethod -Uri https://api.example.com/V1/x"],
    ["a password field", "Password : Sup3r-Fake-Value99"],
    ["a masked key id", ["AK", "IA", "X".repeat(16)].join("")],
    ["a masked application secret", ["abc", "8", "Q~", "x".repeat(34)].join("")],
    ["a head alone", fakePfxBer().slice(0, 20)],
    ["a head inside other base64", `QUJD${fakePfxDer()}`],
    ["an empty line", ""],
  ])("%s", (_name, line) => expect(printedSecrets(line)).toEqual([]));
});

describe("printedSecrets: the id", () => {
  it("is the same for one value and different for another, and never shows the value", () => {
    const [a] = printedSecrets(`first ${fakeToken(1)}`);
    const [b] = printedSecrets(`again ${fakeToken(1)} end`);
    const [c] = printedSecrets(fakeToken(2));
    expect(a.id).toMatch(/^[0-9a-f]{64}$/);
    expect(b.id).toBe(a.id);
    expect(c.id).not.toBe(a.id);
    expect(JSON.stringify([a, b, c])).not.toContain("eyJ");
  });

  it("gives a value printed twice on one line once, and two values twice", () => {
    expect(printedSecrets(`${fakeToken(1)} ${fakeToken(1)}`)).toHaveLength(1);
    expect(printedSecrets(`${fakeToken(1)} ${fakeToken(2)}`)).toHaveLength(2);
  });

  it("gives a database address no id: a digest of its password could be guessed", () => {
    const [one] = printedSecrets(dbUri("Fake-pw-1"));
    const [two] = printedSecrets(dbUri("Fake-pw-2"));
    expect(one).toEqual(two);
    expect(one).toMatchObject({ kind: "db_uri", id: "" });
  });

  it("names a database address without a user name once, and never its password (#4236)", () => {
    const address = (pw: string) => ["redis://:", pw, "@cache.example.com:6379"].join("");
    const found = printedSecrets(`${address("Fake-pw-1")} ${address("Fake-pw-2")}`);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ kind: "db_uri", severity: "Medium", id: "" });
    expect(JSON.stringify(found)).not.toContain("Fake-pw");
    expect(printedSecrets(address("${REDIS_PASSWORD}"))).toEqual([]);
  });
});

describe("printedSecrets: cost", () => {
  it("stays linear on long lines of base64 and near misses", () => {
    expectLinearScan("base64", (n) => printedSecrets("QUJD".repeat(n)), 20_000);
    expectLinearScan("certificate heads", (n) => printedSecrets("MIACAQMwg.".repeat(n)), 8_000);
    expectLinearScan("application secret heads", (n) => printedSecrets("abc8Q~".repeat(n)), 8_000);
    expectLinearScan("blanks", (n) => printedSecrets(" ".repeat(n)), 20_000);
    expectLinearScan("client key names", (n) => printedSecrets("client-key-data : ".repeat(n)), 4_000);
    expectLinearScan(
      "client key heads",
      (n) => printedSecrets(`client-key-data${" ".repeat(32)}:${" ".repeat(32)}LS0tLS1CRUdJTi `.repeat(n)),
      1_000,
    );
  });
});
