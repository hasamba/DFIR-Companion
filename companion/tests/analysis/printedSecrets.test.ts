import { describe, it, expect } from "vitest";
import { PrivateKeyTextScan, printedSecrets } from "../../src/analysis/printedSecrets.js";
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
import { KEY_HEADERS, pemKey, puttyKey, shownKeyLines } from "./cutMaskingFixtures.js";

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

// #4254: a private key printed as text, one line of the file per output line.
describe("PrivateKeyTextScan", () => {
  /** The keys these lines show, each with the number of its first line. */
  const scan = (lines: readonly string[]) => {
    const keys = new PrivateKeyTextScan<{ at: number }>();
    return [...lines.flatMap((line, at) => keys.read(line, () => ({ at }))), ...keys.end()];
  };
  const DASHES = "-".repeat(5);
  const mark = (word: string, what = "PRIVATE KEY") => `${DASHES}${word} ${what}${DASHES}`;
  const PEM = ["RSA ", "EC ", "", "OPENSSH ", "ENCRYPTED "].map((type) => `${type}PRIVATE KEY`);
  const KINDS: [string, string[]][] = [
    ...[...PEM, "PGP PRIVATE KEY BLOCK", "SSH2 ENCRYPTED PRIVATE KEY"].map((what): [string, string[]] => [
      what,
      pemKey(what, 25, KEY_HEADERS[what]),
    ]),
    ["PuTTY", puttyKey().lines],
    ["encrypted PuTTY", puttyKey({ encrypted: true }).lines],
  ];

  it.each(KINDS)("reports a %s key once, at its first line, and never the key", (_name, lines) => {
    const at = lines.findIndex((l) => /BEGIN |^Private-Lines/.test(l));
    const found = scan(["before", ...lines, "after"]);
    expect(found).toEqual([
      {
        kind: "private_key",
        label: "private key",
        severity: "Medium",
        mitre: ["T1552.004"],
        id: expect.stringMatching(/^[0-9a-f]{64}$/),
        at: at + 1,
      },
    ]);
    expect(shownKeyLines(JSON.stringify(found), lines)).toEqual([]);
  });

  it.each(KINDS)("gives a %s key that is indented the same id", (_name, lines) => {
    const [key] = scan(lines);
    expect(scan(lines.map((l) => `      ${l}  `))[0].id).toBe(key.id);
  });

  it("reports a key that was cut, also as the last output", () => {
    for (const lines of [pemKey().slice(0, 6), pemKey("EC PRIVATE KEY", 1).slice(0, 2)]) {
      expect(scan(lines)).toHaveLength(1);
      expect(scan([...lines, "PS error text"])).toHaveLength(1);
    }
  });

  it("reads a key on one line: JSON with written-out line ends, and a variable with spaces", () => {
    const lines = pemKey("PRIVATE KEY", 25);
    const [{ id }] = scan(lines);
    for (const text of [
      `  "private_key": "${lines.join("\\n")}\\n",`,
      `{"file":"{\\"private_key\\":\\"${lines.join("\\\\n")}\\"}"}`,
      `KEY=${lines.join(" ")}`,
      `key ${lines.join("\\r\\n")} end`,
    ])
      expect(scan([text]).map((k) => k.id)).toEqual([id]);
    const cut = `"private_key": "${lines.join("\\n").slice(0, 300)}...`;
    expect(scan([cut])).toHaveLength(1);
  });

  it("reads a key with its own headers on one line", () => {
    const what = "RSA PRIVATE KEY";
    const lines = pemKey(what, 25, KEY_HEADERS[what]);
    const [{ id }] = scan(lines);
    for (const text of [lines.join("\\n"), lines.join(" ")])
      expect(scan([text]).map((k) => k.id)).toEqual([id]);
  });

  it("keeps two keys apart, also with one first row, and gives one key one id", () => {
    const [a, b] = [pemKey("OPENSSH PRIVATE KEY", 12), pemKey("OPENSSH PRIVATE KEY", 12, [], 5)];
    b[1] = a[1]; // the first row of an OpenSSH key says only its format
    const found = scan([...a, ...b, ...a]);
    expect(found.map((k) => k.at)).toEqual([0, a.length, a.length + b.length]);
    expect(found[0].id).not.toBe(found[1].id);
    expect(found[2].id).toBe(found[0].id);
    expect(scan([`[${JSON.stringify(a.join("\n"))},${JSON.stringify(b.join("\n"))}]`])).toHaveLength(2);
  });

  it("a key that has no end does not take the first line of the next one", () => {
    const [a, b] = [pemKey("RSA PRIVATE KEY", 12).slice(0, 5), pemKey("EC PRIVATE KEY", 3, [], 9)];
    expect(scan([...a, ...b]).map((k) => k.at)).toEqual([0, a.length]);
  });

  it.each<[string, string[]]>([
    ["a certificate", pemKey("CERTIFICATE", 20)],
    ["a public key", pemKey("PUBLIC KEY", 6)],
    ["the public rows of a PuTTY key", puttyKey().lines.slice(0, 9)],
    [
      "first lines only, from a search",
      [`C:\\k\\a.pem:1:${mark("BEGIN")}`, `C:\\k\\b.pem:1:${mark("BEGIN")}`],
    ],
    ["a first line and other output", [mark("BEGIN"), "done", ...ordinaryBase64().match(/.{1,64}/g)!]],
    ["a sentence after the mark", [`${mark("BEGIN")} marks the start of the file that holds the server key`]],
    ["a placeholder", [mark("BEGIN"), "YOUR_KEY_TEXT_GOES_HERE", mark("END")]],
    ["a placeholder on one line", [`${mark("BEGIN")}\\n...\\n${mark("END")}`]],
    ["rows of one character", [mark("BEGIN"), "x".repeat(64), "x".repeat(64), mark("END")]],
    ["a short piece", [mark("BEGIN"), "QUJD".repeat(9)]],
    ["base64 alone", ordinaryBase64().match(/.{1,64}/g) ?? []],
  ])("reports nothing for %s", (_name, lines) => expect(scan(lines)).toEqual([]));

  it("stays linear on long lines", () => {
    const begin = mark("BEGIN");
    expectLinearScan("dashes", (n) => scan(["-".repeat(n)]), 20_000);
    expectLinearScan("first lines", (n) => scan([begin.repeat(n)]), 2_000);
    expectLinearScan("half first lines", (n) => scan([`${DASHES}BEGIN `.repeat(n)]), 4_000);
    expectLinearScan("key text", (n) => scan([begin + "QUJD".repeat(n)]), 20_000);
    expectLinearScan("backslashes", (n) => scan([begin + "\\".repeat(n)]), 20_000);
    expectLinearScan("blanks", (n) => scan([begin + " ".repeat(n) + mark("END")]), 20_000);
    expectLinearScan(
      "rows",
      (n) => scan([begin, ...Array.from({ length: n }, () => "QUJD".repeat(16))]),
      4_000,
    );
  });
});
