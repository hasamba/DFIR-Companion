import { describe, it, expect } from "vitest";
import { expectLinearScan } from "../helpers/growth.js";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { isSecretKey } from "../../src/analysis/anonSecretKeys.js";
import {
  fakeAppSecret,
  fakeCertDer,
  fakePemBase64,
  fakePfxBer,
  fakePfxDer,
  fakeTicket,
  ordinaryBase64,
  wrap,
} from "../helpers/printedSecretSamples.js";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// Every fixture secret is assembled at runtime from a split vendor prefix and a word-like body, so
// the repo's secret scanners never see a vendor-shaped literal in this file.
const body = (n: number, alphabet = "FakeValueForTests") =>
  alphabet.repeat(Math.ceil(n / alphabet.length)).slice(0, n);
const join = (...parts: string[]) => parts.join("");
const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");

const SHA256 = "2eeba4c80a6f91f06784c0c699512c22ff132233c71af336a423414cc84f574a";
const SHA1 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";
const MD5 = "5d41402abc4b2a76b9719d911017c592";

describe("redactSecretText — vendor shapes", () => {
  const vendor: [string, string][] = [
    ["AWS ASIA key id", join("AS", "IA", "FAKEFAKEFAKEFAKE")],
    ["AWS ACCA key id", join("AC", "CA", "FAKEFAKEFAKEFAKE")],
    ["GitHub fine-grained token", join("github", "_pat_", body(30))],
    ["Google API key", join("AI", "za", body(35))],
    ["Stripe live key", join("sk", "_live_", body(24))],
    ["Stripe restricted test key", join("rk", "_test_", body(24))],
    ["OpenAI project key", join("sk", "-proj-", body(30))],
    ["Anthropic key", join("sk", "-ant-", body(30))],
    ["OpenAI legacy key", join("sk", "-", body(40))],
    ["SendGrid key", join("SG", ".", body(16), ".", body(20))],
    ["npm token", join("npm", "_", body(36))],
  ];
  it.each(vendor)("redacts a %s", (_name, secret) => {
    const out = redactSecretText(`found ${secret} in config`);
    expect(out).toBe(`found ${PH} in config`);
  });

  it("redacts a Twilio SID only beside a Twilio label", () => {
    const sid = join("AC", "0123456789abcdef0123456789ABCDEF");
    expect(redactSecretText(`twilio client sid ${sid}`)).toBe(`twilio client sid ${PH}`);
    expect(redactSecretText(`AccountSid=${sid}`)).toBe(`AccountSid=${PH}`);
    // On its own the shape is just hex — it must survive.
    expect(redactSecretText(`blob ${sid} end`)).toBe(`blob ${sid} end`);
  });

  it("keeps the Slack webhook host and redacts its path", () => {
    const path = `${body(9)}/${body(11)}/${body(24)}`;
    expect(redactSecretText(`POST https://hooks.slack.com/services/${path}?x=1 done`)).toBe(
      `POST https://hooks.slack.com/services/${PH}?x=1 done`,
    );
  });

  it("redacts an Azure SAS signature only in a query that carries the SAS version", () => {
    const sas = `https://acct.blob.example.com/c/f.zip?sv=2022-11-02&sp=r&sig=${body(43)}&se=2026`;
    expect(redactSecretText(sas)).toBe(
      `https://acct.blob.example.com/c/f.zip?sv=2022-11-02&sp=r&sig=${PH}&se=2026`,
    );
    const other = `https://example.com/dl?sig=${body(20)}&id=7`;
    expect(redactSecretText(other)).toBe(other);
  });
});

describe("redactSecretText — auth schemes", () => {
  it("redacts a bare Basic credential that decodes to user:pass", () => {
    const cred = b64("analyst:hunter2hunter2");
    expect(redactSecretText(`hdr Basic ${cred} x`)).toBe(`hdr Basic ${PH} x`);
  });
  it("keeps prose that only looks like a Basic or Bearer header", () => {
    expect(redactSecretText("Basic authentication failed for user")).toBe(
      "Basic authentication failed for user",
    );
    expect(redactSecretText("Authorization: Basic authentication failed")).toBe(
      "Authorization: Basic authentication failed",
    );
    expect(redactSecretText("uses bearer authentication only")).toBe("uses bearer authentication only");
  });
  it("keeps the scheme and redacts the credential under an Authorization key", () => {
    expect(redactSecretText("Authorization: Bearer OpaqueLettersOnlyToken")).toBe(
      `Authorization: Bearer ${PH}`,
    );
    expect(redactSecretText('{"authorization":"Negotiate YIIFakeBlob=="}')).toBe(
      `{"authorization":"Negotiate ${PH}"}`,
    );
  });
  it("redacts a bare Bearer token that carries a digit or symbol", () => {
    expect(redactSecretText("curl -H Bearer fake.token-value_123 url")).toBe(`curl -H Bearer ${PH} url`);
  });
});

describe("redactSecretText — command-line flags", () => {
  it.each([
    ["bare", "tool --password hunter2 --verbose", `tool --password ${PH} --verbose`],
    ["equals", "tool --api-key=hunter2key run", `tool --api-key=${PH} run`],
    ["double quoted", 'tool --password "two words" run', `tool --password "${PH}" run`],
    ["single quoted", "tool --client-secret 'two words' run", `tool --client-secret '${PH}' run`],
    ["escaped quote", 'tool --token "a\\"b c" run', `tool --token "${PH}" run`],
    ["short value", "tool --password abc", `tool --password ${PH}`],
    ["shell punctuation", "tool --token abc123;whoami", `tool --token ${PH};whoami`],
  ])("redacts a %s flag value", (_name, input, expected) => {
    expect(redactSecretText(input)).toBe(expected);
  });
  it("does not treat the next option as the value", () => {
    expect(redactSecretText("tool --password --interactive")).toBe("tool --password --interactive");
  });
});

describe("redactSecretText — secret-named keys", () => {
  it.each([
    ["snake-case key", "client_secret=hunter2hunter2 next", `client_secret=${PH} next`],
    ["prefixed key", "my_password=hunter2 next", `my_password=${PH} next`],
    ["AWS secret key", "aws_secret_access_key = FakeAwsSecretValue", `aws_secret_access_key = ${PH}`],
    ["dotted key", "db.Password: hunter2", `db.Password: ${PH}`],
    ["Python repr", "{'accessToken': 'abc def'}", `{'accessToken': '${PH}'}`],
    ["connection string", 'connectionString="Server=x;Password=y"', `connectionString="${PH}"`],
    ["quoted none", '{"password":"none"}', `{"password":"${PH}"}`],
  ])("redacts a %s", (_name, input, expected) => {
    expect(redactSecretText(input)).toBe(expected);
  });

  it("keeps JSON parseable and redacts numeric, array and nested values", () => {
    const input = JSON.stringify({
      user: "analyst",
      password: 12345,
      apiKey: "hunter2",
      recoveryCodes: ["aaa111", "bbb222"],
      credentials: { username: "svc", secret: "hunter2" },
      enabled: true,
    });
    const out = redactSecretText(input);
    const parsed = JSON.parse(out);
    expect(parsed.user).toBe("analyst");
    expect(parsed.password).toBe(PH);
    expect(parsed.apiKey).toBe(PH);
    expect(parsed.recoveryCodes).toEqual([PH, PH]);
    expect(parsed.credentials).toEqual({ username: "svc", secret: PH });
    expect(parsed.enabled).toBe(true);
    expect(out).not.toMatch(/hunter2|12345|aaa111|bbb222/);
  });

  it("finds a credential nested inside a non-secret field", () => {
    expect(redactSecretText('message="login password=hunter2 ok"')).toBe(`message="login password=${PH} ok"`);
    expect(redactSecretText('{"log":"{\\"password\\":\\"hunter2\\",\\"u\\":\\"x\\"}"}')).toBe(
      `{"log":"{\\"password\\":\\"${PH}\\",\\"u\\":\\"x\\"}"}`,
    );
  });

  it("redacts a truncated quoted value to the end of the line", () => {
    expect(redactSecretText('{"password":"hunter2 and the rest\nnext line')).toBe(
      `{"password":"${PH}\nnext line`,
    );
  });

  it("keeps unquoted flag values", () => {
    expect(redactSecretText("password=false token: null")).toBe("password=false token: null");
  });
});

describe("isSecretKey", () => {
  it.each(["passwordResetToken", "storageSecret", "accountPassword", "clientSecret", "pwdHash", "X-Api-Key"])(
    "treats %s as a secret",
    (k) => expect(isSecretKey(k)).toBe(true),
  );
  it.each([
    "passwordLastSet",
    "PasswordNeverExpires",
    "PasswordNotRequired",
    "credentialDumpPath",
    "privateKeyFile",
    "secretName",
    "Signature",
    "auth",
    "SHA256",
    "Hashes",
    "message",
  ])("treats %s as metadata, not a secret", (k) => expect(isSecretKey(k)).toBe(false));
});

describe("redactSecretText — forensic evidence survives", () => {
  it("keeps file hashes, SIDs, IPs and detection names", () => {
    const line = [
      `Hashes: SHA256=${SHA256},SHA1=${SHA1},MD5=${MD5}`,
      "Signature: Trojan:Win32/Emotet.A",
      "passwordLastSet: 2026-01-02T03:04:05Z",
      "PasswordNeverExpires: True",
      "User SID S-1-5-21-1111111111-2222222222-3333333333-1001 from 10.1.2.3 and fe80::1",
      `md5 ${MD5} beside the word password`,
    ].join("\n");
    expect(redactSecretText(line)).toBe(line);
  });

  it("scans adversarial text in linear time", () => {
    const bait = (n: number) => `"password":"${"\\\\".repeat(n)}` + ` password= ${" ".repeat(n)}`;
    // Shared growth harness (tests/helpers/growth.ts, from loadTest): CPU time, batched, best-of-3,
    // after a full-size warm-up. Over an 8x input, linear costs ~8x and quadratic ~64x; the limit is
    // 32x the baseline + 25 CPU-ms, so timer grain and runner load cannot fail it (#2444).
    expectLinearScan("redactSecretText", (n) => redactSecretText(bait(n).repeat(20)), 2000);
  });

  // #2967: a long run of URL-scheme characters with no "://" (a word, or dotted words with no
  // space between them) was rescanned from every start inside it by the userinfo pattern.
  it("scans a long run of scheme characters in linear time", () => {
    const pw = ["hunter2", "fake"].join("-");
    const runs = (n: number) => Array.from({ length: n }, (_, i) => `q${i}.w${i}`);
    expectLinearScan("letter run", (n) => redactSecretText(`${"a".repeat(n)} token=${pw} end`), 40000);
    expectLinearScan("dotted run", (n) => redactSecretText(`token=${pw} ${runs(n).join("")} e`), 4000);
  });

  it("still redacts a URL password after any lead-in to the scheme", () => {
    const pw = ["hunter2", "fake"].join("-");
    for (const lead of ["", "x", "1", "9.", "-+", "aa1-", "a".repeat(300), "a".repeat(300) + "1"]) {
      for (const scheme of ["https", "svn+ssh", "a1.b-c"]) {
        const url = `${lead}${scheme}://svc:${pw}@db.example.test/x`;
        expect(redactSecretText(`go ${url} ok`)).toBe(`go ${url.replace(pw, PH)} ok`);
      }
    }
    const two = `a://u:${pw}@h.test://v:${pw}@k.test`;
    expect(redactSecretText(two)).toBe(two.split(pw).join(PH));
  });
});

describe("anonymizer — secrets win over tokenizing", () => {
  const ALL_ON: AnonPolicy["categories"] = {
    IP: true,
    EMAIL: true,
    USER: true,
    HOST: true,
    DOMAIN: true,
    PATH: true,
    CMD: true,
    REG: true,
    CARD: true,
    PHONE: true,
    NATID: true,
  };
  const policy: AnonPolicy = { enabled: true, redactSecrets: true, maskPublicIps: false, categories: ALL_ON };

  it("never mints a reversible token for a secret that is also a custom entity", () => {
    const known: KnownEntities = {
      hosts: ["REDACTED_SECRET"],
      accounts: [],
      internalDomains: [],
      custom: [{ value: "hunter2hunter2", category: "OTHER" }],
    };
    const a = createAnonymizer(policy, known);
    const out = a.apply("db password=hunter2hunter2 on host WS01");
    expect(out).toContain(`password=${PH}`);
    expect(a.restore(out)).not.toContain("hunter2hunter2");
    expect(a.discoveries().map((d) => d.value)).not.toContain("hunter2hunter2");
    expect(a.apply(out)).toBe(out); // idempotent
  });

  it("strips a forged sentinel instead of turning it into a placeholder", () => {
    const a = createAnonymizer(
      { ...policy, redactSecrets: false },
      { hosts: [], accounts: [], internalDomains: [] },
    );
    expect(a.apply("xy")).toBe("xy");
  });
});

describe("redactSecretText — pretty-printed and nested values", () => {
  it("redacts across newlines around a JSON separator", () => {
    expect(redactSecretText('{"password":\n      "hunter2hunter2"}')).toBe(`{"password":\n      "${PH}"}`);
    expect(redactSecretText('{"password"\n  : "hunter2hunter2"}')).toBe(`{"password"\n  : "${PH}"}`);
  });

  it("does not take the next line for an unquoted prompt", () => {
    expect(redactSecretText("Enter password:\nconnection closed")).toBe("Enter password:\nconnection closed");
  });

  it("redacts every value in a multi-line or nested secret array", () => {
    const pretty = JSON.stringify({ tokens: ["firstCredential1", "secondCredential2"] }, null, 2);
    expect(JSON.parse(redactSecretText(pretty))).toEqual({ tokens: [PH, PH] });
    const nested = '{"tokens":[{"value":"opaqueCredential123"},"secondCredential456",["third789"]],"u":"x"}';
    expect(JSON.parse(redactSecretText(nested))).toEqual({ tokens: [{ value: PH }, PH, [PH]], u: "x" });
  });

  it("stops a truncated array before the log lines after it", () => {
    expect(redactSecretText("tokens: [abc\n2026-01-01 INFO started pid=5")).toBe(
      `tokens: [${PH}\n2026-01-01 INFO started pid=5`,
    );
  });
});

// #4162: what an attacker prints to carry out: the AI must not get the value either.
describe("redactSecretText — printed secrets", () => {
  const files: [string, string][] = [
    ["a PFX", fakePfxDer()],
    ["a PFX of indefinite length", fakePfxBer()],
    ["a Kerberos ticket", fakeTicket()],
    ["a base64 private key", fakePemBase64("PRIVATE KEY")],
    ["a base64 RSA private key", fakePemBase64("RSA PRIVATE KEY")],
  ];

  it.each([["an application secret", fakeAppSecret()], ...files])(
    "hides %s, bare and labelled",
    (_n, value) => {
      expect(redactSecretText(value)).toBe(PH);
      expect(redactSecretText(`Value : ${value} end`)).toBe(`Value : ${PH} end`);
      expect(redactSecretText(`{"data":"${value}"}`)).toBe(`{"data":"${PH}"}`);
    },
  );

  it.each(files)("hides every line of %s that is wrapped", (_n, value) => {
    for (const newline of ["\n", "\r\n", "\n      "]) {
      const out = redactSecretText(["before", ...wrap(value, 76), "after"].join(newline));
      expect(out.startsWith(`before${newline}${PH}`)).toBe(true);
      expect(out.endsWith(`${newline}after`)).toBe(true);
      for (const line of wrap(value, 76).filter((l) => l.length >= 40)) expect(out).not.toContain(line);
    }
  });

  it("keeps certificates, public keys, ordinary base64 and hashes readable", () => {
    for (const text of [
      fakeCertDer(),
      fakePemBase64("CERTIFICATE"),
      fakePemBase64("PUBLIC KEY"),
      ordinaryBase64(),
      `${SHA256} ${SHA1} ${MD5}`,
    ])
      expect(redactSecretText(text)).toBe(text);
  });

  it("stays linear on repeated file heads", () => {
    const line = `${fakePfxBer().slice(0, 76)}\n`;
    expectLinearScan("wrapped heads", (n) => redactSecretText(line.repeat(n)), 200);
    expectLinearScan("bare heads", (n) => redactSecretText("MIACAQMwg.".repeat(n)), 2000);
  });
});

// #4211: an importer stores a limited length of a description. A cut through a web address or a token
// left a piece with no "@" and no signature, which nothing recognised.
describe("redactSecretText — a value cut before its end (#4211)", () => {
  const pw = join("Synth3tic!", "ValueQx7");
  const url = (scheme: string, value: string): string => join(scheme, "://svc:", value);

  it.each(["ftp", "https", "postgresql", "mongodb+srv", "rediss", "smb"])(
    "hides the password of a cut %s address",
    (scheme) => {
      for (const after of ["", " | addr=192.0.2.7", "…", " …[clipped]", "\n2: next"])
        expect(redactSecretText(`curl ${url(scheme, pw)}${after}`)).toBe(`curl ${url(scheme, PH)}${after}`);
    },
  );

  it("hides it in an address glued to a flag", () => {
    expect(redactSecretText(`curl -x${url("http", pw)}`)).toBe(`curl -x${url("http", PH)}`);
  });

  it("hides a password that starts with digits", () => {
    expect(redactSecretText(url("ftp", "2026!Winter"))).toBe(url("ftp", PH));
    expect(redactSecretText(url("ftp", "123456"))).toBe(url("ftp", PH));
  });

  it("gives the same text when it runs twice, and leaves a whole address to the older rule", () => {
    const cut = redactSecretText(`curl ${url("ftp", pw)}`);
    expect(redactSecretText(cut)).toBe(cut);
    expect(redactSecretText(`curl ${url("ftp", pw)}@files.example.com/x`)).toBe(
      `curl ${url("ftp", PH)}@files.example.com/x`,
    );
  });

  it.each([
    "GET http://srv01:4444",
    "http://srv01:4444 next",
    "see https://srv01:443; then",
    "http://srv01:8080. Next",
    "http://srv01:8080?x=1 done",
    '"http://srv01:8080" done',
    "http://srv01:8000-8010 open",
    "mongodb://db1:27017,db2:27017",
    "http://[fe80::1]:80",
    "http://[2001:db8",
    "file://C:\\Windows\\a.exe",
    "docker://nginx:latest",
    "http://$ip:$port up",
    "http://${ip}:${port} up",
    "http://srv01:${port} up",
    "http://srv01:$LPORT",
    "http://%s:%d",
    "http://srv01:%PORT%",
    "http://{host}:{port}",
    "http://srv01:{0}",
    "http://srv01:<port>",
    "http://srv01:port",
    "http://srv01:* allowed",
    "http://+:80/ reserved",
    "http://srv01: connection refused",
    "ssh://git@srv01:repo",
    "https://example.com 10:30",
    '{"url":"https://example.com","name":"bob"}',
    '{"url":"https://example.com","name":"bob"} next',
    "https://example.com?state=a:b",
    "https://example.com|status:ok",
    "https://example.com,status:ok",
    "https://example.com\\nstatus:ok",
  ])("leaves %s as it is", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  const header = Buffer.from('{"alg":"HS256"}').toString("base64url");
  const claims = Buffer.from('{"sub":"synthetic-user"}').toString("base64url");

  it("hides a token cut before its signature", () => {
    for (const token of [`${header}.${claims}`, `${header}.${claims}.`, `${header}.${claims}.q7R`])
      for (const after of ["", " | addr=192.0.2.7", "…"])
        expect(redactSecretText(`curl ${token}${after}`)).toBe(`curl ${PH}${after}`);
    expect(redactSecretText(`curl ${header}.${claims.slice(0, 9)}`)).toBe(`curl ${PH}`);
  });

  // #4221: an importer's length limit ends a cut text in `#` and a 16-character digest.
  it("hides a cut token before the mark of a length limit, and not before other text after #", () => {
    const mark = "#0123456789abcdef";
    for (const token of [`${header}.${claims}`, `${header}.${claims}.`, `${header}.${claims}.q7R`])
      for (const after of ["", " @ web01", ", uid=1000"])
        expect(redactSecretText(`curl ${token}${mark}${after}`)).toBe(`curl ${PH}${mark}${after}`);
    for (const after of ["#top", "#0123456789abcdef0", "#0123456789"])
      expect(redactSecretText(`see ${header}.${claims}${after}`)).toBe(`see ${header}.${claims}${after}`);
  });

  it("hides a whole token as before, and leaves other dotted base64", () => {
    expect(redactSecretText(`curl ${header}.${claims}.${body(20)} x`)).toBe(`curl ${PH} x`);
    expect(redactSecretText(`cookie ${claims} x`)).toBe(`cookie ${claims} x`);
  });

  it("scans in linear time", () => {
    expectLinearScan("cut addresses", (n) => redactSecretText(url("http", "a").repeat(n)), 2000);
    expectLinearScan("one long address", (n) => redactSecretText(`${url("http", "a".repeat(n))}:`), 20_000);
    expectLinearScan("cut tokens", (n) => redactSecretText(`${header}.${claims}`.repeat(n)), 500);
    const begin = `1: ${"-".repeat(5)}BEGIN RSA PRIVATE KEY${"-".repeat(5)}`;
    const block = [begin, ...Array.from({ length: 40 }, (_, i) => `${i + 2}: ${body(64)}`), ""].join("\n");
    expectLinearScan("numbered keys", (n) => redactSecretText(block.repeat(n)), 20);
  });
});

// #4222: a Redis address has a password and no user name; the rules needed at least one character of it.
describe("redactSecretText — an address with a password and no user name (#4222)", () => {
  const pw = join("Synth3tic!", "ValueQx7");
  const url = (scheme: string, value: string): string => join(scheme, "://:", value);

  it("hides the password of a whole address", () => {
    for (const scheme of ["redis", "rediss", "amqp"])
      for (const [before, after] of [
        ["redis-cli -u ", "@127.0.0.1:6379 ping"],
        ["REDIS_URL=", "@cache:6379/0"],
        ['{"broker":"', '@cache:6379/1"}'],
      ])
        expect(redactSecretText(`${before}${url(scheme, pw)}${after}`)).toBe(
          `${before}${url(scheme, PH)}${after}`,
        );
    expect(redactSecretText(`${url("redis", "Synth3%2FValueQx7")}@cache`)).toBe(`${url("redis", PH)}@cache`);
  });

  it("hides the password of an address that was cut", () => {
    for (const after of ["", " | addr=192.0.2.7", "…", " …[clipped]", "\n2: next"])
      expect(redactSecretText(`redis-cli -u ${url("redis", pw)}${after}`)).toBe(
        `redis-cli -u ${url("redis", PH)}${after}`,
      );
  });

  it("gives the same text when it runs twice", () => {
    for (const after of ["", "@cache:6379"]) {
      const once = redactSecretText(`${url("redis", pw)}${after}`);
      expect(redactSecretText(once)).toBe(once);
    }
  });

  it.each([
    "http://:8080",
    "listening on http://:8080 now",
    "https://:443;",
    "redis://:6379/0",
    "http://:$PORT up",
    "http://:${PORT} up",
    "http://: connection refused",
    "ws://:8080,ws://:8081",
    "http://::1",
    "http://[::]:80",
    "ldap:///",
    "file:///etc/passwd",
    "http://:8000-8010 open",
  ])("leaves %s as it is", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  it("scans in linear time", () => {
    expectLinearScan("no-user addresses", (n) => redactSecretText(url("redis", "a").repeat(n)), 2000);
    expectLinearScan("bare openings", (n) => redactSecretText("redis://:".repeat(n)), 2000);
  });
});
