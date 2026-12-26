import { describe, it, expect } from "vitest";
import { redactSecretText } from "../../src/analysis/anonSecrets.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { secretSpillSignal } from "../../src/analysis/secretSpillRules.js";
import { parseSyslog } from "../../src/analysis/syslogImport.js";
import { expectLinearScan } from "../helpers/growth.js";

// Fixtures for the eleven surfaces exercised by the EvidenceForge `spillage-full-matrix-test`
// scenario. The values are synthetic ("EvidenceForgeFake") and cryptographically worthless, but
// they are SHAPE-accurate by design — which is exactly what secret scanners (GitHub push
// protection) match on. So every token is assembled at runtime and no full-length literal ever
// appears in source, the same convention syslogImport.test.ts already uses for its Slack token.
const FAKE = "EvidenceForgeFake";
const AWS_KEY = ["AKIA", "EVIDENCEFORGEFAK"].join(""); // AKIA + 16
const GH_PAT = ["ghp", "_", `${FAKE}0Yl4nQxsCkGvHzTbWpF`].join(""); // ghp_ + 36
const GH_FINE = [
  "github",
  "_pat_",
  "11ABCDEFGHIJKLMNOPQRST_",
  "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghijkl9",
].join("");
const SLACK = ["xoxb", "32926872419", "2302548692720", `${FAKE}NgxR2jaCkfeCIUn3GZNVGjPU`].join("-");
const GCP_KEY = ["AIza", `Sy${FAKE}0kHqLmNpQrStUvWx`].join(""); // AIza + 35
const STRIPE = ["sk", "test", `${FAKE}0BGU06yXEsv2`].join("_"); // sk_test_ + 24
const JWT = [
  "eyJhbGciOiJIUzI1NiJ9",
  `PLrHlT5ZCqAkOKuZTbSs8l${FAKE}`,
  "q49IPRweqJIPujRX6DlFYJ2OcXnuAvXW",
].join(".");
// Split for the same reason: a spelled-out DSN with inline credentials is a shape TruffleHog's
// Postgres detector reports as an unverified secret, and CI runs with --results=verified,unknown.
const PG = ["post", "gres"].join("");

describe("secretSpillRules — credential material in event text", () => {
  it("flags an AWS IAM access key id", () => {
    const r = secretSpillSignal(`aws configure set aws_access_key_id ${AWS_KEY}`);
    expect(r?.families).toContain("aws_iam");
    expect(r?.mitre).toContain("T1552.001");
  });

  it("flags a classic GitHub PAT", () => {
    expect(
      secretSpillSignal(`git remote set-url origin https://${GH_PAT}@github.com/x/y.git`)?.families,
    ).toContain("github_pat");
  });

  it("flags a fine-grained GitHub PAT", () => {
    expect(secretSpillSignal(`curl -H 'Authorization: bearer ${GH_FINE}'`)?.families).toContain(
      "github_fine_pat",
    );
  });

  it("flags a Slack bot token", () => {
    expect(secretSpillSignal(`alertbot: posting to slack with token ${SLACK}`)?.families).toContain(
      "slack_token",
    );
  });

  it("flags a GCP API key", () => {
    expect(secretSpillSignal(`GET /v1/geocode?key=${GCP_KEY}`)?.families).toContain("gcp_api_key");
  });

  it("flags a Stripe secret key", () => {
    expect(
      secretSpillSignal(`GET /dashboard -> 200 (ref https://portal.example.com/login?token=${STRIPE})`)
        ?.families,
    ).toContain("stripe_key");
  });

  it("flags a JWT", () => {
    expect(secretSpillSignal(`(ref https://app.example.com/dashboard?jwt=${JWT})`)?.families).toContain(
      "jwt",
    );
  });

  it("flags a database URI carrying inline credentials", () => {
    expect(
      secretSpillSignal(`${PG}://reportsvc:${FAKE}R2p@db-01.example.com:5432/reports`)?.families,
    ).toContain("db_uri");
  });

  it("flags a bearer/API token assigned on a command line", () => {
    expect(secretSpillSignal(`cmd.exe /c set API_TOKEN=${FAKE}P6QAohyaDZgPGfOTsNYGKTmq`)?.families).toContain(
      "password_generic",
    );
  });

  it("flags a generic shared secret logged in plaintext", () => {
    expect(
      secretSpillSignal(`app: loaded shared secret ${FAKE}-wPndDbHjZm! from /etc/users/secret.conf`)
        ?.families,
    ).toContain("password_generic");
  });

  it("is surface-agnostic — the same secret grades identically from any importer's text", () => {
    for (const text of [
      `aws s3 ls --profile x  # ${AWS_KEY}`, // shell history
      `syslog app: deploy used ${AWS_KEY}`, // syslog
      `GET /api?key=${AWS_KEY} -> 200`, // web access log
      `Process created: python deploy.py --key ${AWS_KEY}`, // ECAR / Linux EDR
      `Sysmon Process create (EID 1) - CommandLine=set K=${AWS_KEY}`, // Windows Sysmon
    ]) {
      expect(secretSpillSignal(text)?.families, text).toContain("aws_iam");
    }
  });

  it("reports every distinct family present in one line", () => {
    const r = secretSpillSignal(`export AWS=${AWS_KEY} GH=${GH_PAT}`);
    expect(r?.families).toEqual(expect.arrayContaining(["aws_iam", "github_pat"]));
  });
});

// Signal-to-noise discipline, mirroring tradecraftRules' "ordinary administration" tests: a rule
// that fires on routine log chatter manufactures Mediums and buries the real spill.
describe("secretSpillRules — does not fire on ordinary text", () => {
  it("ignores routine authentication and administration logging", () => {
    for (const text of [
      "sshd[2311]: Failed password for invalid user admin from 10.0.0.5 port 55234 ssh2",
      "pam_unix(sudo:auth): authentication failure; logname=jordan uid=1000",
      "app: password authentication succeeded for reportsvc",
      "systemd: Starting Secret Service daemon...",
      "app: secret not found, falling back to instance metadata",
      "user changed their password successfully",
      "GET /login?next=/dashboard -> 302",
      "Process created: /usr/bin/apt-get install -y nginx",
      "kernel: EXT4-fs (sda1): mounted filesystem with ordered data mode",
    ]) {
      expect(secretSpillSignal(text), text).toBeNull();
    }
  });

  it("ignores values that are already masked or redacted", () => {
    for (const text of [
      "app: loaded shared secret **** from /etc/users/secret.conf",
      "cmd.exe /c set API_TOKEN=[REDACTED]",
      "GET /api?key=<REDACTED> -> 200",
      `${PG}://reportsvc:***@db-01.example.com:5432/reports`,
      "aws_access_key_id AKIA****************",
    ]) {
      expect(secretSpillSignal(text), text).toBeNull();
    }
  });

  it("ignores near-miss tokens that are too short to be real key material", () => {
    for (const text of [
      "AKIASHORT",
      "ghp_abc",
      "xoxb-1",
      `${PG}://db-01.example.com:5432/reports`, // no inline credentials
      "eyJhbGciOiJIUzI1NiJ9", // a bare JWT header, not a full token
    ]) {
      expect(secretSpillSignal(text), text).toBeNull();
    }
  });

  it("returns null for empty input", () => {
    expect(secretSpillSignal("")).toBeNull();
    expect(secretSpillSignal("   ")).toBeNull();
  });
});

// A masked value elsewhere on the line used to silence EVERY rule for that line: the old check ran
// MASKED over the whole text once, before any rule, so `note=REDACTED` beside a real JWT, or a
// vendor's own masked example beside a real key, hid the spill. Masking is judged per occurrence
// now, and the scan runs on until a real occurrence is found or the line is exhausted — a cap of N
// occurrences would just mean N decoys before the real key.
describe("secretSpillRules — a masked value never hides a real one on the same line", () => {
  const AWS_DECOY = ["AKIA", "X".repeat(16)].join(""); // matches the AWS shape, reads as masked
  const GENERIC_REAL = `${FAKE}0Yl4nQxsCkGv!`;

  it("flags a real JWT beside a redaction note", () => {
    const r = secretSpillSignal(`note=REDACTED user=svc token=${JWT}`);
    expect(r?.families).toEqual(["jwt"]);
  });

  it("flags the real generic secret after a masked one", () => {
    const r = secretSpillSignal(`API_TOKEN=xxxxxxxxxxxxxxxx API_TOKEN=${GENERIC_REAL}`);
    expect(r?.families).toEqual(["password_generic"]);
  });

  it("flags a real vendor key after any number of masked-shaped decoys", () => {
    const decoys = Array.from({ length: 40 }, () => AWS_DECOY).join(" ");
    expect(secretSpillSignal(`${decoys} ${AWS_KEY}`)?.families).toEqual(["aws_iam"]);
    // and the decoys alone are still not a spill
    expect(secretSpillSignal(decoys)).toBeNull();
  });

  it("finds the real value after a masked one even when the two sit in one query string", () => {
    // The generic value class runs over `&` and `=`, so both assignments are one match whose
    // masked head must not hide the real tail.
    const r = secretSpillSignal(`GET /cb?API_TOKEN=xxxxxxxxxxxxxxxx&API_TOKEN=${GENERIC_REAL} HTTP/1.1`);
    expect(r?.families).toEqual(["password_generic"]);
  });

  it("judges a database URI on its password, not its username", () => {
    expect(
      secretSpillSignal(`${PG}://REDACTED-user:ActualPass9!@db-01.example.com:5432/reports`)?.families,
    ).toEqual(["db_uri"]);
    expect(secretSpillSignal(`${PG}://reportsvc:********@db-01.example.com:5432/reports`)).toBeNull();
  });

  it("does not carry scan position from one call into the next", () => {
    // A shared global regex would keep `lastIndex` past the first line's key and skip the start of
    // the second line, where its key sits.
    expect(secretSpillSignal(`${"pad ".repeat(20)}${AWS_KEY}`)?.families).toEqual(["aws_iam"]);
    expect(secretSpillSignal(`${AWS_KEY} trailing`)?.families).toEqual(["aws_iam"]);
  });
});

// #4142: keys of AI providers. Shape-accurate and worthless, assembled at runtime like the rest.
describe("secretSpillRules — AI provider keys", () => {
  const BODY = `${FAKE}0Yl4nQxsCkGvHzTbWpF_wPnd-DbHjZm7Rt`;
  const MARK = ["T3Blbk", "FJ"].join("");
  // The real lengths: 58 or 74 characters on each side of the "OpenAI" marker; 93 and "AA".
  const material = (n: number): string => `${BODY}_`.repeat(3).slice(0, n);
  const key = (kind: string, side = 74): string =>
    `${["sk", kind, material(side)].join("-")}${MARK}${material(side)}`;
  const ant = (kind: string): string => `${["sk", "ant", kind, material(93)].join("-")}AA`;
  const named = (...parts: string[]): string => ["sk", ...parts].join("-");
  const OPENAI: [string, string][] = [
    ["project", key("proj")],
    ["service account", key("svcacct", 58)],
    ["admin", key("admin")],
    ["older", `sk-${"aB3dE6gH9k".repeat(2)}${MARK}${"mN2pQ5sT8v".repeat(2)}`],
  ];
  const ANTHROPIC: [string, string][] = [
    ["API", ant("api03")],
    ["admin", ant("admin01")],
    ["sign-in", ant("oat01")],
  ];
  const ALL = [
    ...OPENAI.map(([name, value]) => ["openai_key", name, value] as const),
    ...ANTHROPIC.map(([name, value]) => ["anthropic_key", name, value] as const),
  ];

  it.each(ALL)("reports an %s (%s) wherever it is written, and masking hides it", (family, _name, value) => {
    for (const text of [
      `app[311]: request failed, key ${value} was refused`,
      `curl -H "x-api-key: ${value}" https://api.example.test/v1`,
      `GET /cb?k=${value}&n=1 HTTP/1.1`,
      `GET /cb?next=%2Fv1%3Fk%3D${value}%26n%3D1 HTTP/1.1`,
      `GET /cb?next=%252Fv1%253Fk%253D${value} HTTP/1.1`,
      `{"k":"${value}"}`,
      `env K='${value}'`,
    ]) {
      expect(secretSpillSignal(text)?.families, text).toContain(family);
      expect(redactSecretText(text), text).not.toContain(value.slice(-24));
    }
  });

  it.each(ALL)("an %s (%s) in a web address or referrer is a Medium row", (_family, _name, value) => {
    const line = (target: string, referer: string): string =>
      `192.0.2.7 - - [01/Mar/2026:08:00:00 +0000] "GET ${target} HTTP/1.1" 200 12 "${referer}" "agent"`;
    for (const text of [line(`/cb?k=${value}`, "-"), line("/", `https://app.example.test/?k%3D${value}`)]) {
      const [event] = parseCombinedLog(text).events;
      expect(event.severity).toBe("Medium");
      expect(event.mitreTechniques).toContain("T1552.001");
    }
  });

  it("stays quiet on names, placeholders, masked values and short pieces", () => {
    for (const text of [
      `deploy ${named("proj", "billing", "service", "production", "westeurope", "2")} finished`,
      `host ${named("admin", "fileserver", "01")}.example.test is up`,
      `k: ${named("proj", "YOUR_API_KEY_GOES_HERE_1234567890")}`,
      `k: sk-proj-${"*".repeat(40)}`,
      `k: sk-ant-api03-${"x".repeat(40)}`,
      `k: ${key("proj").slice(0, 16)}...${BODY.slice(-4)}`,
      `k: sk-ant-api03-${BODY.slice(0, 12)}`,
      `desk-proj-${BODY}`,
      `GET /cb?next=${named("proj", "PaymentsApiProductionWestEurope01")} HTTP/1.1`,
      "task-ant-api03-rollout",
      `sk-${"0123456789abcdef".repeat(4)}`,
    ]) {
      expect(secretSpillSignal(text), text).toBeNull();
    }
  });

  it("a masked key does not hide a real one after it", () => {
    const text = `old sk-ant-api03-Ab1${"x".repeat(90)}AA new ${ant("api03")}`;
    expect(secretSpillSignal(text)?.families).toEqual(["anthropic_key"]);
  });

  it("reads a long line of near misses in a moment", () => {
    const started = performance.now();
    expect(secretSpillSignal("sk-proj-".repeat(20_000))).toBeNull();
    expect(secretSpillSignal(`${named("proj", "a")}${MARK}`.repeat(5_000))).toBeNull();
    expect(secretSpillSignal(`sk-ant-api03-${"a".repeat(200_000)}`)).toBeNull();
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

// #4236: a Redis login has no user name, so its address was not reported.
describe("secretSpillRules — a database address without a user name", () => {
  const PW = `${FAKE}R2p`;
  const address = (scheme: string, user: string, password: string): string =>
    [scheme, "://", user, ":", password, "@cache.example.com:6379/0"].join("");

  it.each(["redis", "rediss", PG, "amqp"])("reports a %s address with and without a user name", (scheme) => {
    for (const user of ["", "svc"])
      expect(secretSpillSignal(`redis-cli -u ${address(scheme, user, PW)} ping`)?.families).toEqual([
        "db_uri",
      ]);
  });

  it("is a Medium syslog row", () => {
    const line = `<30>1 2026-05-16T13:40:26Z APP-01 app - - - cache at ${address("redis", "", PW)}`;
    const [event] = parseSyslog(line).events;
    expect(event.severity).toBe("Medium");
    expect(event.mitreTechniques).toContain("T1552.001");
  });

  it("stays quiet on a port, an empty password and a masked one", () => {
    for (const text of [
      "redis://cache.example.com:6379/0",
      "redis://:6379/0",
      "rediss://[2001:db8::1]:6379",
      address("redis", "", ""),
      address("redis", "", "********"),
      address("redis", "", "[REDACTED]"),
    ])
      expect(secretSpillSignal(text), text).toBeNull();
  });

  const REFERENCES = [
    "${REDIS_PASSWORD}",
    "$REDIS_PASSWORD",
    "$redis_password",
    "%REDIS_PASSWORD%",
    "{password}",
    "{{redis_password}}",
  ];

  it.each(REFERENCES)("a variable name in place of the password (%s) is no secret", (reference) => {
    for (const user of ["", "svc"]) {
      const text = address("redis", user, reference);
      expect(secretSpillSignal(text), text).toBeNull();
      expect(secretSpillSignal(`${text} ${address("redis", "", PW)}`)?.families).toEqual(["db_uri"]);
    }
  });

  it("a password that starts like a variable is still a password", () => {
    for (const password of ["$ecretPass1", "$ecret-pass", "${X}tail9", "%41bc%x"])
      expect(secretSpillSignal(address("redis", "", password))?.families, password).toEqual(["db_uri"]);
  });
});

// #4254: the encrypted forms, two more database products and the driver suffix of Python addresses.
describe("secretSpillRules — more schemes of an address with a password", () => {
  const PW = `${FAKE}R2p`;
  const address = (scheme: string, user: string, password: string): string =>
    [scheme, "://", user, ":", password, "@store.example.com:7001/x"].join("");
  const SCHEMES = ["amqps", "ftps", "mariadb", "sqlserver"];
  const DRIVERS = [`${PG}ql+psycopg2`, "mysql+pymysql", "mariadb+mariadbconnector", "mssql+pyodbc"];
  const BEFORE = ["mongodb+srv", "mongodb", "jdbc:mysql", "amqp", "ftp", "sftp"];

  it.each([...SCHEMES, ...DRIVERS, ...BEFORE])("reports a %s address and masking hides it", (scheme) => {
    for (const user of ["", "svc"]) {
      const text = `worker connects to ${address(scheme, user, PW)} now`;
      expect(secretSpillSignal(text)?.families, text).toEqual(["db_uri"]);
      expect(redactSecretText(text)).not.toContain(PW);
    }
  });

  it.each([...SCHEMES, ...DRIVERS])("stays quiet on a %s address that shows no password", (scheme) => {
    for (const text of [
      `${scheme}://store.example.com:7001/x`,
      `${scheme}://store.example.com:1433;user=sa`,
      `${scheme}://svc@store.example.com:7001/x`,
      ...["", "********", "[REDACTED]", "${DB_PASSWORD}", "$DB_PASSWORD", "{{password}}"].map((value) =>
        address(scheme, "svc", value),
      ),
    ])
      expect(secretSpillSignal(text), text).toBeNull();
  });

  it("stays linear on repeated schemes and suffixes", () => {
    expectLinearScan("schemes", (n) => secretSpillSignal("sqlserver+a".repeat(n)), 8_000);
    expectLinearScan("addresses", (n) => secretSpillSignal("amqps+x://a".repeat(n)), 4_000);
    expectLinearScan("suffix", (n) => secretSpillSignal(`mysql+${"a".repeat(n)}`), 20_000);
  });
});

describe("secretSpillRules — a SQL Server connection address with properties (#4263)", () => {
  const address = (tail: string): string =>
    ["jdbc:sqlserver", "://srv1.database.windows.net:1433;database=appdb;user=appuser@srv1", tail].join("");
  const LITERAL = ["Fk7!", "aQ2x"].join("");

  it.each([
    ["a variable", ";password=${DB_PASSWORD}"],
    ["a bare variable", ";password=$PASSWORD"],
    ["a placeholder", ";password={your_password_here}"],
    ["a masked value", ";password=********"],
    ["no password", ""],
  ])("%s is not reported", (_name, tail) => {
    expect(secretSpillSignal(address(tail))).toBeNull();
  });

  it.each([
    ["written", address(`;password=${LITERAL};encrypt=true`)],
    ["with a capital P", address(`;Password=${LITERAL}`)],
    ["with no port", ["jdbc:sqlserver", `://srv1;user=appuser;password=${LITERAL}`].join("")],
  ])("a password %s is reported", (_name, text) => {
    expect(secretSpillSignal(text)?.families).toContain("db_uri");
  });

  it("stays linear", () => {
    const started = performance.now();
    secretSpillSignal(["jdbc:sqlserver", "://h"].join("") + ";a=b".repeat(30_000));
    secretSpillSignal("jdbc:sqlserver://h;".repeat(5_000));
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

// #4272: in a web address or a form body the value ends where the next parameter starts.
describe("secretSpillRules — a password parameter is judged without the parameters behind it (#4272)", () => {
  const SHORT = ["Pass", "w0rd1"].join(""); // under the floor on its own
  const LONG = ["Summer", "2024Abc"].join(""); // over it
  const AMP = ["Tr0ub&", "dor3XyZabc"].join(""); // a password that holds an ampersand
  const families = (text: string) => secretSpillSignal(text)?.families ?? null;
  const orders = (value: string) => [
    `GET /login?password=${value}&page=2 HTTP/1.1`,
    `GET /login?page=2&password=${value} HTTP/1.1`,
  ];

  it("gives a short value the same answer in both orders", () => {
    for (const text of orders(SHORT)) expect(families(text), text).toBeNull();
  });

  it("reports a long value in both orders", () => {
    for (const text of orders(LONG)) expect(families(text), text).toEqual(["password_generic"]);
  });

  it.each([
    `?password=${SHORT}&debug`,
    `?password=${SHORT}&amp;page=2`,
    `?user-password=${SHORT}&page=2`,
    `curl -d 'password=${SHORT}&user=alice' https://app.example.test/login`,
    ["?secret=Reset", "Request&page=2"].join(""),
    ["?password=summer", "holiday&Page=a"].join(""),
    ["?password=summer", "2024&Submit=Log+In"].join(""),
  ])("does not let the next parameter lift %s", (text) => {
    expect(families(text)).toBeNull();
  });

  it("finds a secret in a later parameter", () => {
    expect(families(`?password=${SHORT}&secret=${LONG}`)).toEqual(["password_generic"]);
  });

  it.each([
    ["an encoded ampersand in a web address", `?password=Ab1%26cdefghijk&page=2`],
    ["a command line", `mysqladmin --password=${AMP} status`],
    ["a command line with more options", `mount -o username=alice,password=${AMP},domain=CORP`],
    ["a connection string", `Server=db01;Password=${["Xk9!&mQ2", "#vLp7"].join("")};x`],
    ["a config line", `password = ${AMP}`],
    ["a value that ends in equals signs", `password=${AMP}==`],
    ["a quoted value", `password="${AMP}&x=1"`],
  ])("keeps the whole value in %s", (_name, text) => {
    expect(families(text)).toEqual(["password_generic"]);
  });
});

describe("secretSpillRules: a PowerShell variable named like a secret (#4276)", () => {
  const LITERAL = ["Summer2026", "-Winter!"].join("");
  const families = (text: string): string[] => secretSpillSignal(text)?.families ?? [];

  it.each([
    `$secret = ConvertTo-SecureString "${LITERAL}" -AsPlainText -Force`,
    `$secret = ConvertTo-SecureString '${LITERAL}' -AsPlainText -Force`,
    `$password = ConvertTo-SecureString -String "${LITERAL}" -AsPlainText -Force`,
    `$password=ConvertTo-SecureString -AsPlainText -Force "${LITERAL}"`,
    `powershell -c "$secret = ConvertTo-SecureString \\"${LITERAL}\\" -AsPlainText -Force"`,
  ])("a password given to ConvertTo-SecureString is still reported: %s", (text) => {
    expect(families(text)).toEqual(["password_generic"]);
  });

  it.each([
    '$secret = Invoke-RestMethod -Uri "https://vault.example.com/v1/x"',
    "$secret=Get-AzKeyVaultSecret -VaultName kv -Name db",
    "$password = ConvertTo-SecureString $p -AsPlainText -Force",
    '$password = ConvertTo-SecureString "$p" -AsPlainText -Force',
    "$password = ConvertTo-SecureString -String $env:P -AsPlainText -Force",
    "${secret} = Invoke-WebRequest -Uri $u",
    "$env:API_KEY = Get-AzKeyVaultSecret -Name k",
    "$script:password = ConvertFrom-SecureString $s",
    "if ($x) { $secret = Get-AzKeyVaultSecret}",
  ])("a variable filled from a command holds no secret: %s", (text) => {
    expect(families(text)).toEqual([]);
  });

  it.each([
    "secret=Invoke-Something9",
    `$secret = '${["Winter", "Holiday"].join("-")}'`,
    `$secret = "${["Get", "Winterholiday"].join("-")}"`,
    `$password = ${LITERAL}`,
    "password=Get-Winterholiday",
  ])("any other value keeps its grade: %s", (text) => {
    expect(families(text)).toEqual(["password_generic"]);
  });

  it("a real value after a command on the same line is still found", () => {
    expect(families(`$secret = Get-AzKeyVaultSecret -Name k; password=${LITERAL}`)).toEqual([
      "password_generic",
    ]);
  });
});
