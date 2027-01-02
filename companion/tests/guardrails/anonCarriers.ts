// Structured generator for anonCarrierLaws.test.ts: typed values placed in lines that real tools
// print. A slot takes only the value types a tool puts there, with that carrier's delimiters and
// encoding. Values are never glued to each other (anonymizerFuzzCases.ts owns that question).
// All values are invented; credentials are assembled at runtime for the secret scanners.
import { deriveKnownEntities, type KnownEntities } from "../../src/analysis/anonymize.js";

export type ValueType =
  | "user"
  | "host"
  | "fqdn"
  | "account"
  | "email"
  | "phone"
  | "ip"
  | "ipv6"
  | "sid"
  | "winpath"
  | "nixpath"
  | "password"
  | "apikey";

export interface Value {
  readonly text: string;
  /** Substrings that identify the value and must not be readable after masking. */
  readonly parts: readonly string[];
}

const v = (text: string, parts: readonly string[] = [text]): Value => ({ text, parts });
const PASS_1 = ["Wq7", "kiloTango9"].join("!");
const PASS_2 = ["Zr4", "victorEcho2x"].join("#");
const AWS_KEY = ["AK", "IA", "QWERTYUIOPASDF12"].join("");
const GH_KEY = ["gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"].join("");

export const VALUES: Readonly<Record<ValueType, readonly Value[]>> = {
  user: [v("alice"), v("mallory")],
  host: [v("ACME-DC01"), v("ACME-WS02")],
  fqdn: [
    v("ACME-DC01.acme.example", ["ACME-DC01", "acme.example"]),
    v("ACME-WS02.acme.example", ["ACME-WS02", "acme.example"]),
  ],
  account: [v("ACME\\alice", ["alice"]), v("ACME\\mallory", ["mallory"])],
  email: [v("alice@acme.example", ["alice", "acme.example"]), v("mallory@acme.example", ["mallory"])],
  phone: [v("+1-202-555-0143", ["555-0143"]), v("+44 20 7946 0958", ["7946 0958"])],
  ip: [v("10.20.30.40", ["10.20.30.40", "20.30.40"]), v("192.168.44.17", ["192.168.44.17", "168.44.17"])],
  ipv6: [
    v("fd00:1234:5678::9abc", ["1234:5678", "::9abc"]),
    v("fe80::a1b2:c3d4:e5f6:1", ["a1b2:c3d4"]),
    v("::ffff:192.168.44.17", ["168.44.17", "44.17"]),
    v("64:ff9b::10.20.30.40", ["20.30.40", "30.40"]),
  ],
  sid: [
    v("S-1-5-21-1111111111-2222222222-3333333333-1105", ["1111111111-2222222222"]),
    v("S-1-5-21-1111111111-2222222222-3333333333-1106", ["1111111111-2222222222"]),
    v("S-1-12-1-1111111111-2222222222-3333333333-4444444444", ["1111111111-2222222222"]),
  ],
  winpath: [
    v("C:\\Users\\alice\\AppData\\Local\\Temp\\update.exe", ["alice"]),
    v("C:\\Users\\mallory\\Downloads\\invoice.docm", ["mallory"]),
  ],
  nixpath: [v("/home/alice/.ssh/id_rsa", ["alice"]), v("/home/mallory/.bash_history", ["mallory"])],
  password: [v(PASS_1), v(PASS_2)],
  apikey: [v(AWS_KEY), v(GH_KEY)],
};

export const SECRET_TYPES: ReadonlySet<ValueType> = new Set(["password", "apikey"]);

/** What the case knows after an import of these people and machines, derived as production does. */
export function knownFromCase(): KnownEntities {
  const event = (asset: string, description: string) => ({ asset, description });
  return deriveKnownEntities({
    forensicTimeline: [
      event("ACME-DC01.acme.example", "Successful logon by ACME\\alice"),
      event("ACME-WS02.acme.example", "Successful logon by ACME\\mallory"),
    ],
    iocs: [],
    findings: [],
  } as unknown as Parameters<typeof deriveKnownEntities>[0]);
}

export type Encoding = "raw" | "json" | "xml" | "csv" | "url" | "jsonjson";

const XML: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&apos;",
};
const jsonBody = (s: string) => JSON.stringify(s).slice(1, -1);

export const ENCODERS: Readonly<Record<Encoding, (s: string) => string>> = {
  raw: (s) => s,
  json: jsonBody,
  jsonjson: (s) => jsonBody(jsonBody(s)),
  xml: (s) => s.replace(/[&<>"']/g, (c) => XML[c]),
  csv: (s) => s.replace(/"/g, '""'),
  url: (s) => encodeURIComponent(s),
};

/** The masked text as its reader would decode it, so a value cannot hide behind the encoding. */
export function decoded(text: string): string {
  let out = text;
  for (let i = 0; i < 2; i++)
    out = out
      .replace(/\\\\/g, "\\")
      .replace(
        /&(amp|lt|gt|quot|apos);/g,
        (_, n: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" })[n]!,
      )
      .replace(/(?:%[0-9A-Fa-f]{2})+/g, (m) => {
        try {
          return decodeURIComponent(m);
        } catch {
          return m;
        }
      });
  return out;
}

export interface Carrier {
  readonly id: string;
  readonly encoding: Encoding;
  /** `{name}` marks a slot. */
  readonly template: string;
  readonly slots: Readonly<Record<string, readonly ValueType[]>>;
}

const c = (
  id: string,
  template: string,
  slots: Record<string, readonly ValueType[]>,
  encoding: Encoding = "raw",
): Carrier => ({ id, template, slots, encoding });

const HOSTS = ["host", "fqdn", "ip"] as const;
const ADDR = ["ip", "ipv6"] as const;
const PATHS = ["winpath", "nixpath"] as const;
const WHO = ["user", "account", "email"] as const;

/** Identity values in event, log and record lines. */
const RECORD_CARRIERS: readonly Carrier[] = [
  c(
    "evt-4624",
    "An account was successfully logged on. Account Name: {user} Account Domain: ACME Logon Type: 3 Source Network Address: {ip} Workstation Name: {host}",
    { user: ["user"], ip: ADDR, host: ["host"] },
  ),
  c(
    "evt-4688",
    "A new process has been created. Subject Security ID: {sid} Account Name: {user} New Process Name: {path}",
    { sid: ["sid"], user: ["user"], path: ["winpath"] },
  ),
  c("sysmon-1", 'Process Create: Image: {path} CommandLine: "{path}" --quiet User: {user} Computer: {host}', {
    path: ["winpath"],
    user: ["account"],
    host: ["host", "fqdn"],
  }),
  c("cmdline-unc", "cmd.exe /c copy {path} \\\\{host}\\C$\\Windows\\Temp\\", {
    path: ["winpath"],
    host: HOSTS,
  }),
  c("cmdline-ps", 'powershell.exe -nop -c "Invoke-Command -ComputerName {host} -ScriptBlock { whoami }"', {
    host: HOSTS,
  }),
  c(
    "reg-profile",
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{sid} ProfileImagePath = C:\\Users\\{user}",
    { sid: ["sid"], user: ["user"] },
  ),
  c("sshd", "Jan 12 03:14:07 {host} sshd[2211]: Accepted password for {user} from {ip} port 51022 ssh2", {
    host: ["host", "fqdn"],
    user: ["user"],
    ip: ADDR,
  }),
  c(
    "sudo",
    "Jan 12 03:15:00 {host} sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/cat {path}",
    { host: ["host"], user: ["user"], path: ["nixpath"] },
  ),
  c("weblog", '{ip} - {user} [12/Jan/2027:03:14:07 +0000] "GET /owa/ HTTP/1.1" 200 5121 "-" "curl/8.4.0"', {
    ip: ADDR,
    user: ["user", "email"],
  }),
  c("mail-log", "postfix/smtp[812]: to=<{email}>, relay={host}[{ip}]:25, status=sent", {
    email: ["email"],
    host: ["fqdn"],
    ip: ["ip"],
  }),
  c("ticket", "Caller {phone} asked about the sign-in of {who}", { phone: ["phone"], who: WHO }),
  c(
    "json",
    '{"user":"{who}","src_ip":"{ip}","host":"{host}","file":"{path}"}',
    { who: WHO, ip: ADDR, host: ["host", "fqdn"], path: PATHS },
    "json",
  ),
  c(
    "json-nested",
    '{"level":"info","message":"{\\"user\\":\\"{who}\\",\\"path\\":\\"{path}\\"}"}',
    { who: WHO, path: PATHS },
    "jsonjson",
  ),
  c(
    "csv",
    '2027-01-12T03:14:07Z,"{host}","{who}","{ip}","{path}","{phone}"',
    { host: ["host", "fqdn"], who: WHO, ip: ADDR, path: PATHS, phone: ["phone"] },
    "csv",
  ),
  c(
    "xml-eventdata",
    '<EventData><Data Name="TargetUserName">{user}</Data><Data Name="IpAddress">{ip}</Data><Data Name="WorkstationName">{host}</Data><Data Name="ProcessName">{path}</Data></EventData>',
    { user: ["user"], ip: ADDR, host: ["host"], path: ["winpath"] },
    "xml",
  ),
  c("quoted", 'cmd.exe /c "echo \\"{who}\\" >> \\"{path}\\""', { who: WHO, path: PATHS }),
  c(
    "url-query",
    "GET /login?user={who}&from={ip}&next={path}&tel={phone} HTTP/1.1",
    { who: WHO, ip: ["ip"], path: PATHS, phone: ["phone"] },
    "url",
  ),
];

const secret = (
  id: string,
  template: string,
  slot: readonly ValueType[] = ["password"],
  encoding: Encoding = "raw",
) => c(id, template, { s: slot }, encoding);

/** Credentials in the command-line, registry, URL, connection-string and config-file forms tools print. */
const SECRET_CARRIERS: readonly Carrier[] = [
  secret("net-user", "net user svc-backup {s} /add /domain"),
  secret("net-use", "net use \\\\ACME-FS01\\c$ {s} /user:ACME\\alice"),
  secret("mysql", "mysql -h 10.20.30.40 -u root -p{s} inventory"),
  secret("sshpass", "sshpass -p '{s}' ssh root@10.20.30.40"),
  secret("curl-u", "curl -k -u alice:{s} https://files.acme.example/share"),
  secret("psexec", "PsExec.exe \\\\ACME-WS02 -u ACME\\alice -p {s} cmd.exe"),
  secret(
    "wmic",
    'wmic /node:ACME-WS02 /user:ACME\\alice /password:{s} process call create "cmd.exe /c whoami"',
  ),
  secret("schtasks", "schtasks /create /s ACME-WS02 /ru ACME\\alice /rp {s} /sc daily /tn upd /tr calc.exe"),
  secret("cmdkey", "cmdkey /add:ACME-FS01 /user:ACME\\alice /pass:{s}"),
  secret("7z", "7z.exe a -p{s} -mhe=on loot.7z C:\\Data"),
  secret("rar", "rar.exe a -hp{s} loot.rar C:\\Data"),
  secret("xfreerdp", "xfreerdp /v:10.20.30.40 /u:alice /p:{s} /cert:ignore"),
  secret("plink", "plink.exe -ssh -l root -pw {s} 10.20.30.40"),
  secret("docker-login", "docker login -u alice -p {s} registry.acme.example"),
  secret("ps-securestring", '$p = ConvertTo-SecureString "{s}" -AsPlainText -Force'),
  secret(
    "reg-add",
    'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v DefaultPassword /t REG_SZ /d {s} /f',
  ),
  secret(
    "reg-event",
    "Registry value set: TargetObject: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\DefaultPassword Details: {s}",
  ),
  secret("reg-file", '"DefaultPassword"="{s}"'),
  secret("url-userinfo", "ftp://alice:{s}@10.20.30.40/upload/data.zip", ["password"], "url"),
  secret("url-query-secret", "GET /api/login?user=alice&password={s} HTTP/1.1", ["password"], "url"),
  secret("ini", "password = {s}"),
  secret("env-file", "DB_PASSWORD={s}"),
  secret("appsettings", '<add key="Password" value="{s}" />', ["password"], "xml"),
  secret(
    "unattend",
    "<AdministratorPassword><Value>{s}</Value><PlainText>true</PlainText></AdministratorPassword>",
    ["password"],
    "xml",
  ),
  secret("json-config", '{"username":"sa","password":"{s}"}', ["password"], "json"),
  secret("json-cmdline", '{"cmdline":"net user svc-backup {s} /add"}', ["password"], "json"),
  secret(
    "csv-cmdline",
    '2027-01-12T03:14:07Z,ACME-WS02,"sshpass -p ""{s}"" ssh root@10.20.30.40"',
    ["password"],
    "csv",
  ),
  // Standard input: a pipe or a here-string into a program that reads its password there.
  secret("pipe-passwd", "echo {s} | passwd --stdin svc-backup"),
  secret("pipe-chpasswd", 'echo "svc-backup:{s}" | chpasswd'),
  secret("pipe-sudo", "echo '{s}' | sudo -S systemctl stop auditd"),
  secret("pipe-su", "echo {s} | su svc-backup"),
  secret("here-sudo", "sudo -S id <<< '{s}'"),
  secret("here-chpasswd", "chpasswd <<< svc-backup:{s}"),
  secret("pipe-docker", "echo {s} | docker login -u alice --password-stdin registry.acme.example"),
  // An environment assignment in front of the command that reads it.
  secret("env-pg", "PGPASSWORD={s} psql -h 10.20.30.40 -U postgres inventory"),
  secret("env-mysql", "MYSQL_PWD={s} mysqldump inventory"),
  secret("env-sshpass", "SSHPASS={s} sshpass -e ssh root@10.20.30.40"),
  // Tool options.
  secret("paexec", "paexec.exe \\\\ACME-WS02 -u ACME\\alice -p {s} cmd.exe"),
  secret("pscp", "pscp.exe -pw {s} loot.zip alice@10.20.30.40:/tmp/"),
  secret("zip", "zip -r -P {s} loot.zip /home/alice/docs"),
  secret("unzip", "unzip -P {s} tools.zip"),
  secret("podman-login", "podman login -u alice -p {s} registry.acme.example"),
  secret("net1-user", "net1 user svc-backup {s} /add"),
  // Registry, in the shapes tools print a value.
  secret(
    "reg-query",
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\n    DefaultPassword    REG_SZ    {s}",
  ),
  secret(
    "reg-set-itemproperty",
    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name DefaultPassword -Value '{s}'",
  ),
  secret(
    "reg-new-itemproperty",
    "New-ItemProperty -Path HKLM:\\SOFTWARE\\App -Name Password -PropertyType String -Value {s}",
  ),
  secret("reg-add-default", "reg add HKLM\\SOFTWARE\\App\\Password /ve /d {s} /f"),
  secret("reg-add-data-first", "reg add HKLM\\SOFTWARE\\App /f /d {s} /v Password"),
  secret("reg-colon", "TargetObject: HKLM\\SOFTWARE\\App\\Password, Details: {s}"),
  secret("reg-sp-here", "Set-ItemProperty . -Name DefaultPassword -Value '{s}'"),
  secret("reg-sp-positional", "sp . DefaultPassword '{s}'"),
  secret(
    "reg-add-twice",
    "reg add HKLM\\SOFTWARE\\App /v Password /d {s} /f & reg add HKLM\\SOFTWARE\\App /v User /d alice /f",
  ),
  secret("reg-sp-doubled-quote", "Set-ItemProperty HKLM:\\SOFTWARE\\App -Name Password -Value 'o''{s}'"),
  secret("apikey-env", "export API_TOKEN={s}", ["apikey"]),
  secret("apikey-json", '{"api_key":"{s}"}', ["apikey"], "json"),
  secret("apikey-header", 'curl -H "Authorization: Bearer {s}" https://api.example/v1/me', ["apikey"]),
  secret("apikey-url", "GET /hook?token={s} HTTP/1.1", ["apikey"]),
  secret("apikey-bare", "Found in paste.txt: {s}", ["apikey"]),
];

export const CARRIERS: readonly Carrier[] = [...RECORD_CARRIERS, ...SECRET_CARRIERS];

export interface Placed {
  readonly type: ValueType;
  readonly value: Value;
}
export interface Line {
  readonly carrier: Carrier;
  readonly text: string;
  readonly placed: readonly Placed[];
}

export function render(carrier: Carrier, pick: Readonly<Record<string, Placed>>): Line {
  const text = carrier.template.replace(/\{([a-z]+)\}/g, (whole, name: string) =>
    pick[name] ? ENCODERS[carrier.encoding](pick[name].value.text) : whole,
  );
  return { carrier, text, placed: Object.values(pick) };
}

/**
 * Every type in every slot of every carrier, with both values of the type; the other slots are drawn
 * from the seeded source, so neighbours vary while a failure still reproduces from its printed text.
 */
export function generateLines(random: () => number): Line[] {
  const draw = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)];
  return CARRIERS.flatMap((carrier) =>
    Object.entries(carrier.slots).flatMap(([slot, types]) =>
      types.flatMap((type) =>
        VALUES[type].map((value) => {
          const pick: Record<string, Placed> = {};
          for (const [name, allowed] of Object.entries(carrier.slots)) {
            const t = draw(allowed);
            pick[name] = { type: t, value: draw(VALUES[t]) };
          }
          pick[slot] = { type, value };
          return render(carrier, pick);
        }),
      ),
    ),
  );
}
