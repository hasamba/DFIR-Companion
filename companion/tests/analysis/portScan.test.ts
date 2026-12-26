import { describe, it, expect } from "vitest";
import { createPortScan, testedTargets } from "../../src/analysis/portScan.js";
import { parseMdeHunting, type MdeHuntingImportOptions } from "../../src/analysis/mdeHuntingImport.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";

// #4156: one row for a port scan. Synthetic hosts, accounts and documentation addresses only.

const T0 = Date.parse("2026-03-01T08:00:00Z");
const at = (seconds: number): string => new Date(T0 + seconds * 1000).toISOString();
const A = "192.0.2.5";
const B = "192.0.2.6";
type Raw = Record<string, unknown>;

const conn = (seconds: number, port: number, over: Raw = {}): Raw => ({
  Timestamp: at(seconds),
  DeviceName: "db01.example.test",
  ActionType: "ConnectionRequest",
  RemoteIP: A,
  RemotePort: port,
  InitiatingProcessFileName: "nc",
  InitiatingProcessFolderPath: "/usr/bin/nc",
  InitiatingProcessAccountName: "svc",
  ReportId: port,
  ...over,
});

const created = (seconds: number, command: string, over: Raw = {}): Raw => ({
  Timestamp: at(seconds),
  DeviceName: "db01.example.test",
  ActionType: "ProcessCreated",
  FileName: "nc",
  FolderPath: "/usr/bin/nc",
  ProcessCommandLine: command,
  InitiatingProcessFileName: "sh",
  AccountName: "svc",
  ReportId: seconds,
  ...over,
});

/** `n` ports from 100 up, one every `step` seconds. */
const ports = (n: number, step = 6, over: (i: number) => Raw = () => ({})): Raw[] =>
  Array.from({ length: n }, (_, i) => conn(i * step, 100 + i, over(i)));

const parse = (rows: Raw[], opts: MdeHuntingImportOptions = {}) =>
  parseMdeHunting(JSON.stringify(rows), opts);
const scans = (rows: Raw[], opts?: MdeHuntingImportOptions) =>
  parse(rows, opts).events.filter((e) => e.description.startsWith("Port scan"));

describe("port scan row from connection records (#4156)", () => {
  it("names the address and the ports of 20 ports tested in 2 minutes, in one Medium row", () => {
    const [row, ...rest] = scans(ports(20));
    expect(rest).toEqual([]);
    expect(row.severity).toBe("Medium");
    expect(row.mitreTechniques).toEqual(["T1046"]);
    expect(row.asset).toBe("db01.example.test");
    expect(row.timestamp).toBe(at(0));
    expect(row.description).toBe(
      `Port scan by db01.example.test (svc): at least 20 ports on ${A}: 100-119. ` +
        `Counted from outgoing connection records between ${at(0)} and ${at(114)} [programs: nc]`,
    );
    expect(row.message).toContain(`${A}: 100-119`);
    expect(row.canonical?.event).toMatchObject({ category: "network", type: "port-scan" });
  });

  it.each([
    [15, 1],
    [14, 0],
    [10, 0],
  ])("%i ports give %i rows", (n, rows) => {
    expect(scans(ports(n))).toHaveLength(rows);
  });

  it("states no network peer and no process, and is no sign-in", () => {
    const [row] = scans(ports(20));
    expect([row.srcIp, row.dstIp, row.port, row.processName, row.commandLine]).toEqual(
      Array(5).fill(undefined),
    );
    expect(row.canonical?.network).toBeUndefined();
    expect(parseLoginEvent({ ...row, id: "e1", relatedFindingIds: [], sourceScreenshots: [] })).toBeNull();
  });

  it("stays silent when 15 ports take longer than 5 minutes", () => {
    expect(scans(ports(15, 25))).toEqual([]); // 350 s
    expect(scans(ports(15, 21))).toHaveLength(1); // 294 s
  });

  it("reads a port that was tested again late in the same minute", () => {
    // 100 at 0 s and 58 s, the other 14 ports up to 350 s: only the second 100 is inside 5 minutes.
    const rest = Array.from({ length: 14 }, (_, i) => conn(90 + i * 20, 101 + i));
    expect(scans([conn(0, 100), ...rest])).toEqual([]);
    expect(scans([conn(0, 100), conn(58, 100), ...rest])).toHaveLength(1);
  });

  it("counts each account, address and host on its own", () => {
    const split = (over: Raw) => scans(ports(20, 6, (i) => (i % 2 ? over : {})));
    expect(split({ InitiatingProcessAccountName: "other" })).toEqual([]);
    expect(split({ RemoteIP: B })).toEqual([]);
    expect(split({ DeviceName: "db02.example.test" })).toEqual([]);
  });

  it("counts every port from 32768 up as one", () => {
    expect(scans(Array.from({ length: 20 }, (_, i) => conn(i, 40000 + i)))).toEqual([]);
    const [row] = scans([...ports(14), conn(3, 40001), conn(4, 50001)]);
    expect(row.description).toContain("at least 15 ports");
    expect(row.description).toContain("100-113, 32768 and above");
  });

  it.each([
    ["loopback", { RemoteIP: "127.0.0.1" }],
    ["IPv6 loopback", { RemoteIP: "::1" }],
    ["link-local", { RemoteIP: "169.254.10.10" }],
    ["IPv6 link-local", { RemoteIP: "fe80::1" }],
    ["multicast", { RemoteIP: "224.0.0.251" }],
    ["IPv6 multicast", { RemoteIP: "ff02::1" }],
    ["broadcast", { RemoteIP: "255.255.255.255" }],
    ["the cloud platform address", { RemoteIP: "168.63.129.16" }],
    ["a blocked raw attempt", { ActionType: "ConnectionAttempt" }],
    ["an inbound connection", { ActionType: "InboundConnectionAccepted" }],
  ])("leaves out %s", (_name, over) => {
    expect(scans(ports(20, 6, () => over))).toEqual([]);
  });

  it("reads an IPv6 address", () => {
    expect(scans(ports(20, 6, () => ({ RemoteIP: "2001:db8::5" })))[0].description).toContain(
      "on 2001:db8::5: 100-119",
    );
  });

  it("reports two addresses scanned together as one row, without an address below the limit", () => {
    const [row, ...rest] = scans([
      ...ports(20),
      ...ports(16, 6, () => ({ RemoteIP: B })),
      ...ports(5, 6, () => ({ RemoteIP: "192.0.2.7" })),
    ]);
    expect(rest).toEqual([]);
    expect(row.description).toContain(`at least 20 ports on 2 addresses: ${A} (100-119), ${B} (100-115)`);
    expect(row.message).toContain(`${B}: 100-115`);
    expect(`${row.description}${row.message}`).not.toContain("192.0.2.7");
  });

  it("splits two scans that are 30 minutes apart", () => {
    const later = ports(20).map((r, i) => ({ ...r, Timestamp: at(1800 + i * 6) }));
    expect(scans([...ports(20), ...later])).toHaveLength(2);
  });

  it("writes the same row whatever the order of the export", () => {
    const rows = [...ports(20), ...ports(20, 6, () => ({ RemoteIP: B, InitiatingProcessFileName: "bash" }))];
    const text = (r: Raw[]) => scans(r).map((e) => [e.timestamp, e.description, e.message]);
    expect(text([...rows].reverse())).toEqual(text(rows));
  });

  it("is there when the row limit cuts the connections, and changes no count of the source rows", () => {
    const twenty = parse(ports(20), { maxEvents: 3 });
    expect(twenty.events.filter((e) => e.description.startsWith("Port scan"))).toHaveLength(1);
    expect(twenty.events).toHaveLength(4);
    expect([twenty.kept, twenty.groups, twenty.dropped]).toEqual([3, 20, 17]);
  });

  it("reads the text form of a port, as a CSV export writes it", () => {
    expect(scans(ports(20).map((r) => ({ ...r, RemotePort: String(r.RemotePort) })))).toHaveLength(1);
    expect(scans(ports(20).map((r) => ({ ...r, RemotePort: `${r.RemotePort}x` })))).toEqual([]);
  });
});

describe("port scan row text (#4156)", () => {
  it("keeps a long or multi-line host, account and program name on one bounded line", () => {
    const host = `db01\nSECOND [web-attack: none] ${"h".repeat(400)}`;
    const over = {
      DeviceName: host,
      InitiatingProcessAccountName: `svc\n${"a".repeat(300)}`,
      InitiatingProcessFileName: `x\n[note: no] ${"p".repeat(300)}`,
      InitiatingProcessFolderPath: "",
    };
    const [row] = scans(ports(20, 6, () => over));
    expect(row.description).not.toContain("\n");
    expect(row.description).not.toContain("[web-attack");
    expect(row.description).not.toContain("[note");
    expect(row.description.length).toBeLessThanOrEqual(600);
    expect(promptDescription(row.description)).toContain(`${A}: 100-119`);
    expect(row.asset?.startsWith("db01")).toBe(true);
  });

  it("shows the source, the addresses and the first ports to the AI for a wide scan", () => {
    const rows = Array.from({ length: 30 }, (_, a) =>
      Array.from({ length: 60 }, (_, i) => conn(i, 21 + i * 3, { RemoteIP: `198.51.100.${a + 1}` })),
    ).flat();
    const [row] = scans(rows);
    const seen = promptDescription(row.description);
    expect(seen).toContain("Port scan by db01.example.test (svc): at least 60 ports on 30 addresses: ");
    expect(seen).toMatch(/198\.51\.100\.\d+ \(21, 24, [^)]*\d+ more\), .*\d+ more/);
    expect(row.message?.split("\n").filter((l) => l.startsWith("198.51.100."))).toHaveLength(30);
    expect(row.message).toContain("21, 24, 27");
  });
});

describe("port scan row from command lines (#4156)", () => {
  const commands = (make: (port: number) => string): Raw[] =>
    Array.from({ length: 20 }, (_, i) => created(i * 5, make(100 + i)));

  it.each([
    ["address port", (p: number) => `nc -z -w1 ${A} ${p}`],
    ["address:port", (p: number) => `curl -m1 http://${A}:${p}/`],
    ["a socket file", (p: number) => `bash -c 'echo > /dev/tcp/${A}/${p}'`],
    ["-p", (p: number) => `nmap -Pn -p ${p} ${A}`],
    ["-Port", (p: number) => `powershell Test-NetConnection ${A} -Port ${p}`],
    ["-RemotePort", (p: number) => `Test-Port -RemoteAddress ${A} -RemotePort ${p}`],
    ["--port", (p: number) => `tool --port=${p} --host ${A}`],
  ])("reads %s", (_name, make) => {
    const [row, ...rest] = scans(commands(make));
    expect(rest).toEqual([]);
    expect(row.description).toContain(
      `at least 20 ports on ${A}: 100-119. Counted from command lines between`,
    );
  });

  it("gives connections and command lines a row each", () => {
    const kinds = scans([...ports(20), ...commands((p) => `nc -z ${A} ${p}`)]).map(
      (e) => /Counted from ([a-z ]+) between/.exec(e.description)?.[1],
    );
    expect(kinds.sort()).toEqual(["command lines", "outgoing connection records"]);
    // Ten of each kind are never added up.
    expect(scans([...ports(10), ...commands((p) => `nc -z ${A} ${p + 50}`).slice(0, 10)])).toEqual([]);
  });

  it("reads process creations only", () => {
    const rows = commands((p) => `nc -z ${A} ${p}`).map((r) => ({
      ...r,
      ActionType: "FileCreated",
      InitiatingProcessCommandLine: r.ProcessCommandLine,
    }));
    expect(scans(rows)).toEqual([]);
  });

  it.each([
    [`xargs -P 64 -I{} nc -z ${A} {}`],
    ["nmap -p 22 192.0.2.0/24"],
    [`ip addr add ${A}/24 dev eth0`],
    [`route add ${A} 255.255.255.0 192.0.2.1`],
    [`nmap -p 1-1000 ${A}`],
    [`nc -z ${A} 20-100`],
    [`docker run -p ${A}:8080:80 web`],
    ["docker run -p 8080:80 web"],
    [`docker-proxy -container-ip ${A} -container-port 80`],
    [`ping -c1 ${A} 2>/dev/null`],
    ["mkdir -p 2026"],
    [`nc -z ${A} 0`],
    [`nc -z ${A} 70000`],
    ["tool-192.0.2.4 80"],
    ["nmap -p 21,22,80 192.0.2.0/24"],
    [`nmap -p 1-100,200-300 ${A}`],
    [`mysql -h ${A} -p12345 app`],
    ["ps -p 101,102,103"],
    [`xargs -P 21,22,80 nc ${A}`],
    [`New-NetFirewallRule -DisplayName dc -RemoteAddress ${A} -Protocol TCP -RemotePort 53,88,135,389,445`],
    [`iptables -A INPUT -s ${A} -p tcp -m multiport --dports 80,443 -j ACCEPT`],
    [`sqlcmd -Q "insert into hosts values('${A}',445)"`],
    [`powershell "1..1024 | % { (New-Object Net.Sockets.TcpClient).Connect('${A}',$_) }"`],
    [`powershell "foreach ($p in 1..1024) { Test-NetConnection ${A} -Port $p }"`],
    [`powershell "Get-Process -Id 101,102,103; ping ${A}"`],
    [`python3 -c "[s.connect_ex(('${A}',p)) for p in range(1,1025)]"`],
    [`python3 -c "[s.connect_ex(('${A}',p)) for p in range(20,1000,2)]"`],
    [`python3 -c "[s.connect_ex(('${A}',p)) for p in range( 20, 1000, 2)]"`],
    [`python3 -c "c=pymssql.connect('${A}',user,pw);q=[101,102,103]"`],
    [`powershell "Start-Process app.exe -ArgumentList '${A}',445"`],
    [`powershell "New-Object System.Net.IPEndPoint -ArgumentList '${A}',445"`],
  ])("reads no port from: %s", (command) => {
    expect(testedTargets(command)).toEqual([]);
  });

  it("reads each target of one line, and none past the part it reads", () => {
    expect(testedTargets(`nc -z ${A} 22; nc -z ${B} 80 2>&1; Test-NetConnection ${A} -Port 443`)).toEqual([
      { address: A, port: 22 },
      { address: B, port: 80 },
      { address: A, port: 443 },
    ]);
    // The part read ends inside "2222": a cut number is not a port.
    const cut = `nc -z ${A} 2222`;
    expect(testedTargets(`${" x".repeat((2002 - cut.length) / 2)}${cut}`.padEnd(2100, " x"))).toEqual([]);
  });
});

describe("port scan row from many ports in one command and from TCP clients (#4201)", () => {
  const portsOf = (command: string): number[] =>
    testedTargets(command)
      .map((t) => {
        expect(t.address).toBe(A);
        return t.port;
      })
      .sort((a, b) => a - b);

  it.each([
    ["-p", `nmap -Pn -p 21,22,80,443 ${A}`],
    ["-p without a space", `nmap -p21,22,80,443 ${A}`],
    ["-p in quotes", `nmap -p "21,22,80,443" ${A}`],
    ["--ports", `masscan ${A} --ports 21,22,80,443 --rate 100`],
    ["--port=", `tool --port=21,22,80,443 --host ${A}`],
    ["-Ports", `Invoke-Portscan -Hosts ${A} -Ports "21, 22, 80, 443"`],
    ["-Port", `Test-Port -ComputerName ${A} -Port 21,22,80,443`],
    ["ports after the address", `nc -zv ${A} 21 22 80 443`],
    ["ports after the address, in a shell", `bash -c "nc -zv ${A} 21 22 80 443 2>&1"`],
    ["a % loop", `powershell "21,22,80,443 | % { (New-Object Net.Sockets.TcpClient).Connect('${A}',$_) }"`],
    [
      "a foreach loop",
      `powershell "foreach ($p in 21, 22, 80, 443) { [Net.Sockets.TcpClient]::new('${A}', $p) }"`,
    ],
    [
      "a list in a variable",
      `powershell "$l=@(21,22,80,443); foreach ($p in $l) { $c=New-Object Net.Sockets.TcpClient; $c.ConnectAsync('${A}',$p).Wait(200) }"`,
    ],
    ["a Test-NetConnection loop", `powershell "21,22,80,443 | % { Test-NetConnection ${A} -Port $_ }"`],
    ["a tnc loop", `powershell "foreach ($p in 21,22,80,443) { tnc -Port $p -ComputerName '${A}' }"`],
  ])("reads every port: %s", (_name, command) => {
    expect(portsOf(command)).toEqual([21, 22, 80, 443]);
  });

  it("leaves the ranges of a list out, and ends a list at what is no port", () => {
    expect(portsOf(`nmap -p 22,80,1000-2000 ${A}`)).toEqual([22, 80]);
    expect(portsOf(`nmap -p 1-1000,3389,70000 ${A}`)).toEqual([3389]);
    expect(portsOf(`nc -zv ${A} 21 22 80 2>&1`)).toEqual([21, 22, 80]);
    expect(portsOf(`nc -zv ${A} 21 22 80-90`)).toEqual([21, 22]);
    expect(portsOf(`nc -zv ${A} 21 22 8080x`)).toEqual([21, 22]);
  });

  it.each([
    [`New-Object System.Net.Sockets.TcpClient('${A}',445)`],
    [`New-Object System.Net.Sockets.TcpClient ${A},445`],
    [`[Net.Sockets.TcpClient]::new("${A}", 445)`],
    [`(New-Object Net.Sockets.TcpClient).Connect('${A}',445)`],
    [`powershell -c "(New-Object Net.Sockets.TcpClient).Connect(\\"${A}\\",445)"`],
    [`$c.BeginConnect('${A}',445,$null,$null)`],
    [`$c.ConnectAsync('${A}',445).Wait(200)`],
    [`python3 -c "import socket;s=socket.socket();s.connect(('${A}',445))"`],
  ])("reads the port of a TCP client: %s", (command) => {
    expect(portsOf(command)).toEqual([445]);
  });

  it("reads a list of numbers only for a call whose port is a variable", () => {
    expect(portsOf(`$x=1,2,3; $c.Connect('${A}',445)`)).toEqual([445]);
    expect(portsOf(`$x=1,2,3; Test-NetConnection ${A} -Port 445`)).toEqual([445]);
    expect(portsOf(`21,22,80 | % { $c.Connect($name,$_) }; ping ${A}`)).toEqual([]);
  });

  // #4209: the long form of the object call, and Python's connect_ex.
  it.each([
    [`New-Object System.Net.Sockets.TcpClient -ArgumentList '${A}',445`],
    [`New-Object System.Net.Sockets.TcpClient -ArgumentList "${A}", 445`],
    [`New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList ${A},445`],
    [`New-Object Net.Sockets.TcpClient -ArgumentList @('${A}',445)`],
    [`New-Object Net.Sockets.TcpClient -ArgumentList ('${A}',445)`],
    [`New-Object 'Net.Sockets.TcpClient' -ArgumentList '${A}',445`],
    [`New-Object Net.Sockets.TcpClient -Args '${A}',445`],
    [`powershell -c "New-Object Net.Sockets.TcpClient -ArgumentList \\"${A}\\",445"`],
    [`python3 -c "import socket;s=socket.socket();print(s.connect_ex(('${A}',445)))"`],
  ])("reads the port of -ArgumentList and of connect_ex: %s", (command) => {
    expect(portsOf(command)).toEqual([445]);
  });

  it.each([
    [
      "a % loop with -ArgumentList",
      `powershell "21,22,80,443 | % { New-Object Net.Sockets.TcpClient -ArgumentList '${A}',$_ }"`,
    ],
    [
      "a foreach loop with -ArgumentList @()",
      `powershell "foreach ($p in 21,22,80,443) { New-Object Net.Sockets.TcpClient -ArgumentList @('${A}',$p) }"`,
    ],
    [
      "a Python block",
      `python3 -c "import socket\nfor p in [21, 22, 80, 443]:\n s=socket.socket()\n if s.connect_ex(('${A}', p))==0: print(p)"`,
    ],
    [
      "a Python list expression",
      `python3 -c "import socket;print([p for p in [21,22,80,443] if socket.socket().connect_ex(('${A}',p))==0])"`,
    ],
    [
      "a Python list in round brackets",
      `python3 -c 'import socket;[socket.socket().connect_ex(("${A}",port)) for port in (21,22,80,443)]'`,
    ],
    [
      "a Python loop with connect",
      `python3 -c 'import socket;[socket.socket().connect(("${A}",port)) for port in (21,22,80,443)]'`,
    ],
    [
      "a Python loop in escaped quotes",
      `python3 -c "import socket;[socket.socket().connect_ex((\\"${A}\\",p)) for p in [21,22,80,443]]"`,
    ],
  ])("reads every port of a loop: %s", (_name, command) => {
    expect(portsOf(command)).toEqual([21, 22, 80, 443]);
  });

  it("reads no other list of numbers beside a Python call with one port", () => {
    expect(portsOf(`python3 -c "x=[1,2,3];s.connect_ex(('${A}',445))"`)).toEqual([445]);
    expect(portsOf(`python3 -c 's.connect(("${A}",4444));[os.dup2(s.fileno(),f) for f in (0,1,2)]'`)).toEqual(
      [4444],
    );
  });

  it("stays fast on a range( with a long run of spaces and numbers", () => {
    const call = `s.connect_ex(('${A}',p));`;
    const lines = [
      `${call}range(${" ".repeat(1900)}`,
      `${call}range(${"1 , ".repeat(475)}`,
      `${call}${"range( 1,2 ".repeat(170)}`,
    ];
    const start = performance.now();
    for (const line of lines) testedTargets(line);
    expect(performance.now() - start).toBeLessThan(1000);
  });

  const list = (n: number, separator: string): string =>
    Array.from({ length: n }, (_, i) => 101 + i * 2).join(separator);

  it.each([
    ["nmap -p", (n: number) => `nmap -p ${list(n, ",")} ${A}`],
    ["nmap -p without a space", (n: number) => `nmap -p${list(n, ",")} ${A}`],
    ["nc", (n: number) => `nc -zv ${A} ${list(n, " ")}`],
    ["masscan --ports", (n: number) => `masscan --ports ${list(n, ",")} ${A}`],
    [
      "a PowerShell loop",
      (n: number) =>
        `powershell -c "${list(n, ",")} | % { (New-Object Net.Sockets.TcpClient).Connect('${A}',$_) }"`,
    ],
    [
      "a PowerShell loop with -ArgumentList",
      (n: number) =>
        `powershell -c "${list(n, ",")} | % { New-Object Net.Sockets.TcpClient -ArgumentList '${A}',$_ }"`,
    ],
    [
      "a Python loop",
      (n: number) =>
        `python3 -c "import socket;[socket.socket().connect_ex(('${A}',p)) for p in [${list(n, ",")}]]"`,
    ],
  ])("gives one row for one command that names 17 ports, none for 14: %s", (_name, make) => {
    const [row, ...rest] = scans([created(0, make(17))]);
    expect(rest).toEqual([]);
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain(`at least 17 ports on ${A}: 101, 103, 105`);
    expect(row.description).toContain("Counted from command lines between");
    expect(scans([created(0, make(14))])).toEqual([]);
  });

  it.each([
    ["in brackets", (p: number) => `('${A}',${p})`],
    ["after -ArgumentList", (p: number) => ` -ArgumentList '${A}',${p}`],
  ])("gives one row for 20 commands that test one port each with a TCP client: %s", (_name, make) => {
    const rows = Array.from({ length: 20 }, (_, i) =>
      created(i * 5, `powershell -c "New-Object Net.Sockets.TcpClient${make(100 + i)}"`),
    );
    const [row, ...rest] = scans(rows);
    expect(rest).toEqual([]);
    expect(row.description).toContain(`at least 20 ports on ${A}: 100-119`);
  });
});

describe("port scan limits (#4156)", () => {
  const row = (seconds: number, port: number, over: Partial<MappedEvent> = {}): MappedEvent => ({
    timestamp: at(seconds),
    description: "ConnectionRequest",
    severity: "Low",
    mitre: [],
    aggKey: `k${seconds}`,
    asset: "db01.example.test",
    processName: "/usr/bin/nc",
    port,
    ...over,
  });
  const to = { account: "svc", address: A };

  it("says how many records were not checked past the holding limit", () => {
    const scan = createPortScan({ importer: "test", heldMax: 10 });
    for (let i = 0; i < 20; i += 1) scan.noteConnection(row(i, 100 + i), to, i);
    const rows = scan.rows();
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("Low");
    expect(rows[0].description).toContain("10 connection records or command lines were not checked");
  });

  it("says how many scans are not shown past the row limit", () => {
    const scan = createPortScan({ importer: "test", rowsMax: 2 });
    for (let h = 0; h < 5; h += 1)
      for (let i = 0; i < 20; i += 1) scan.noteConnection(row(i, 100 + i, { asset: `ws0${h}` }), to, i);
    const rows = scan.rows();
    expect(rows).toHaveLength(3);
    expect(rows[2].description).toContain("3 further scans");
  });

  it("does not count a row without a readable time", () => {
    const scan = createPortScan({ importer: "test" });
    for (let i = 0; i < 20; i += 1) scan.noteConnection(row(0, 100 + i, { timestamp: "" }), to, i);
    expect(scan.rows()).toEqual([]);
  });
});
