// #4079 — Velociraptor netstat rows carry structured source/destination addresses, in every real
// column shape, so named-location labels and address readers see them. All values are synthetic.
import { describe, it, expect } from "vitest";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { labelRowsForWrite } from "../../src/analysis/superWriteLabel.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const HOST = "WS01.example.com";
const LOCAL = "10.0.0.5";
const REMOTE = "203.0.113.20";
const OTHER = "198.51.100.7";

interface Conn {
  raddr?: string;
  rport?: number;
  lport?: number;
}

type Shape = (c: Conn) => Record<string, unknown>;

const base = { Fqdn: HOST, Pid: 100, Name: "svc.exe" };

// Windows.Network.Netstat: netstat()'s nested addresses selected as dotted columns.
const windows: Shape = ({ raddr = REMOTE, rport = 443, lport = 50000 }) => ({
  ...base,
  _Source: "Windows.Network.Netstat",
  Type: "TCP",
  Status: "ESTAB",
  "Laddr.IP": LOCAL,
  "Laddr.Port": lport,
  "Raddr.IP": raddr,
  "Raddr.Port": rport,
});
// Linux.Network.Netstat.
const linux: Shape = ({ raddr = REMOTE, rport = 443, lport = 50000 }) => ({
  ...base,
  _Source: "Linux.Network.Netstat",
  State: "Established",
  LocalAddr: LOCAL,
  LocalPort: lport,
  RemoteAddr: raddr,
  RemotePort: rport,
});
// Linux.Network.Netstat before 2025-08: nested address objects, no top-level Pid/Name (#4099).
const linuxOld: Shape = ({ raddr = REMOTE, rport = 443, lport = 50000 }) => ({
  Fqdn: HOST,
  _Source: "Linux.Network.Netstat",
  inode: "1",
  State: "Established",
  uid: "0",
  ProcessInfo: { Pid: 100, Command: "svc.exe\n" },
  LocalAddr: { IP: LOCAL, Port: lport },
  RemoteAddr: { IP: raddr, Port: rport },
});
// Windows.Network.NetstatEnriched: flat columns.
const enriched: Shape = ({ raddr = REMOTE, rport = 443, lport = 50000 }) => ({
  ...base,
  _Source: "Windows.Network.NetstatEnriched",
  Status: "ESTAB",
  Laddr: LOCAL,
  Lport: lport,
  Raddr: raddr,
  Rport: rport,
});

const parse = (rows: object[]) => parseVelociraptorJson(JSON.stringify(rows), { aggregate: true }).events;

describe.each([
  ["Windows.Network.Netstat (dotted columns)", windows],
  ["Linux.Network.Netstat", linux],
  ["Linux.Network.Netstat, nested address objects", linuxOld],
  ["Windows.Network.NetstatEnriched (flat)", enriched],
])("%s", (_name, shape) => {
  it("stores the addresses and remote port, and keeps them in the text", () => {
    const [event] = parse([shape({})]);
    expect(event.description).toContain(`${LOCAL}:50000 → ${REMOTE}:443`);
    expect(event).toMatchObject({ srcIp: LOCAL, dstIp: REMOTE, port: 443 });
  });

  it("gives a listening socket no destination", () => {
    const [event] = parse([shape({ raddr: "0.0.0.0", rport: 0 })]);
    expect(event.dstIp).toBeUndefined();
    expect(event.port).toBeUndefined();
  });

  it("keeps different remote addresses apart", () => {
    const events = parse([shape({}), shape({ raddr: OTHER })]);
    expect(events.map((e) => e.dstIp).sort()).toEqual([OTHER, REMOTE].sort());
  });

  it("still folds one remote seen from different ephemeral ports", () => {
    const events = parse([shape({ lport: 50000 }), shape({ lport: 50001 })]);
    expect(events).toHaveLength(1);
    expect(events[0].count).toBe(2);
  });
});

describe("named location", () => {
  it("labels a netstat row whose remote address is inside the location", () => {
    const events = parse([windows({})]).map((e, i) => ({ ...e, id: `e${i}` })) as unknown as ForensicEvent[];
    const ledger = {
      namedLocations: [
        {
          key: "loc-1",
          at: "2026-06-01T00:00:00Z",
          after: { name: "Test Egress", trusted: true, cidrs: [`${REMOTE}/32`] },
        },
      ],
    };
    const [row] = labelRowsForWrite(events, ledger);
    expect(row.description).toContain(`[named location: ${REMOTE}`);
    expect(row.description).toContain("Test Egress");
  });
});

// #4089 — the stock artifacts write the established state as ESTAB (Windows, MacOS), Established
// (Linux) or ESTABLISHED (NetstatEnriched on Linux). Only a public peer is worth a Low.
describe("established-state grading", () => {
  const grade = (shape: Shape, state: string, raddr = REMOTE) => {
    const row = shape({ raddr });
    const key = "State" in row ? "State" : "Status";
    return parse([{ ...row, [key]: state }])[0];
  };

  it.each([
    ["ESTAB", windows],
    ["Established", linux],
    ["ESTABLISHED", enriched],
    ["Established", linuxOld],
  ])("grades %s to an outside address Low and keeps the spelling", (state, shape) => {
    const event = grade(shape, state);
    expect(event.severity).toBe("Low");
    expect(event.description).toContain(` - ${state} - `);
  });

  it.each(["LISTEN", "Listening", "TIME_WAIT", "ESTABLISHING"])("leaves %s as Info", (state) => {
    expect(grade(windows, state).severity).toBe("Info");
  });

  it.each([
    "10.0.0.9",
    "172.16.0.9",
    "192.168.1.9",
    "fe80::1",
    "fe90::1",
    "fd00::5",
    "100.64.0.5",
    "169.254.1.1",
    "127.0.0.53",
    "::1",
    "0.0.0.0",
    "::",
    "::ffff:10.0.0.9",
    "::ffff:127.0.0.1",
  ])("leaves an established connection to %s as Info", (raddr) => {
    expect(grade(windows, "ESTAB", raddr).severity).toBe("Info");
  });

  it.each(["2001:db8::20", "::ffff:203.0.113.20"])("grades an outside peer %s Low", (raddr) => {
    expect(grade(windows, "ESTAB", raddr).severity).toBe("Low");
  });
});

// #4097 — the Linux and MacOS artifacts keep the owning process in a nested column. Shapes follow the
// upstream artifact definitions; none has a top-level Name, and Linux.Network.Netstat has no Pid.
describe("nested process columns", () => {
  it("names the program on a row with nested address objects", () => {
    const [event] = parse([linuxOld({})]);
    expect(event.processName).toBe("svc.exe");
    expect(event.description).toContain("svc.exe (pid 100)");
  });

  const nested = (pid: number, comm: string, source = "Linux.Network.Netstat/TCP4") => ({
    Fqdn: HOST,
    _Source: source,
    State: "Established",
    LocalAddr: LOCAL,
    LocalPort: 50000,
    RemoteAddr: REMOTE,
    RemotePort: 443,
    ProcessInfo: {
      Pid: pid,
      Command: `${comm}\n`,
      CommandLine: comm,
      Filename: "socket:[1]",
      Type: "socket",
      Inode: "1",
    },
  });

  it.each(["Linux.Network.Netstat/TCP4", "Linux.Network.Netstat/TCP6"])(
    "names the program and pid from ProcessInfo (%s)",
    (source) => {
      const result = parseVelociraptorJson(JSON.stringify([nested(4242, "curl", source)]), {
        aggregate: true,
      });
      expect(result.events[0].processName).toBe("curl");
      expect(result.events[0].description).toContain("curl (pid 4242)");
      expect(result.iocs).toContainEqual(expect.objectContaining({ type: "process", value: "curl" }));
    },
  );

  it("keeps a socket with no owner as an unnamed process", () => {
    const [event] = parse([{ ...nested(0, ""), ProcessInfo: null }]);
    expect(event.processName).toBeUndefined();
    expect(event.description).toMatch(/^.{0,40}process - /);
    expect(event.description).not.toContain("pid");
  });

  it("keeps two programs to one remote apart", () => {
    const events = parse([nested(4242, "curl"), nested(812, "sshd")]);
    expect(events.map((e) => e.processName).sort()).toEqual(["curl", "sshd"]);
  });

  it.each([
    ["Linux.Network.NetstatEnriched", "ESTABLISHED"],
    ["MacOS.Network.Netstat", "ESTAB"],
  ])("names the program from ProcInfo (%s)", (source, status) => {
    const [event] = parse([
      {
        Fqdn: HOST,
        _Source: source,
        Laddr: LOCAL,
        Lport: 50000,
        Raddr: REMOTE,
        Rport: 443,
        Pid: 4242,
        Status: status,
        ProcInfo: { Name: "curl", Exe: "/usr/bin/curl", CommandLine: "curl", Username: "analyst" },
        CallChain: "systemd -> bash -> curl",
        ChildrenTree: null,
      },
    ]);
    expect(event.processName).toBe("curl");
    expect(event.description).toContain("curl (pid 4242)");
  });
});
