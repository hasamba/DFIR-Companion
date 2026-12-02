// Follow-ups from the Velociraptor eval: the download-mark grade (its T1189 was withdrawn, #932 item 3) and
// T1021.001 (RDP lateral movement). T1567.002 (rclone execution) is covered in prefetchExecution.test.
import { describe, it, expect } from "vitest";
import { gradeMotwDownload } from "../../src/analysis/motwDownload.js";
import { rdpLateralSignal } from "../../src/analysis/rdpLateralDetect.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";

// #932 item 3 withdrew the techniques: a mark establishes where a file came from, not that it ran
// (T1204.002) nor that a website compromise delivered it (T1189). The grade stays.
describe("gradeMotwDownload — an internet download is a lead, not an execution or drive-by claim", () => {
  it("grades an internet-zone runnable Medium with no technique", () => {
    const g = gradeMotwDownload("3", "installer.msi");
    expect(g.severity).toBe("Medium");
    expect(g.mitre).toEqual([]);
  });

  it("grades a Restricted-zone (4) runnable Medium with no technique", () => {
    const g = gradeMotwDownload("4", "tool.exe");
    expect(g.severity).toBe("Medium");
    expect(g.mitre).toEqual([]);
  });

  it("says nothing about a trusted-zone or non-runnable download", () => {
    expect(gradeMotwDownload("1", "installer.msi").mitre).toEqual([]); // intranet zone
    expect(gradeMotwDownload("3", "notes.txt").mitre).toEqual([]); // not runnable/container
  });
});

describe("rdpLateralSignal — explicit-credential logon to a remote host (T1021.001)", () => {
  const row = (over: Record<string, unknown> = {}) => ({
    EventID: 4648,
    ComputerName: "WS-01",
    TargetServer: "DC-01",
    InitiatingUser: "svc_backup",
    SourceIP: "10.0.0.5",
    ...over,
  });

  it("grades a 4648 to a remote server by a real user Medium + T1021.001", () => {
    const s = rdpLateralSignal("Custom.DFIR.RDPLateralMovementDetection", row());
    expect(s?.severity).toBe("Medium");
    expect(s?.mitre).toEqual(["T1021.001"]);
    expect(s?.note).toMatch(/DC-01/);
  });

  it("ignores the local boot noise (UMFD-0 -> localhost) that dominates the artifact", () => {
    expect(
      rdpLateralSignal(
        "Custom.DFIR.RDPLateralMovementDetection",
        row({ TargetServer: "localhost", InitiatingUser: "UMFD-0" }),
      ),
    ).toBeNull();
  });

  it("ignores a machine-account principal and a target that is the host itself", () => {
    expect(
      rdpLateralSignal("Custom.DFIR.RDPLateralMovementDetection", row({ InitiatingUser: "WS-01$" })),
    ).toBeNull();
    expect(
      rdpLateralSignal("Custom.DFIR.RDPLateralMovementDetection", row({ TargetServer: "WS-01" })),
    ).toBeNull();
  });

  it("only fires for that artifact, and only on EID 4648", () => {
    expect(rdpLateralSignal("Windows.EventLogs.Evtx", row())).toBeNull();
    expect(rdpLateralSignal("Custom.DFIR.RDPLateralMovementDetection", row({ EventID: 4624 }))).toBeNull();
  });

  it("reads a native 4648's TargetServerName / SubjectUserName field names too (not only the artifact aliases)", () => {
    const native = {
      EventID: 4648,
      Computer: "WS-01",
      TargetServerName: "DC-01",
      SubjectUserName: "svc_backup",
      IpAddress: "10.0.0.5",
    };
    const s = rdpLateralSignal("Custom.DFIR.RDPLateralMovementDetection", native);
    expect(s?.mitre).toEqual(["T1021.001"]);
  });

  // #3200 — a 4648's address is the TARGET's (winAddressFields.ts, #3096), and the event records
  // credentials presented, not a session that was opened.
  describe("note wording (#3200)", () => {
    const native = (over: Record<string, unknown> = {}) => ({
      EventID: 4648,
      Computer: "WS-A",
      TargetServerName: "WS-B",
      SubjectUserName: "alice",
      IpAddress: "198.51.100.20",
      ...over,
    });
    const sig = (r: Record<string, unknown>) =>
      rdpLateralSignal("Custom.DFIR.RDPLateralMovementDetection", r);

    it("labels the 4648 address as the target's, never 'from'", () => {
      const note = sig(native())?.note ?? "";
      expect(note).not.toMatch(/from 198\.51\.100\.20/);
      expect(note).toMatch(/WS-B \(target address 198\.51\.100\.20\)/);
    });

    it("calls it an attempt, not RDP lateral movement", () => {
      const note = sig(native())?.note ?? "";
      expect(note).not.toMatch(/RDP lateral movement/);
      expect(note).toMatch(/attempt/i);
      // the content tagger greps descriptions for tool names; the note must not plant one
      expect(note).not.toMatch(/psexec|runas/i);
    });

    it("keeps the literal (EID 4648) and explicit-credential text other code selects on", () => {
      const note = sig(native())?.note ?? "";
      expect(note).toMatch(/\(EID 4648\)/);
      expect(note).toMatch(/explicit-credential/);
    });

    it("words the artifact's SourceIP column the same way", () => {
      const note = sig(row({ SourceIP: "198.51.100.30" }))?.note ?? "";
      expect(note).toMatch(/DC-01 \(target address 198\.51\.100\.30\)/);
      expect(note).not.toMatch(/from 198\.51\.100\.30/);
    });

    it("shows no address text when the address is '-', blank or missing", () => {
      for (const ip of ["-", "", "  "]) {
        const note = sig(native({ IpAddress: ip }))?.note ?? "";
        expect(note).not.toMatch(/target address/);
        expect(note).not.toMatch(/ from /);
      }
      expect(sig(row({ SourceIP: undefined }))?.note).not.toMatch(/target address/);
    });

    it("keeps the grade and the technique", () => {
      const s = sig(native());
      expect(s?.severity).toBe("Medium");
      expect(s?.mitre).toEqual(["T1021.001"]);
    });
  });
});

describe("RDP-lateral artifact — the suppressed boot rows are not re-raised by the overlay/floor", () => {
  it("keeps local UMFD boot 4648 rows at Info through the full parse, and grades a remote one Medium + T1021.001", () => {
    const rows = [
      // local boot noise — must stay Info despite the artifact name ending in 'Detection' and the flat 4648 overlay.
      {
        EventID: 4648,
        ComputerName: "WS-01",
        TargetServer: "localhost",
        TargetAccount: "UMFD-0",
        InitiatingUser: "WS-01$",
      },
      // a real remote pivot.
      {
        EventID: 4648,
        ComputerName: "WS-01",
        TargetServer: "DC-01",
        TargetAccount: "svc",
        InitiatingUser: "svc_backup",
        SourceIP: "10.0.0.9",
      },
    ];
    const r = parseVelociraptorJson(JSON.stringify(rows), {
      artifact: "Custom.DFIR.RDPLateralMovementDetection",
      aggregate: false,
    });
    const remote = r.events.find((e) => (e.description || "").includes("DC-01"));
    const boot = r.events.find(
      (e) => (e.description || "").includes("UMFD-0") || (e.description || "").includes("localhost"),
    );
    expect(remote?.severity).toBe("Medium");
    expect(remote?.mitreTechniques).toContain("T1021.001");
    expect(boot?.severity).toBe("Info"); // NOT re-raised to Medium/T1078
  });

  it("the imported description names the target address and an attempt (#3200)", () => {
    const rows = [
      {
        EventID: 4648,
        Computer: "WS-A",
        TargetServerName: "WS-B",
        SubjectUserName: "alice",
        IpAddress: "198.51.100.20",
      },
    ];
    const r = parseVelociraptorJson(JSON.stringify(rows), {
      artifact: "Custom.DFIR.RDPLateralMovementDetection",
      aggregate: false,
    });
    const d = r.events.find((e) => (e.description || "").includes("WS-B"))?.description ?? "";
    expect(d).toMatch(/\(EID 4648\)/);
    expect(d).toMatch(/WS-B \(target address 198\.51\.100\.20\)/);
    expect(d).not.toMatch(/from 198\.51\.100\.20/);
    expect(d).not.toMatch(/RDP lateral movement/);
    expect(d).toMatch(/\(T1021\.001\)/);
  });
});
