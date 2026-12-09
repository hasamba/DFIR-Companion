import { describe, it, expect } from "vitest";
import { extractAccounts, learnableAccounts } from "../../src/analysis/assetGraph.js";

// #3459: the Story-so-far "accounts" line listed Plug-and-Play device instance IDs (USB drive
// history) and PowerShell script text as accounts. Every sample below is synthetic.
describe("extractAccounts — device instance IDs are not accounts (#3459)", () => {
  const DEVICE_IDS: ReadonlyArray<[string, string]> = [
    ["USB device connected: USBSTOR\\Disk&Ven_ExampleCo&Prod_Portable_2000&Rev_1000", "USBSTOR\\"],
    ["Device: USBSTOR\\DiskExampleCo_Portable_2000_1000 first connected", "USBSTOR\\"],
    ["Device: USBSTOR\\CdRom&Ven_ExampleCo&Prod_Optical", "USBSTOR\\"],
    ["Device: USBSTOR\\Other&Ven_ExampleCo&Prod_SES_Device&Rev_1000", "USBSTOR\\"],
    ["PnP install: SCSI\\Disk&Ven_ExampleCo&Prod_SSD_500", "SCSI\\"],
    ["PnP install: IDE\\DiskExampleCo_HDD_1TB_____1.0", "IDE\\"],
    ["Hub: USB\\VID_1234&PID_5678\\0123456789AB", "USB\\"],
    ["Input: HID\\VID_1234&PID_5678&MI_00", "HID\\"],
    ["Adapter: PCI\\VEN_8086&DEV_1234&SUBSYS_00000000", "PCI\\"],
    ["Portable device: SWD\\WPDBUSENUM\\_??_USBSTOR#Disk", "SWD\\"],
    ["Portable device: WPDBUSENUM\\_??_USBSTOR#Disk&Ven_ExampleCo", "WPDBUSENUM\\"],
    ["Volume: STORAGE\\Volume&ExampleCo", "STORAGE\\"],
  ];

  for (const [description, prefix] of DEVICE_IDS) {
    it(`does not read a ${prefix}… device ID out of "${description}"`, () => {
      expect(extractAccounts(description).some((a) => a.toUpperCase().startsWith(prefix))).toBe(false);
    });
  }

  it("keeps a real account whose domain shares a name with an ambiguous enumerator", () => {
    expect(extractAccounts("logon by ROOT\\alice")).toEqual(["ROOT\\alice"]);
    expect(extractAccounts("logon by STORAGE\\svc_backup")).toEqual(["STORAGE\\svc_backup"]);
    expect(extractAccounts("logon by USB\\jdoe")).toEqual(["USB\\jdoe"]);
    expect(extractAccounts("Logon (EID 4624) - STORAGE\\DiskAdmin")).toEqual(["STORAGE\\DiskAdmin"]);
    expect(extractAccounts("Logon (EID 4624) - ROOT\\dev_ops")).toEqual(["ROOT\\dev_ops"]);
  });
});

describe("extractAccounts — PowerShell variables are not accounts (#3459)", () => {
  it('does not read "Domain\\$_" out of script text', () => {
    expect(extractAccounts('Get-ADUser | ForEach-Object { "Domain\\$_" }')).toEqual([]);
  });

  it('does not read an interpolated "$Domain\\$User" pair', () => {
    expect(extractAccounts('Write-Host "$Domain\\$User logged in"')).toEqual([]);
  });

  it('does not read a named variable out of "CORP\\$User"', () => {
    expect(extractAccounts('Script block: Write-Host "CORP\\$User"')).toEqual([]);
  });

  it("keeps a machine account and a Unicode user", () => {
    expect(extractAccounts("logon by CORP\\WS01$")).toEqual(["CORP\\WS01$"]);
    expect(extractAccounts("logon by CORP\\用户")).toEqual(["CORP\\用户"]);
  });
});

describe("extractAccounts — a mixed description yields only the real accounts (#3459)", () => {
  it("lists just the logon account", () => {
    const d =
      'Logon (EID 4624) - CORP\\jdoe, USBSTOR\\Disk&Ven_ExampleCo&Prod_Portable_2000 attached; script: "Domain\\$_"';
    expect(extractAccounts(d)).toEqual(["CORP\\jdoe"]);
  });
});

describe("learnableAccounts — anonymizer learning is unchanged (#3459)", () => {
  it("still learns what it learned before, so redaction keeps its evidence", () => {
    expect(learnableAccounts("Device: USBSTOR\\DiskExampleCo_Portable_2000_1000")).toContain(
      "USBSTOR\\DiskExampleCo_Portable_2000_1000",
    );
    expect(learnableAccounts('"Domain\\$_"')).toContain("Domain\\$_");
  });
});
