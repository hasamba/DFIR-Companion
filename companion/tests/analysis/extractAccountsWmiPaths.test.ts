import { describe, it, expect } from "vitest";
import { extractAccounts, learnableAccounts } from "../../src/analysis/assetGraph.js";

// The Story-so-far "accounts" line listed WMI namespaces ("root\cimv2", "root\wmi") and the last two
// folders of a non-English path whose folder name has a space ("…\מחלקת כספים\דוחות"). Every value
// below is synthetic.
describe("extractAccounts — WMI namespaces are not accounts", () => {
  const SAMPLES: readonly string[] = [
    "WMI query against root\\cimv2: SELECT * FROM Win32_Process",
    "Namespace = root\\wmi",
    "Get-WmiObject -Namespace ROOT\\SecurityCenter2 -Class AntiVirusProduct",
    "__EventFilter created in root\\subscription",
    "Connected to Root\\StandardCimv2",
    "Provider loaded in root\\default",
  ];

  for (const description of SAMPLES) {
    it(`reads no account out of ${JSON.stringify(description)}`, () => {
      expect(extractAccounts(description)).toEqual([]);
    });
  }

  it("keeps a real account under a ROOT domain", () => {
    expect(extractAccounts("Logon (EID 4624) - ROOT\\alice")).toEqual(["ROOT\\alice"]);
  });

  it("keeps a real account beside a namespace", () => {
    expect(extractAccounts("CORP\\jdoe queried root\\cimv2")).toEqual(["CORP\\jdoe"]);
  });
});

describe("extractAccounts — non-English path segments are not accounts", () => {
  const SAMPLES: readonly string[] = [
    "File opened: D:\\שיתוף\\מחלקת כספים\\דוחות",
    "Folder created \\\\fs01\\ציבורי\\מחלקת כספים\\דוחות",
    "Opened C:\\Users\\Public\\Dokumente der Firma\\Berichte",
    "Accessed E:\\Partage\\Équipe finance\\Rapports",
  ];

  for (const description of SAMPLES) {
    it(`reads no account out of ${JSON.stringify(description)}`, () => {
      expect(extractAccounts(description)).toEqual([]);
    });
  }

  it("keeps a non-English account written as prose after a path", () => {
    expect(extractAccounts("Opened D:\\שיתוף\\דוח.xlsx - by משרד\\דנה")).toEqual(["משרד\\דנה"]);
  });

  it("keeps a non-English account outside any path", () => {
    expect(extractAccounts("Logon (EID 4624) - משרד\\דנה")).toEqual(["משרד\\דנה"]);
  });

  it("leaves the anonymizer's wider reading unchanged", () => {
    expect(learnableAccounts("File opened: D:\\שיתוף\\מחלקת כספים\\דוחות")).toContain("כספים\\דוחות");
  });
});
