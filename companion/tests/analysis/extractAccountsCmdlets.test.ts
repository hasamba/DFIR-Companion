import { describe, it, expect } from "vitest";
import { extractAccounts } from "../../src/analysis/assetGraph.js";

// The Story-so-far "accounts" line listed module-qualified PowerShell cmdlets as accounts:
// "PowerShellGet\Find-Module", and — where the long module name was broken mid-word in the event
// text — "rShell.Core\Where-Object", "nagement\Get-PackageSource". A Verb-Noun cmdlet is never an
// account, however the module half was cut. Every value below is synthetic.
describe("extractAccounts — module-qualified cmdlets are not accounts", () => {
  const SAMPLES: readonly string[] = [
    "CommandInvocation: PowerShellGet\\Find-Module",
    "Microsoft.Powe\nrShell.Core\\Where-Object",
    "Microsoft.PowerS\nhell.Core\\Where-Object",
    "PackageMa\nnagement\\Get-PackageSource",
    "Microsoft.PowerShell.Uti\nlity\\Select-Object",
    "Microsoft.Powe\nrShell.Core\\Get-Command",
    "Module PSReadLine\\Set-PSReadLineOption loaded",
    "Pipeline: Microsoft.Powe rShell.Core\\ForEach-Object",
  ];

  for (const description of SAMPLES) {
    it(`reads no account out of ${JSON.stringify(description)}`, () => {
      expect(extractAccounts(description)).toEqual([]);
    });
  }

  it("keeps the real account beside a cmdlet", () => {
    expect(extractAccounts("Run by CORP\\jdoe: PowerShellGet\\Find-Module")).toEqual(["CORP\\jdoe"]);
  });
});

// Only an approved PowerShell verb, a hyphen and a capitalised noun reads as a cmdlet. The one cost:
// an account literally named like a cmdlet (CORP\Get-Ready) is dropped from these surfaces.
describe("extractAccounts — hyphenated accounts stay", () => {
  const KEPT: ReadonlyArray<readonly [string, string]> = [
    ["Logon (EID 4624) - CORP\\svc-backup", "CORP\\svc-backup"],
    ["Logon (EID 4624) - CORP\\get-admin", "CORP\\get-admin"],
    ["Logon (EID 4624) - CORP\\Getter-Bob", "CORP\\Getter-Bob"],
    ["Logon (EID 4624) - CORP\\Set-up", "CORP\\Set-up"],
    ["Logon (EID 4624) - NT AUTHORITY\\SYSTEM", "AUTHORITY\\SYSTEM"],
  ];

  for (const [description, account] of KEPT) {
    it(`keeps ${account}`, () => {
      expect(extractAccounts(description)).toContain(account);
    });
  }
});
