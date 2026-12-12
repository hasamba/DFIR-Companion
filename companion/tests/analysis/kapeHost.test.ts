import { describe, it, expect } from "vitest";
import {
  kapeFolderFields,
  kapeFolderHostCandidate,
  matchKnownHost,
  stampKapeHost,
} from "../../src/analysis/kapeHost.js";
import { buildHostAliasIndex } from "../../src/analysis/hostAlias.js";
import { cleanDescription } from "../../src/analysis/correlate.js";

// #3610: a KAPE / EZ Tools CSV names no host, so the import gives its rows the declared host, or the
// KAPE output folder's machine name when the case already knows that machine.

describe("kapeFolderHostCandidate — the machine-name slot of a KAPE output path", () => {
  it("reads the folder above a module category, on either separator", () => {
    expect(kapeFolderHostCandidate("SP-01/FileSystem/20250720_MFTECmd_$J_Output.csv")).toBe("SP-01");
    expect(kapeFolderHostCandidate("E:\\Cases\\mout\\SP-01\\FileSystem\\x_$J_Output.csv")).toBe("SP-01");
    expect(kapeFolderHostCandidate("/evidence/Modules/WS-7/ProgramExecution/PECmd_Output.csv")).toBe("WS-7");
  });

  it("reads the folder above a target collection's drive letter", () => {
    expect(kapeFolderHostCandidate("SP-01/C/$Extend/$J")).toBe("SP-01");
    expect(kapeFolderHostCandidate("Targets/SP-01/C/$MFT")).toBe("SP-01");
  });

  it("names nothing for a path outside the two layouts", () => {
    expect(kapeFolderHostCandidate("x_$J_Output.csv")).toBe("");
    expect(kapeFolderHostCandidate("tools/chainsaw.json")).toBe("");
    expect(kapeFolderHostCandidate("SP-01/parsed/x_$J_Output.csv")).toBe(""); // not a KAPE category
    expect(kapeFolderHostCandidate("SP-01/FileSystem/deeper/x.csv")).toBe(""); // no ancestor search
    expect(kapeFolderHostCandidate("C:\\KAPE\\x.csv")).toBe(""); // `C:` is not a drive-letter folder
  });

  it("names nothing when the slot is not a valid host name", () => {
    expect(kapeFolderHostCandidate("mdest_%m/FileSystem/x.csv")).toBe("");
    expect(kapeFolderHostCandidate("2025-07-20/FileSystem/x.csv")).toBe(""); // a date folder
    expect(kapeFolderHostCandidate("1234/FileSystem/x.csv")).toBe(""); // no letter
  });

  it("is only offered for a KAPE import's server-side path", () => {
    expect(kapeFolderFields("kape", "/e/SP-01/FileSystem/x.csv")).toEqual({ kapeFolderHost: "SP-01" });
    expect(kapeFolderFields("chainsaw", "/e/SP-01/FileSystem/x.csv")).toEqual({});
    expect(kapeFolderFields("kape", undefined)).toEqual({});
  });
});

describe("matchKnownHost — the folder counts only as a host the case already knows", () => {
  it("returns the case's own spelling for a full-name or short-name match", () => {
    expect(matchKnownHost("sp-01", ["WS-7", "SP-01"])).toBe("SP-01");
    expect(matchKnownHost("SP-01", ["sp-01.corp.example"])).toBe("sp-01.corp.example");
  });

  it("returns nothing for a name the case has never seen (a case name, the KAPE workstation)", () => {
    expect(matchKnownHost("Case-3610", ["SP-01"])).toBe("");
    expect(matchKnownHost("KAPE-WS", ["SP-01"])).toBe("");
    expect(matchKnownHost("", ["SP-01"])).toBe("");
  });

  it("returns nothing when the short name is two different machines", () => {
    expect(matchKnownHost("SP-01", ["sp-01.a.example", "sp-01.b.example"])).toBe("");
  });

  it("matches when the alias index says the spellings are one machine", () => {
    const index = buildHostAliasIndex([{ hostname: "sp-01", fqdn: "sp-01.corp.example" }], {});
    expect(matchKnownHost("SP-01", ["sp-01.corp.example", "sp-01.corp.example."], index)).toBe(
      "sp-01.corp.example",
    );
  });
});

describe("stampKapeHost — hostless rows only, with a note on where the host came from", () => {
  const rows = [
    { description: "UsnJrnl: spinstall0.aspx FileCreate", asset: undefined as string | undefined },
    { description: "UsnJrnl: a.txt FileCreate", asset: undefined as string | undefined },
  ];

  it("stamps a declared host on every row", () => {
    const out = stampKapeHost(rows, { host: "SP-01", basis: "declared" });
    expect(out.map((e) => e.asset)).toEqual(["SP-01", "SP-01"]);
    expect(out[0].description).toBe(
      "UsnJrnl: spinstall0.aspx FileCreate [host source: SP-01 declared for this import]",
    );
    expect(rows[0].asset).toBeUndefined(); // the input is not mutated
  });

  it("says when the host came from the folder name", () => {
    const out = stampKapeHost(rows, { host: "SP-01", basis: "folder" });
    expect(out[0].description).toContain(
      "[host source: SP-01 from the KAPE output folder name, a host in the case]",
    );
  });

  it("leaves a file whose own rows name a host exactly as it is", () => {
    const own = [
      { description: "Prefetch", asset: "WS-7" },
      { description: "derived lead", asset: undefined },
    ];
    expect(stampKapeHost(own, { host: "SP-01", basis: "declared" })).toEqual(own);
  });

  it("is a registered derived note, so the dedup key ignores where the host came from", () => {
    const declared = stampKapeHost(rows, { host: "SP-01", basis: "declared" })[0].description;
    const folder = stampKapeHost(rows, { host: "SP-01", basis: "folder" })[0].description;
    expect(cleanDescription(declared)).toBe(cleanDescription(folder));
    expect(cleanDescription(declared)).toBe(rows[0].description);
  });

  it("changes nothing without a host", () => {
    expect(stampKapeHost(rows, undefined)).toEqual(rows);
  });
});
