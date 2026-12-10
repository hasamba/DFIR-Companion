import { describe, expect, it } from "vitest";
import type { ConfirmCandidate } from "../../src/analysis/huntConfirmList.js";
import {
  collapseSessionTemp,
  confirmRows,
  extensionOf,
  programGroup,
} from "../../src/analysis/huntConfirmRows.js";

// The confirm-list projection (#3427): one row per file the client has to answer, built from the
// unchanged per-item candidates. Every row keeps each underlying item's exact identity as a part, so
// a mark is still saved per item and the verdict scope never changes.

function cand(over: Partial<ConfirmCandidate>): ConfirmCandidate {
  const family = over.family ?? "program";
  const program = over.program ?? "tool.exe";
  const pathPattern = over.pathPattern ?? "\\tools";
  return {
    key: `${family}|${program}|${pathPattern}`,
    family,
    program,
    pathPattern,
    label: program,
    hostCount: 1,
    hosts: ["WS-1"],
    evidence: ["execution"],
    publishers: [],
    sha256: [],
    sha1: [],
    signers: [],
    firstSeen: "2026-01-02T00:00:00Z",
    reason: "not in the reviewed baseline",
    ...over,
    countedHostKeys: over.countedHostKeys ?? (over.hosts ?? ["WS-1"]).map((h) => `s/C.${h}`),
  };
}

describe("collapseSessionTemp (#3427)", () => {
  it("drops the numbered RDP-session folder directly under a user's or Windows' temp folder", () => {
    expect(collapseSessionTemp("\\users\\*\\appdata\\local\\temp\\24\\setup dir")).toBe(
      "\\users\\*\\appdata\\local\\temp\\setup dir",
    );
    expect(collapseSessionTemp("\\Users\\*\\AppData\\Local\\Temp\\3")).toBe(
      "\\Users\\*\\AppData\\Local\\Temp",
    );
    expect(collapseSessionTemp("\\windows\\temp\\1\\x")).toBe("\\windows\\temp\\x");
  });

  it("shows a GUID folder directly under a temp folder as {GUID}, with or without braces or a session folder", () => {
    const g = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
    expect(collapseSessionTemp(`\\users\\*\\appdata\\local\\temp\\{${g}}`)).toBe(
      "\\users\\*\\appdata\\local\\temp\\{GUID}",
    );
    expect(collapseSessionTemp(`\\Users\\*\\AppData\\Local\\Temp\\3\\{${g.toUpperCase()}}\\setup`)).toBe(
      "\\Users\\*\\AppData\\Local\\Temp\\{GUID}\\setup",
    );
    expect(collapseSessionTemp(`\\windows\\temp\\${g}\\x`)).toBe("\\windows\\temp\\{GUID}\\x");
  });

  it("leaves a GUID folder that is not directly under a temp folder alone", () => {
    const g = "{1b4e28ba-2fa1-11d2-883f-0016d3cca427}";
    for (const p of [
      `\\programdata\\package cache\\${g}`,
      `\\users\\*\\appdata\\local\\temp\\setup dir\\${g}`,
      `\\users\\*\\appdata\\local\\temp\\${g}x`,
    ])
      expect(collapseSessionTemp(p)).toBe(p);
  });

  it("leaves every other folder alone", () => {
    for (const p of [
      "\\users\\*\\appdata\\local\\temp\\setup dir",
      "\\users\\*\\appdata\\local\\temp\\24a\\x",
      "\\tools\\temp\\24\\x",
      "\\program files\\app\\2\\bin",
      "",
    ])
      expect(collapseSessionTemp(p)).toBe(p);
  });
});

describe("extensionOf and programGroup (#3427)", () => {
  it("reads the extension, lower-case, or empty", () => {
    expect(extensionOf("Setup.EXE")).toBe(".exe");
    expect(extensionOf("notes")).toBe("");
    expect(extensionOf("7-zip 23.01 (x64)")).toBe("");
  });

  it("does not read a version number's last part as an extension", () => {
    expect(extensionOf("example runtime x64 - 14.52.30100")).toBe("");
    expect(extensionOf("example tool 2.17")).toBe("");
    expect(extensionOf("archive.7z")).toBe(".7z");
    expect(extensionOf("script.ps1")).toBe(".ps1");
    expect(programGroup("example runtime x64 - 14.52.30100")).toBe("example runtime x64");
  });

  it("folds version-renamed and copied names of one tool to one group name", () => {
    const names = [
      "advanced ip scanner.exe",
      "advanced_ip_scanner_2.5.3850.exe",
      "advanced_ip_scanner_2.5.4594.1 (2).exe",
      "advanced_ip_scanner.exe",
      "Advanced-IP-Scanner-v2.5.exe",
    ];
    expect(new Set(names.map(programGroup))).toEqual(new Set(["advanced ip scanner"]));
    expect(programGroup("7z.exe")).toBe("7z");
  });

  it("puts Windows temp-file names with one prefix in one group, whatever the random part", () => {
    const names = ["xyz1f2e.tmp.exe", "xyzb0c3.tmp.exe", "xyz9.tmp.exe", "XYZ00A1.TMP", "xyzc4d5.tmp.dll"];
    expect(new Set(names.map(programGroup))).toEqual(new Set(["xyz*.tmp (temp-named files)"]));
    expect(programGroup("q7f1a.tmp.exe")).toBe("q*.tmp (temp-named files)");
    expect(programGroup("3e9f.tmp")).toBe("*.tmp (temp-named files)");
  });

  it("puts any other temp-named file in one shared temp group, and leaves ordinary names alone", () => {
    expect(programGroup("is-k2m8p.tmp")).toBe("*.tmp (temp-named files)");
    expect(programGroup("setup_helper.tmp.exe")).toBe("*.tmp (temp-named files)");
    expect(programGroup("template.exe")).toBe("template");
    expect(programGroup("tmp_cleaner.exe")).toBe("tmp cleaner");
    expect(programGroup("python3.11.exe")).toBe("python3.11");
  });
});

describe("confirmRows (#3427)", () => {
  it("leaves shortcut (.lnk) items off the list", () => {
    const rows = confirmRows([cand({ program: "Report 2024.lnk" }), cand({ program: "tool.exe" })]);
    expect(rows.map((r) => r.program)).toEqual(["tool.exe"]);
  });

  it("folds numbered session temp folders and the plain temp folder into one row with every host", () => {
    const base = "\\users\\*\\appdata\\local\\temp";
    const rows = confirmRows([
      cand({ program: "scanner.exe", pathPattern: `${base}\\1\\setup dir`, hosts: ["A"] }),
      cand({ program: "scanner.exe", pathPattern: `${base}\\24\\setup dir`, hosts: ["B"] }),
      cand({ program: "scanner.exe", pathPattern: `${base}\\setup dir`, hosts: ["A", "C"], hostCount: 2 }),
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0].pathPattern).toBe(`${base}\\setup dir`);
    expect(rows[0].hostCount).toBe(3);
    expect(rows[0].hosts).toEqual(["A", "B", "C"]);
    expect(rows[0].parts.map((p) => p.pathPattern).sort()).toEqual([
      `${base}\\1\\setup dir`,
      `${base}\\24\\setup dir`,
      `${base}\\setup dir`,
    ]);
  });

  it("folds one file seen under several evidence families, keeping each family's own identity", () => {
    const a = "a".repeat(64);
    const b = "b".repeat(64);
    const rows = confirmRows([
      cand({ family: "program", sha256: [a], evidence: ["execution"] }),
      cand({ family: "autorun", sha256: [b], evidence: ["autorun"], approvableSigner: "Vendor Inc" }),
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0].families).toEqual(["autorun", "program"]);
    expect(rows[0].evidence).toEqual(["execution", "autorun"]);
    expect(rows[0].parts).toEqual([
      { family: "program", program: "tool.exe", pathPattern: "\\tools", sha256: [a], sha1: [] },
      {
        family: "autorun",
        program: "tool.exe",
        pathPattern: "\\tools",
        sha256: [b],
        sha1: [],
        approvableSigner: "Vendor Inc",
      },
    ]);
  });

  it("folds every copy of one program name into one row, no-path items included, keeping programs apart (#3435)", () => {
    const rows = confirmRows([
      cand({ family: "installed", program: "7-zip", pathPattern: "" }),
      cand({ family: "program", program: "7-zip", pathPattern: "" }),
      cand({ program: "Setup.exe", pathPattern: "\\program files\\vendorinstalltemp{1111}", hosts: ["A"] }),
      cand({ program: "setup.exe", pathPattern: "\\programdata\\package cache\\{2222}", hosts: ["B"] }),
      cand({ program: "SETUP.EXE", pathPattern: "\\users\\*\\downloads", hosts: ["A"] }),
      cand({ program: "setup.exe", pathPattern: "", family: "installed", hosts: ["C"] }),
      cand({ program: "other.exe" }),
    ]);
    expect(rows).toHaveLength(3);
    const setup = rows.find((r) => r.program.toLowerCase() === "setup.exe")!;
    expect(setup.parts).toHaveLength(4);
    expect(setup.paths).toEqual([
      "\\program files\\vendorinstalltemp{1111}",
      "\\programdata\\package cache\\{2222}",
      "\\users\\*\\downloads",
    ]);
    expect(setup.pathPattern).toBe(setup.paths[0]);
    expect(setup.hosts).toEqual(["A", "B", "C"]);
    expect(setup.approvable).toBe(true);
    const zip = rows.find((r) => r.program === "7-zip")!;
    expect(zip.parts).toHaveLength(2);
    expect(zip.paths).toEqual([]);
    expect(zip.approvable).toBe(false);
  });

  it("leaves off a shortcut whose name has a NUL after every letter, and shows such a program cleaned (#3435)", () => {
    const padded = (s: string) => [...s].map((ch) => `${ch}\u0000`).join("");
    const rows = confirmRows([
      cand({ program: padded("my report.lnk") }),
      cand({ program: padded("Tool.exe"), pathPattern: "\\a" }),
      cand({ program: "tool.exe", pathPattern: "\\b" }),
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0].program).not.toContain("\u0000");
    expect(rows[0].program.toLowerCase()).toBe("tool.exe");
    expect(rows[0].extension).toBe(".exe");
    // The stored identity keeps the exact name, so a mark still matches the inventory item.
    expect(rows[0].parts.map((p) => p.program)).toContain(padded("Tool.exe"));
  });

  it("never folds two items whose names are empty once cleaned (#3435)", () => {
    const rows = confirmRows([
      cand({ program: "\u0000", pathPattern: "\\a" }),
      cand({ program: " ", pathPattern: "\\b" }),
    ]);
    expect(rows).toHaveLength(2);
  });

  it("gives a row the same key whichever family comes first", () => {
    const p = cand({ family: "program" });
    const r = cand({ family: "autorun" });
    expect(confirmRows([p, r])[0].key).toBe(confirmRows([r, p])[0].key);
  });

  it("sorts rarest first and carries extension, group, earliest first-seen and unique reasons", () => {
    const rows = confirmRows([
      cand({ program: "wide.exe", hostCount: 5, hosts: ["1", "2", "3", "4", "5"] }),
      cand({ program: "Rare_1.2.exe", firstSeen: "2026-01-03T00:00:00Z", reason: "r1" }),
      cand({ program: "Rare_1.2.exe", family: "autorun", firstSeen: "2026-01-01T00:00:00Z", reason: "r1" }),
    ]);
    expect(rows.map((r) => r.program)).toEqual(["Rare_1.2.exe", "wide.exe"]);
    expect(rows[0]).toMatchObject({
      extension: ".exe",
      group: "rare",
      firstSeen: "2026-01-01T00:00:00Z",
      reasons: ["r1"],
    });
  });

  it("counts the folded row's hosts from every counted host, not the 20 names each part lists", () => {
    const keys = (from: number) => Array.from({ length: 100 }, (_, i) => `s/C.H${from + i}`);
    const shared = Array.from({ length: 20 }, (_, i) => `H${i}`);
    const base = "\\users\\*\\appdata\\local\\temp";
    const rows = confirmRows([
      cand({
        program: "s.exe",
        pathPattern: `${base}\\1\\x`,
        hosts: shared,
        hostCount: 100,
        countedHostKeys: keys(0),
      }),
      cand({
        program: "s.exe",
        pathPattern: `${base}\\2\\x`,
        hosts: shared,
        hostCount: 100,
        countedHostKeys: [...keys(0).slice(0, 20), ...keys(100).slice(0, 80)],
      }),
    ]);
    expect(rows[0].hostCount).toBe(180);
    expect(rows[0].hosts).toHaveLength(20);
  });
});
