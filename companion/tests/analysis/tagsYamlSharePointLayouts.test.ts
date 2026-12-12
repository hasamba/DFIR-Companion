import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger, applyToForensicEvent } from "../../src/analysis/tagger.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { parseKapeCsv } from "../../src/analysis/kapeImport.js";
import { stampKapeHost } from "../../src/analysis/kapeHost.js";
import { buildKevCatalog } from "../../src/analysis/kev.js";
import { buildKevEntryCandidates } from "../../src/analysis/kevEntryCandidates.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3603: a webshell written into SharePoint's LAYOUTS folder (ToolShell, CVE-2025-53770/53771,
// dropped spinstall0.aspx there from encoded PowerShell that w3wp.exe spawned) matched no web-root
// rule, so it stayed Info and never reached the forensic timeline or the KEV entry-points panel.
//   • High   — w3wp.exe itself writing a page there, or a documented ToolShell page name (any create).
//   • Medium — a script host / LOLBin writing a page there: ToolShell's writer; SharePoint's supported
//              deployment (WSP via OWSTIMER/WSSADMIN, CUs via msiexec/setup) never writes from one.
//   • tag only (no technique) — any other create there: a monthly CU recreates many LAYOUTS pages.
// These run the REAL importers and the SHIPPED ruleset.

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const BY_W3WP = "sharepoint_layouts_script_write";
const TOOLSHELL = "sharepoint_toolshell_file";
const BY_SCRIPTHOST = "sharepoint_layouts_scripthost_write";
const CREATED = "sharepoint_layouts_page_created";
const GRADING = [BY_W3WP, TOOLSHELL, BY_SCRIPTHOST];

const LAYOUTS_16 =
  "C:\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS";
const LAYOUTS_15_SHORT = "C:\\PROGRA~1\\COMMON~1\\MICROS~1\\WEBSER~1\\15\\TEMPLATE\\LAYOUTS";
const USN_PARENT =
  ".\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS";

const W3WP = "C:\\Windows\\System32\\inetsrv\\w3wp.exe";
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

type Graded = { event: ForensicEvent; severity: string; mitre: string[]; ruleIds: string[]; tags: string[] };

function tag(mapped: Partial<ForensicEvent>): Graded {
  const event = {
    ...mapped,
    id: "e1",
    relatedFindingIds: [],
    sourceScreenshots: [],
    mitreTechniques: mapped.mitreTechniques ?? [],
  } as unknown as ForensicEvent;
  const proposal = runTagger([event], RULES).perEvent[0];
  const after = proposal ? applyToForensicEvent(event, proposal) : event;
  return {
    event: after,
    severity: after.severity,
    mitre: after.mitreTechniques ?? [],
    ruleIds: proposal?.ruleIds ?? [],
    tags: proposal?.tags ?? [],
  };
}

function sysmonWrite(image: string, target: string): Graded {
  const rec = {
    "@timestamp": "2025-07-18T18:06:41Z",
    channel: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "SP-01",
    event_id: 11,
    message: "File created",
    event_data: { Image: image, TargetFilename: target },
  };
  return tag(parseSiemExport(JSON.stringify([rec])).events[0]);
}

function usn(name: string, parent: string, reason: string): Graded {
  const ext = name.slice(name.lastIndexOf("."));
  const csv = [
    "Name,Extension,EntryNumber,ParentPath,UpdateReasons,UpdateTimestamp",
    `${name},${ext},5,${parent},${reason},2025-07-18 18:06:41`,
  ].join("\n");
  return tag(parseKapeCsv(csv).events[0]);
}

describe("bundled data/tags.yaml — SharePoint LAYOUTS writes (#3603)", () => {
  it("loads the grading rules with T1505.003 and the catch-all with no technique or grade", () => {
    const rule = (id: string) => RULES.rules.find((r) => r.id === id);
    expect(rule(BY_W3WP)?.severity).toBe("High");
    expect(rule(TOOLSHELL)?.severity).toBe("High");
    expect(rule(BY_SCRIPTHOST)?.severity).toBe("Medium");
    for (const id of GRADING) expect(rule(id)?.mitre).toEqual(["T1505.003"]);
    expect(rule(CREATED)?.severity).toBeUndefined();
    expect(rule(CREATED)?.mitre ?? []).toEqual([]);
  });

  it("grades the ToolShell write — PowerShell dropping spinstall0.aspx — High, through the name rule", () => {
    const r = sysmonWrite(POWERSHELL, `${LAYOUTS_16}\\spinstall0.aspx`);
    expect(r.ruleIds).toEqual(expect.arrayContaining([TOOLSHELL, BY_SCRIPTHOST, CREATED]));
    expect(r.severity).toBe("High");
    expect(r.mitre).toContain("T1505.003");
  });

  it("grades a ToolShell page name High from USN alone, and in the 8.3 short path", () => {
    const fromUsn = usn("spinstallb.aspx", USN_PARENT, "FileCreate");
    expect(fromUsn.ruleIds).toContain(TOOLSHELL);
    expect(fromUsn.severity).toBe("High");
    const short = sysmonWrite("C:\\Windows\\explorer.exe", `${LAYOUTS_15_SHORT}\\info3.aspx`);
    expect(short.ruleIds).toContain(TOOLSHELL);
    expect(short.severity).toBe("High");
  });

  it("grades w3wp.exe writing any page into LAYOUTS High", () => {
    const r = sysmonWrite(W3WP, `${LAYOUTS_16}\\ghost.aspx`);
    expect(r.ruleIds).toContain(BY_W3WP);
    expect(r.ruleIds).not.toContain(BY_SCRIPTHOST);
    expect(r.severity).toBe("High");
  });

  for (const writer of [
    POWERSHELL,
    "C:\\Windows\\System32\\certutil.exe",
    "C:\\Windows\\System32\\cmd.exe",
  ]) {
    it(`grades ${writer.split("\\").pop()} writing an unknown page into LAYOUTS Medium`, () => {
      const r = sysmonWrite(writer, `${LAYOUTS_16}\\a1b2.aspx`);
      expect(r.ruleIds).toContain(BY_SCRIPTHOST);
      expect(r.ruleIds).not.toContain(BY_W3WP);
      expect(r.ruleIds).not.toContain(TOOLSHELL);
      expect(r.severity).toBe("Medium");
    });
  }

  // SharePoint servicing and solution deployment write LAYOUTS pages all the time.
  for (const writer of [
    "C:\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\16\\BIN\\OWSTIMER.EXE",
    "C:\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\16\\BIN\\WSSADMIN.EXE",
    "C:\\Windows\\System32\\msiexec.exe",
    "C:\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\16\\BIN\\psconfig.exe",
  ]) {
    it(`does not grade ${writer.split("\\").pop()} writing a LAYOUTS page — only tags it`, () => {
      const r = sysmonWrite(writer, `${LAYOUTS_16}\\Settings.aspx`);
      expect(r.ruleIds.filter((id) => GRADING.includes(id))).toEqual([]);
      expect(r.ruleIds).toContain(CREATED);
      expect(r.tags).toContain("sharepoint-layouts-write");
      expect(r.mitre).not.toContain("T1505.003");
    });
  }

  it("does not grade a USN create of an ordinary LAYOUTS page (a CU recreates many)", () => {
    const r = usn("viewlsts.aspx", USN_PARENT, "FileCreate");
    expect(r.ruleIds.filter((id) => GRADING.includes(id))).toEqual([]);
    expect(r.ruleIds).toContain(CREATED);
    expect(r.mitre).not.toContain("T1505.003");
  });

  it("leaves a USN overwrite of spinstall0.aspx alone — only a create is graded", () => {
    expect(
      usn("spinstall0.aspx", USN_PARENT, "DataOverwrite").ruleIds.filter((id) => GRADING.includes(id)),
    ).toEqual([]);
  });

  for (const [image, target] of [
    [POWERSHELL, `${LAYOUTS_16}\\core.js`],
    [W3WP, `${LAYOUTS_16}\\styles\\theme.css`],
    [POWERSHELL, "C:\\Users\\a\\Desktop\\TEMPLATE\\LAYOUTS\\spinstall0.aspx"],
    // A backup or restore that keeps the tree is not a live SharePoint server (#3603 review).
    [POWERSHELL, `D:\\Backup\\SP01${LAYOUTS_16.slice(2)}\\spinstall0.aspx`],
    [POWERSHELL, `E:\\restore${LAYOUTS_16.slice(2)}\\a1b2.aspx`],
    [
      W3WP,
      "C:\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\14\\TEMPLATE\\LAYOUTS\\x.aspx",
    ],
  ] as const) {
    it(`leaves ${target} alone`, () => {
      expect(sysmonWrite(image, target).ruleIds.filter((id) => GRADING.includes(id))).toEqual([]);
    });
  }
});

describe("SharePoint ToolShell write → Possible Entry Points (KEV) panel (#3603)", () => {
  const catalog = buildKevCatalog([
    {
      cveID: "CVE-2025-53770",
      vendorProject: "Microsoft",
      product: "SharePoint",
      vulnerabilityName: "Microsoft SharePoint Deserialization of Untrusted Data Vulnerability",
      dateAdded: "2025-07-20",
      shortDescription: "",
      requiredAction: "",
      dueDate: "2025-07-21",
      knownRansomwareCampaignUse: "Known",
    },
    {
      cveID: "CVE-2023-29357",
      vendorProject: "Microsoft",
      product: "SharePoint Server",
      vulnerabilityName: "Microsoft SharePoint Server Privilege Escalation Vulnerability",
      dateAdded: "2024-01-10",
      shortDescription: "",
      requiredAction: "",
      dueDate: "2024-01-31",
      knownRansomwareCampaignUse: "Unknown",
    },
  ]);

  it("an imported spinstall0.aspx write lists SharePoint's KEV entries for that host", () => {
    const graded = sysmonWrite(POWERSHELL, `${LAYOUTS_16}\\spinstall0.aspx`).event;
    const rows = buildKevEntryCandidates([graded], catalog);
    expect(rows.map((r) => [r.productId, r.host])).toEqual([["ms-sharepoint", "SP-01"]]);
    expect(rows[0].candidates.map((c) => c.cveID)).toEqual(["CVE-2025-53770", "CVE-2023-29357"]);
  });

  it("a High ToolShell name in a copied tree is not graded, so it lists nothing", () => {
    const graded = sysmonWrite(POWERSHELL, `D:\\Backup\\SP01${LAYOUTS_16.slice(2)}\\spinstall0.aspx`).event;
    expect(buildKevEntryCandidates([graded], catalog)).toEqual([]);
  });

  // #3610: a USN journal row names no host, so it could not be listed — until the import gives it one.
  it("a USN-only ToolShell create lists SharePoint once the import gave the row its host", () => {
    const csv = [
      "Name,Extension,EntryNumber,ParentPath,UpdateReasons,UpdateTimestamp",
      `spinstall0.aspx,.aspx,5,${USN_PARENT},FileCreate,2025-07-18 18:06:41`,
    ].join("\n");
    const parsed = parseKapeCsv(csv).events;
    expect(buildKevEntryCandidates([tag(parsed[0]).event], catalog)).toEqual([]); // hostless: nothing
    const [hosted] = stampKapeHost(parsed, { host: "SP-01", basis: "folder" });
    const graded = tag(hosted);
    expect(graded.severity).toBe("High"); // the host note does not stop the rule firing
    const rows = buildKevEntryCandidates([graded.event], catalog);
    expect(rows.map((r) => [r.productId, r.host])).toEqual([["ms-sharepoint", "SP-01"]]);
  });

  it("an ungraded servicing write lists nothing", () => {
    const graded = sysmonWrite("C:\\Windows\\System32\\msiexec.exe", `${LAYOUTS_16}\\Settings.aspx`).event;
    expect(buildKevEntryCandidates([graded], catalog)).toEqual([]);
  });
});
