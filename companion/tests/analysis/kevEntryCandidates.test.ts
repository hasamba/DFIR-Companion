import { describe, expect, it } from "vitest";
import {
  buildKevEntryCandidates,
  collectStepText,
  kevEntryTaskDescription,
  MAX_CANDIDATES_PER_ROW,
} from "../../src/analysis/kevEntryCandidates.js";
import { buildKevCatalog, type KevEntry } from "../../src/analysis/kev.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3598: exploitation-shaped behaviour + the product behind it → that product's KEV entries, as an
// unverified lead. Every value here is synthetic.

const kev = (
  cveID: string,
  vendorProject: string,
  product: string,
  over: Partial<KevEntry> = {},
): KevEntry => ({
  cveID,
  vendorProject,
  product,
  vulnerabilityName: `${product} flaw ${cveID}`,
  dateAdded: "2021-11-03",
  shortDescription: "x",
  requiredAction: "Apply updates per vendor instructions.",
  dueDate: "2021-11-17",
  knownRansomwareCampaignUse: "Unknown",
  ...over,
});

const CATALOG = buildKevCatalog([
  kev("CVE-2021-26855", "Microsoft", "Exchange Server", { knownRansomwareCampaignUse: "Known" }),
  kev("CVE-2021-34473", "Microsoft", "Exchange Server", { dateAdded: "2021-11-03" }),
  kev("CVE-2024-21410", "Microsoft", "Exchange Server", { dateAdded: "2024-02-15" }),
  kev("CVE-2022-26134", "Atlassian", "Confluence Server and Data Center", {
    knownRansomwareCampaignUse: "Known",
  }),
  kev("CVE-2023-34362", "Progress", "MOVEit Transfer"),
  kev("CVE-2019-0604", "Microsoft", "SharePoint"),
]);

const SHELL = "C:\\Windows\\System32\\cmd.exe";

function procEvent(
  over: Partial<ForensicEvent> & { parentExe?: string; parentCmd?: string } = {},
): ForensicEvent {
  const { parentExe = "C:\\Windows\\System32\\inetsrv\\w3wp.exe", parentCmd, ...rest } = over;
  const cmd =
    parentCmd ?? `… -ap "MSExchangeOWAAppPool" -v "v4.0" -c "C:\\inetpub\\temp\\apppools\\x.config"`;
  return {
    id: "e1",
    timestamp: "2023-05-02T10:00:00Z",
    description: `Suspicious child: Image=${SHELL} - CommandLine=cmd /c whoami - ParentImage=${parentExe} - ParentCommandLine=${cmd} @ HOST-A`,
    severity: "High",
    mitreTechniques: ["T1190", "T1059"],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "HOST-A",
    path: SHELL,
    processName: "cmd.exe",
    parentName: "w3wp.exe",
    canonical: {
      process: { name: "cmd.exe", parent: { name: "w3wp.exe", executable: parentExe, commandLine: cmd } },
    },
    ...rest,
  } as ForensicEvent;
}

function writeEvent(path: string, over: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id: "w1",
    timestamp: "2023-05-01T09:00:00Z",
    description: `File created (EID 11) - Image=C:\\Windows\\System32\\inetsrv\\w3wp.exe - TargetFilename=${path}`,
    severity: "High",
    mitreTechniques: ["T1505.003"],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "HOST-B",
    path,
    ...over,
  };
}

describe("buildKevEntryCandidates — positives", () => {
  it("an Exchange app-pool worker spawning a shell lists Exchange KEV CVEs, ransomware first", () => {
    const [row] = buildKevEntryCandidates([procEvent()], CATALOG);
    expect(row).toMatchObject({
      id: "HOST-A|ms-exchange",
      host: "HOST-A",
      productLabel: "Microsoft Exchange Server",
    });
    expect(row.candidates.map((c) => c.cveID)).toEqual([
      "CVE-2021-26855",
      "CVE-2024-21410",
      "CVE-2021-34473",
    ]);
    expect(row.candidateTotal).toBe(3);
    expect(row.ransomwareTotal).toBe(1);
    expect(row.evidence[0]).toMatchObject({ eventId: "e1", field: "parentCommandLine" });
    expect(row.collectStep).toContain(
      "Microsoft Exchange Server build number and installed updates on HOST-A as of 2023-05-02",
    );
  });

  it("marks a CVE CISA listed after the first evidence, without hiding it", () => {
    const [row] = buildKevEntryCandidates([procEvent()], CATALOG);
    const late = row.candidates.find((c) => c.cveID === "CVE-2024-21410");
    const early = row.candidates.find((c) => c.cveID === "CVE-2021-34473");
    expect(late?.listedAfterEvidence).toBe(true);
    expect(early?.listedAfterEvidence).toBe(false);
  });

  it("a webshell written into Exchange's OWA folder lists Exchange", () => {
    const rows = buildKevEntryCandidates(
      [
        writeEvent(
          "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\FrontEnd\\HttpProxy\\owa\\auth\\x.aspx",
        ),
      ],
      CATALOG,
    );
    expect(rows.map((r) => [r.host, r.productId, r.evidence[0].field])).toEqual([
      ["HOST-B", "ms-exchange", "writtenPath"],
    ]);
  });

  it("a Confluence Tomcat worker spawning a shell lists Confluence", () => {
    const e = procEvent({
      parentExe: "C:\\Program Files\\Atlassian\\Confluence\\bin\\tomcat9.exe",
      parentCmd: "//RS//Confluence",
    });
    expect(buildKevEntryCandidates([e], CATALOG).map((r) => r.productId)).toEqual(["atlassian-confluence"]);
  });

  it("a webshell written under MOVEit Transfer's wwwroot lists MOVEit", () => {
    const rows = buildKevEntryCandidates([writeEvent("C:\\MOVEitTransfer\\wwwroot\\human2.aspx")], CATALOG);
    expect(rows.map((r) => r.productId)).toEqual(["progress-moveit-transfer"]);
  });

  it("groups host spellings through the resolver and keeps the earliest evidence first", () => {
    const rows = buildKevEntryCandidates(
      [
        procEvent({ id: "e2", asset: "host-a.corp.example" }),
        procEvent({ id: "e1", timestamp: "2023-05-01T00:00:00Z" }),
      ],
      CATALOG,
      { resolveHost: () => "HOST-A" },
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].evidence.map((e) => e.eventId)).toEqual(["e1", "e2"]);
    expect(rows[0].evidenceTotal).toBe(2);
  });

  it("caps the listed CVEs but reports the full count", () => {
    const many = buildKevCatalog(
      Array.from({ length: 12 }, (_, i) => kev(`CVE-2020-${1000 + i}`, "Microsoft", "Exchange Server")),
    );
    const [row] = buildKevEntryCandidates([procEvent()], many);
    expect(row.candidates).toHaveLength(MAX_CANDIDATES_PER_ROW);
    expect(row.candidateTotal).toBe(12);
  });
});

describe("buildKevEntryCandidates — negatives", () => {
  it("a bare IIS worker with no Exchange app pool or path lists nothing", () => {
    const e = procEvent({ parentCmd: '… -ap "DefaultAppPool" -v "v4.0"' });
    expect(buildKevEntryCandidates([e], CATALOG)).toEqual([]);
  });

  it("text an attacker typed into the child command line is never product evidence", () => {
    const e = procEvent({
      parentCmd: '… -ap "DefaultAppPool"',
      description: `Suspicious child: Image=${SHELL} - CommandLine=cmd /c echo ParentCommandLine=-ap MSExchangeOWAAppPool - ParentImage=C:\\Windows\\System32\\inetsrv\\w3wp.exe - ParentCommandLine=… -ap "DefaultAppPool" @ HOST-A`,
    });
    expect(buildKevEntryCandidates([e], CATALOG)).toEqual([]);
  });

  it("the image path of a process row (a renamed shell under a product folder) is not a written file", () => {
    const e = procEvent({
      parentCmd: "x",
      path: "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\FrontEnd\\HttpProxy\\owa\\w3wp.exe",
      parentExe: "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
    });
    expect(buildKevEntryCandidates([e], CATALOG)).toEqual([]);
  });

  it("an event without T1190 or T1505.003 is not exploitation-shaped", () => {
    expect(buildKevEntryCandidates([procEvent({ mitreTechniques: ["T1059"] })], CATALOG)).toEqual([]);
  });

  it("a row with no host is skipped", () => {
    expect(buildKevEntryCandidates([procEvent({ asset: "" })], CATALOG)).toEqual([]);
  });

  it("no catalog, an empty catalog, or a product with no KEV entries lists nothing", () => {
    expect(buildKevEntryCandidates([procEvent()], undefined)).toEqual([]);
    expect(buildKevEntryCandidates([procEvent()], buildKevCatalog([]))).toEqual([]);
    const sharepointOnly = buildKevCatalog([kev("CVE-2019-0604", "Microsoft", "SharePoint")]);
    expect(buildKevEntryCandidates([procEvent()], sharepointOnly)).toEqual([]);
  });

  it("an ordinary deploy write outside a product folder lists nothing", () => {
    expect(
      buildKevEntryCandidates([writeEvent("C:\\inetpub\\wwwroot\\site\\default.aspx")], CATALOG),
    ).toEqual([]);
  });
});

describe("buildKevEntryCandidates — evidence provenance (#3598 review)", () => {
  it("a row with no structured parent command line offers no app-pool evidence, whatever its text says", () => {
    const e = procEvent();
    const legacy = {
      ...e,
      canonical: {
        process: {
          name: "cmd.exe",
          parent: { name: "w3wp.exe", executable: "C:\\Windows\\System32\\inetsrv\\w3wp.exe" },
        },
      },
    } as ForensicEvent;
    expect(legacy.description).toContain("MSExchangeOWAAppPool");
    expect(buildKevEntryCandidates([legacy], CATALOG)).toEqual([]);
  });

  it("a T1505.003 row that is not a file create never offers its path as a written file", () => {
    const e = writeEvent(
      "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\FrontEnd\\HttpProxy\\owa\\x.exe",
      {
        description:
          "Process create (EID 1) - Image=C:\\Program Files\\Microsoft\\Exchange Server\\V15\\FrontEnd\\HttpProxy\\owa\\x.exe",
      },
    );
    expect(buildKevEntryCandidates([e], CATALOG)).toEqual([]);
  });

  it("a USN FileCreate row counts as a write", () => {
    const e = writeEvent("C:\\MOVEitTransfer\\wwwroot\\human2.aspx", {
      description: "UsnJrnl: human2.aspx FileCreate C:\\MOVEitTransfer\\wwwroot\\human2.aspx",
    });
    expect(buildKevEntryCandidates([e], CATALOG).map((r) => r.productId)).toEqual([
      "progress-moveit-transfer",
    ]);
  });

  it("keeps every triggering event for the per-event note, beyond the five linked", () => {
    const events = Array.from({ length: 7 }, (_, i) =>
      procEvent({ id: `e${i}`, timestamp: `2023-05-0${i + 1}T00:00:00Z` }),
    );
    const [row] = buildKevEntryCandidates(events, CATALOG);
    expect(row.evidence).toHaveLength(5);
    expect(row.noteEventIds).toEqual(["e0", "e1", "e2", "e3", "e4", "e5", "e6"]);
  });
});

describe("KEV product spellings (#3606)", () => {
  it("an Exchange entry CISA filed as plain 'Exchange' is an Exchange candidate too", () => {
    const catalog = buildKevCatalog([kev("CVE-2021-42321", "Microsoft", "Exchange")]);
    const [row] = buildKevEntryCandidates([procEvent()], catalog);
    expect(row.candidates.map((c) => c.cveID)).toEqual(["CVE-2021-42321"]);
  });

  it("does not take Exchange Online Protection or other Exchange-named products", () => {
    const catalog = buildKevCatalog([kev("CVE-2099-0001", "Microsoft", "Exchange Online Protection")]);
    expect(buildKevEntryCandidates([procEvent()], catalog)).toEqual([]);
  });
});

describe("helpers", () => {
  it("the Playbook task text names no CVE and no KEV candidate (the AI reads task text)", () => {
    const [row] = buildKevEntryCandidates([procEvent()], CATALOG);
    const text = `${row.taskTitle}\n${kevEntryTaskDescription(row)}`;
    expect(text).not.toMatch(/CVE-\d{4}-\d+/);
    expect(text).not.toMatch(/\bKEV\b/);
    expect(row.taskTitle).toBe("Collect Microsoft Exchange Server build and installed updates on HOST-A");
  });

  it("collectStepText falls back to 'as of the incident' without a readable time", () => {
    expect(collectStepText("Microsoft Exchange Server", "HOST-A", "unknown")).toContain("as of the incident");
  });
});
