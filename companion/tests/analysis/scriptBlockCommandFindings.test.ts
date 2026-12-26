import {
  SCRIPT_COMMAND_FINDING_REASON,
  SCRIPT_COMMAND_PIPELINE_FINDING_REASON,
  isRuleFindingReason,
} from "../../src/analysis/ruleFindingReasons.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { describe, it, expect } from "vitest";
import { backfillScriptCommandFindings } from "../../src/analysis/scriptBlockCommandFindings.js";
import {
  SCRIPT_COMMAND_FINDING_ID_PREFIX,
  isDeterministicFindingId,
} from "../../src/analysis/responseSchema.js";
import { applyFalsePositive, type FalsePositiveMarker } from "../../src/analysis/falsePositive.js";
import type { Finding, ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";

// The real INC-2026-001 Phase-2 script block, trimmed; hostnames are example.com-shaped and
// LAB.INVALID is the simulation's own domain.
const BLOCK = [
  "Creating Scriptblock text (1 of 1):",
  "foreach($cmd in @('nltest /dclist:LAB.INVALID','Get-ADDomain','Get-ADUser -Filter *'," +
    "'Get-ADGroupMember \"Domain Admins\"','Get-Process','Get-GPResultantSetOfPolicy')){Invoke-Decoy $cmd}",
  "@{command='ntdsutil.exe ac in ntds ifm cr fu C:\\Users\\Public\\Music\\1';blockedBy='Windows Defender';executed=$false}",
  "@{method='Cobalt Strike psexec_psh';namedPipe='\\\\.\\pipe\\fullduplex_84';pipeCreated=$false}",
].join("\n");

function ev(p: Partial<ForensicEvent>): ForensicEvent {
  return {
    id: p.id ?? "e1",
    timestamp: p.timestamp ?? "2026-09-22T08:33:05Z",
    description: p.description ?? "DetectRaptor Evtx detection: Suspicious Powershell Commandlets (EID 4104)",
    severity: p.severity ?? "High",
    asset: p.asset ?? "ws07.example.com",
    message: p.message ?? BLOCK,
    mitreTechniques: p.mitreTechniques ?? [],
    relatedFindingIds: p.relatedFindingIds ?? [],
    sourceScreenshots: [],
    ...p,
  };
}

/** A row that records who ran the script: a SID, a name, or both. */
const ranBy = (p: Partial<ForensicEvent>, who: { id?: string; name?: string }): ForensicEvent =>
  ev({
    ...p,
    canonical: {
      ...(who.name ? { actor: { kind: "account", name: who.name } } : {}),
      account: who,
    } as ForensicEvent["canonical"],
  });

const ALL_TECHNIQUES = [
  "T1018",
  "T1482",
  "T1087.002",
  "T1069.002",
  "T1615",
  "T1057",
  "T1003.003",
  "T1021.002",
  "T1570",
];

function finding(p: Partial<Finding>): Finding {
  return {
    id: p.id ?? "f3",
    severity: p.severity ?? "High",
    confidence: 70,
    title: p.title ?? "Credential access: mimikatz and LSASS",
    description: "…",
    relatedIocs: [],
    mitreTechniques: p.mitreTechniques ?? ["T1003.001", "T1059.001"],
    sourceScreenshots: [],
    firstSeen: "2026-09-22T08:00:00Z",
    lastUpdated: "2026-09-22T09:00:00Z",
    status: "open",
    ...p,
  };
}

function state(events: ForensicEvent[], findings: Finding[] = []): InvestigationState {
  return {
    caseId: "INC-2026-001",
    findings,
    forensicTimeline: events,
    iocs: [],
    timeline: [],
    mitreTechniques: [],
    keyQuestions: [],
    nextSteps: [],
    openThreads: [],
    uncertainties: [],
    updatedAt: "2026-09-22T09:00:00Z",
  } as unknown as InvestigationState;
}

const ts = "2026-09-22T10:00:00Z";
const all = (s: InvestigationState) => new Set(s.forensicTimeline.map((e) => e.id));

describe("backfillScriptCommandFindings", () => {
  it("raises the gap the scored case had: a row folded into an unrelated finding", () => {
    const s = state([ev({ id: "7e2", relatedFindingIds: ["f3"] })], [finding({})]);
    const next = backfillScriptCommandFindings(s, all(s), ts);
    const mint = next.findings.find((f) => f.id.startsWith(SCRIPT_COMMAND_FINDING_ID_PREFIX));
    expect(mint).toBeTruthy();
    expect(mint!.severity).toBe("Medium");
    expect(isRuleFindingReason(mint!.confidenceReason)).toBe(true); // #3227
    expect(mint!.mitreTechniques).toEqual(
      expect.arrayContaining(["T1482", "T1069.002", "T1615", "T1057", "T1003.003", "T1021.002"]),
    );
    expect(mint!.title).toContain("ws07.example.com");
    expect(mint!.description).toContain("nltest /dclist:LAB.INVALID");
    expect(next.forensicTimeline[0].relatedFindingIds).toEqual(["f3", mint!.id]);
  });

  it("says the commands were present, not that they ran, and repeats the script's own qualifiers", () => {
    const s = state([ev({})]);
    const mint = backfillScriptCommandFindings(s, all(s), ts).findings[0];
    expect(mint.description).toMatch(/not that they executed/i);
    expect(mint.description).toContain("executed=$false");
    expect(mint.description).toContain("blockedBy='Windows Defender'");
  });

  it("stays quiet when a linked finding already carries the techniques", () => {
    const covered = finding({
      id: "f9",
      mitreTechniques: ALL_TECHNIQUES,
    });
    const s = state([ev({ relatedFindingIds: ["f9"] })], [covered]);
    expect(backfillScriptCommandFindings(s, all(s), ts)).toBe(s);
  });

  it("claims only the techniques that are still uncovered", () => {
    const s = state(
      [ev({ relatedFindingIds: ["f9"] })],
      [finding({ id: "f9", mitreTechniques: ["T1018", "T1057", "T1615", "T1482"] })],
    );
    const mint = backfillScriptCommandFindings(s, all(s), ts).findings.find((f) =>
      f.id.startsWith(SCRIPT_COMMAND_FINDING_ID_PREFIX),
    )!;
    expect(mint.mitreTechniques).toEqual(expect.arrayContaining(["T1069.002", "T1003.003"]));
    expect(mint.mitreTechniques).not.toContain("T1057");
    expect(mint.mitreTechniques).not.toContain("T1615");
  });

  it("folds the techniques into the High backfill's own finding instead of a second one (Codex review)", () => {
    // A row imported before this feature carries none of the new techniques, so the f-auto finding
    // the High backfill just built from it does not either.
    const auto = finding({ id: "f-auto-7e2", mitreTechniques: ["T1059.001"] });
    const s = state([ev({ id: "7e2", relatedFindingIds: ["f-auto-7e2"] })], [auto]);
    const next = backfillScriptCommandFindings(s, all(s), ts);
    expect(next.findings).toHaveLength(1);
    expect(next.findings[0].id).toBe("f-auto-7e2");
    expect(next.findings[0].mitreTechniques).toEqual(
      expect.arrayContaining(["T1059.001", "T1069.002", "T1003.003", "T1482"]),
    );
    expect(next.forensicTimeline[0].relatedFindingIds).toEqual(["f-auto-7e2"]);
  });

  it("never mints for one routine low-specificity command on its own", () => {
    const s = state([
      ev({ message: "Creating Scriptblock text (1 of 1):\nGet-Process | Sort-Object CPU -Descending" }),
    ]);
    expect(backfillScriptCommandFindings(s, all(s), ts)).toBe(s);
  });

  it("mints for one high-specificity command alone", () => {
    const s = state([
      ev({ message: "Creating Scriptblock text (1 of 1):\nntdsutil.exe ac in ntds ifm cr fu C:\\t" }),
    ]);
    const next = backfillScriptCommandFindings(s, all(s), ts);
    expect(next.findings).toHaveLength(1);
    expect(next.findings[0].mitreTechniques).toEqual(["T1003.003"]);
  });

  it("collapses the detector views of one script block into a single finding", () => {
    const s = state([
      ev({ id: "7e2", description: "DetectRaptor Evtx detection: Commandlets (EID 4104)" }),
      ev({ id: "7e3", description: "DetectRaptor Evtx detection: Keywords2 (EID 4104)" }),
      ev({ id: "1e8", description: "Velociraptor Sigma: Potentially Malicious PwSh (EID 4104)" }),
    ]);
    const next = backfillScriptCommandFindings(s, all(s), ts);
    expect(next.findings).toHaveLength(1);
    expect(next.findings[0].id).toBe(`${SCRIPT_COMMAND_FINDING_ID_PREFIX}1e8`); // lex-first event id
    for (const e of next.forensicTimeline) expect(e.relatedFindingIds).toEqual([next.findings[0].id]);
  });

  // #4212: one false-positive mark covers one finding, so two accounts must not share one.
  describe("the same commands run by two accounts", () => {
    const ADMIN = "S-1-5-21-1000000001-1000000002-1000000003-1104";
    const INTRUDER = "S-1-5-21-1000000001-1000000002-1000000003-1105";
    const minted = (s: InvestigationState) =>
      s.findings.filter((f) => f.id.startsWith(SCRIPT_COMMAND_FINDING_ID_PREFIX));

    it("gives one finding per account, with one title and the account in the text", () => {
      const s = state([ranBy({ id: "a1" }, { id: ADMIN }), ranBy({ id: "b1" }, { id: INTRUDER })]);
      const next = backfillScriptCommandFindings(s, all(s), ts);
      const [one, two] = minted(next);
      expect(minted(next).map((f) => f.id)).toEqual(["f-cmd-a1", "f-cmd-b1"]);
      expect(one.title).toBe(two.title);
      expect(one.description).toContain(`by account ${ADMIN}`);
      expect(one.description).not.toContain(INTRUDER);
      expect(two.description).toContain(INTRUDER);
      const again = backfillScriptCommandFindings(next, all(next), ts);
      expect(again.findings).toHaveLength(2);
    });

    it("reads one account from its name, and prefers the SID when a row holds both", () => {
      const s = state([
        ranBy({ id: "a1" }, { name: "CORP\\demo-a" }),
        ranBy({ id: "a2" }, { name: "corp\\DEMO-A" }),
        ranBy({ id: "b1" }, { id: ADMIN, name: "CORP\\demo-b" }),
        ranBy({ id: "b2" }, { id: ADMIN }),
        ranBy({ id: "c1" }, { id: "S-1-5-18" }),
        ranBy({ id: "c2" }, { name: "NT AUTHORITY\\SYSTEM" }),
      ]);
      const next = backfillScriptCommandFindings(s, all(s), ts);
      expect(next.forensicTimeline.map((e) => e.relatedFindingIds[0])).toEqual([
        "f-cmd-a1",
        "f-cmd-a1",
        "f-cmd-b1",
        "f-cmd-b1",
        "f-cmd-c1",
        "f-cmd-c1",
      ]);
      expect(minted(next)[1].description).toContain("by account CORP\\demo-b");
      expect(minted(next)[2].description).toContain("by account SYSTEM");
    });

    /** A row about something else that records an account's SID with its name. */
    const linking = (name: string, domain?: string) =>
      ev({
        id: "z1",
        description: "Process created: notepad.exe",
        message: "",
        canonical: { account: { id: ADMIN, name, domain } } as ForensicEvent["canonical"],
      });

    it("reads a SID and a name as one account when another row records both", () => {
      const views = [ranBy({ id: "a1" }, { id: ADMIN }), ranBy({ id: "a2" }, { name: "CORP\\demo-a" })];
      const apart = state(views);
      expect(minted(backfillScriptCommandFindings(apart, all(apart), ts))).toHaveLength(2);
      const s = state([...views, linking("CORP\\demo-a", "CORP")]);
      const next = backfillScriptCommandFindings(s, all(s), ts);
      expect(minted(next).map((f) => f.id)).toEqual(["f-cmd-a1"]);
      expect(minted(next)[0].description).toContain("by account CORP\\demo-a");
    });

    it("writes the SID when the linked name could leave the case unmasked", () => {
      const s = state([ranBy({ id: "a1" }, { id: ADMIN }), linking("zorbaq")]);
      const [f] = minted(backfillScriptCommandFindings(s, all(s), ts));
      expect(f.description).toContain(`by account ${ADMIN}`);
      expect(f.description).not.toContain("zorbaq");
    });

    it("lets a mark cover the rows of the same account that a later import links to it", () => {
      const views = [ranBy({ id: "a1" }, { id: ADMIN }), ranBy({ id: "a2" }, { name: "CORP\\demo-a" })];
      const before = state(views);
      const first = backfillScriptCommandFindings(before, all(before), ts);
      const [marked] = minted(first);
      const mark: FalsePositiveMarker = {
        id: "m1",
        kind: "finding",
        ref: marked.title,
        findingId: marked.id,
        reason: "authorized-test",
        note: "",
        markedAt: ts,
        markedBy: "anonymous",
      };
      expect(minted(applyFalsePositive(first, [mark])).map((f) => f.id)).toEqual(["f-cmd-a2"]);

      const after = state([...views, linking("CORP\\demo-a", "CORP")]);
      const second = backfillScriptCommandFindings(after, all(after), ts);
      expect(minted(second).map((f) => f.id)).toEqual(["f-cmd-a1"]);
      expect(minted(applyFalsePositive(second, [mark]))).toEqual([]);
    });

    it("joins a view with no account to the only account, and leaves it alone when there are two", () => {
      const one = state([ev({ id: "x1" }), ranBy({ id: "a1" }, { id: ADMIN })]);
      const joined = backfillScriptCommandFindings(one, all(one), ts);
      expect(minted(joined).map((f) => f.id)).toEqual(["f-cmd-a1"]);
      expect(joined.forensicTimeline[0].relatedFindingIds).toEqual(["f-cmd-a1"]);

      const two = state([
        ev({ id: "x1" }),
        ranBy({ id: "a1" }, { id: ADMIN }),
        ranBy({ id: "b1" }, { id: INTRUDER }),
      ]);
      const apart = backfillScriptCommandFindings(two, all(two), ts);
      expect(minted(apart).map((f) => f.id)).toEqual(["f-cmd-x1", "f-cmd-a1", "f-cmd-b1"]);
      expect(minted(apart)[0].description).not.toContain("by account");
    });

    it("counts an account whose row another finding accounts for already", () => {
      const covering = finding({ id: "f9", mitreTechniques: ALL_TECHNIQUES });
      const s = state(
        [
          ev({ id: "x1" }),
          ranBy({ id: "a1", relatedFindingIds: ["f9"] }, { id: ADMIN }),
          ranBy({ id: "b1" }, { id: INTRUDER }),
        ],
        [covering],
      );
      const next = backfillScriptCommandFindings(s, all(s), ts);
      expect(minted(next).map((f) => f.id)).toEqual(["f-cmd-x1", "f-cmd-b1"]);
    });

    it("does not write an account that could leave the case unmasked", () => {
      const service = "S-1-5-82-1000000001-1000000002-1000000003-1000000004-1000000005";
      const s = state([ranBy({ id: "a1" }, { id: service }), ranBy({ id: "b1" }, { name: "zorbaq" })]);
      const next = backfillScriptCommandFindings(s, all(s), ts);
      expect(minted(next)).toHaveLength(2);
      expect(JSON.stringify(minted(next))).not.toMatch(/zorbaq|S-1-5-82/);
    });

    it("writes the SID of a user on an Entra-joined computer, which the anonymiser masks", () => {
      const entra = "S-1-12-1-1000000001-1000000002-1000000003-1000000004";
      const s = state([ranBy({ id: "a1" }, { id: entra })]);
      const [f] = minted(backfillScriptCommandFindings(s, all(s), ts));
      expect(f.description).toContain(`by account ${entra}`);
    });
  });

  it("keeps two different scripts, and the same script on another day, apart", () => {
    const s = state([
      ev({ id: "a1" }),
      ev({ id: "b1", timestamp: "2026-10-04T02:00:00Z" }),
      ev({ id: "c1", message: "Creating Scriptblock text (1 of 1):\nnltest /domain_trusts /all_trusts" }),
    ]);
    expect(backfillScriptCommandFindings(s, all(s), ts).findings).toHaveLength(3);
  });

  it("refuses the case's own collector, by origin and by the footprint note", () => {
    const s = state([
      ev({ id: "c1", origin: "collector" }),
      ev({
        id: "c2",
        severity: "Critical",
        description:
          "Sigma: Potential WinAPI Calls Via PowerShell (EID 4104) [DFIR collector footprint — script the Velociraptor client ran from its tool tree]",
      }),
    ]);
    expect(backfillScriptCommandFindings(s, all(s), ts)).toBe(s);
  });

  it("refuses a process row and prose that merely name the commands", () => {
    const s = state([
      ev({
        id: "p1",
        description: "Process created: nltest.exe",
        commandLine: "nltest /dclist:LAB.INVALID",
        message: "",
      }),
      ev({
        id: "p2",
        description: "Sigma rule notes: detects gpresult, Get-ADGroupMember and ntdsutil ifm usage",
        message: "",
      }),
    ]);
    expect(backfillScriptCommandFindings(s, all(s), ts)).toBe(s);
  });

  it("only reads events the synthesis scope holds", () => {
    const s = state([ev({ id: "out" })]);
    expect(backfillScriptCommandFindings(s, new Set<string>(), ts)).toBe(s);
  });

  it("is idempotent — a second run reads its own finding as coverage", () => {
    const s = state([ev({})]);
    const once = backfillScriptCommandFindings(s, all(s), ts);
    const twice = backfillScriptCommandFindings(once, all(once), ts);
    expect(twice.findings).toHaveLength(1);
    expect(twice.forensicTimeline[0].relatedFindingIds).toHaveLength(1);
  });

  it("mints an id only a deterministic pass may write", () => {
    const s = state([ev({})]);
    expect(isDeterministicFindingId(backfillScriptCommandFindings(s, all(s), ts).findings[0].id)).toBe(true);
  });
});

// #4279: a 4103/800 record shows that a pipeline ran, which script text alone does not.
describe("the finding's wording by kind of record", () => {
  const PWSH = "Microsoft-Windows-PowerShell/Operational";
  const OLD = "Windows PowerShell";
  // Cmdlets, so that every record shape yields the same literal commands and the rows group.
  const COMMAND = "Get-ADTrust; Get-ADGroupMember;";
  const CONTEXT =
    "\tDetailSequence=1\r\n\tDetailTotal=1\r\n\r\n\tUserId=CORP\\demo-a\r\n\tHostName=ConsoleHost";

  const row = (channel: string, eventId: number, data: object, id: string): ForensicEvent => {
    const [e] = parseSiemExport(
      JSON.stringify([
        {
          event_id: eventId,
          channel,
          computer_name: "ws07.example.com",
          "@timestamp": "2026-09-22T08:33:05Z",
          event_data: data,
        },
      ]),
    ).events;
    return { ...(e as unknown as ForensicEvent), id, relatedFindingIds: [] };
  };
  const invoked = (id = "i1") =>
    row(
      OLD,
      800,
      { param1: COMMAND, param2: CONTEXT, param3: `CommandInvocation(nltest): "${COMMAND}"` },
      id,
    );
  const untaken = (id = "u1") =>
    row(
      OLD,
      800,
      {
        param1: `if ($false) { ${COMMAND} }; Get-Date`,
        param2: CONTEXT,
        param3: 'CommandInvocation(Get-Date): "Get-Date"',
      },
      id,
    );
  const argument = (id = "g1") =>
    row(
      PWSH,
      4103,
      {
        Payload: `CommandInvocation(Write-Output): "Write-Output"\r\nParameterBinding(Write-Output): name="InputObject"; value="${COMMAND}"`,
        ContextInfo: CONTEXT,
      },
      id,
    );
  const block = (id: string, text = COMMAND) => row(PWSH, 4104, { ScriptBlockText: text }, id);

  const mint = (...events: ForensicEvent[]): Finding => {
    const s = state(events);
    const next = backfillScriptCommandFindings(s, all(s), ts);
    expect(next.findings).toHaveLength(1);
    return next.findings[0];
  };

  const scriptOnly = (views = "", status = "") =>
    "A logged PowerShell script record on ws07.example.com contains discovery and credential-access " +
    "commands that no other finding in this case accounts for: Get-ADTrust; Get-ADGroupMember. " +
    "A script-block record is the COMPILED TEXT of a script — a function body, a string array, a branch " +
    "that may never have run — so this is evidence the commands were present, not that they executed." +
    `${status}${views} Corroborate against process creations, 4688/Sysmon EID 1, and the artifacts each ` +
    "command would leave before reporting any of them as performed.";

  const plain = (id: string, extra = "") =>
    ev({ id, message: `Creating Scriptblock text (1 of 1):\n${COMMAND}${extra}` });

  it("keeps the wording for script-block rows byte for byte", () => {
    const one = mint(plain("a1"));
    expect(one.description).toBe(scriptOnly());
    expect(one.confidenceReason).toBe(SCRIPT_COMMAND_FINDING_REASON);
    expect(mint(plain("a1"), plain("a2")).description).toBe(
      scriptOnly(" The same script content was reported by 2 rows."),
    );
    expect(mint(plain("a1", "\nexecuted=$false")).description).toBe(
      scriptOnly(
        "",
        " The script's own text records: executed=$false — read those before treating any of this as an action that completed.",
      ),
    );
  });

  it("does not read a pipeline head quoted by script text as a pipeline record", () => {
    const quoted = block("q1", `${COMMAND} # Windows PowerShell x (EID 800) (EID 4103)`);
    const f = mint(quoted);
    expect(f.description).toContain("A script-block record is the COMPILED TEXT");
    expect(f.confidenceReason).toBe(SCRIPT_COMMAND_FINDING_REASON);
  });

  it.each([
    ["800 invoked", invoked],
    ["800 untaken branch", untaken],
    ["4103 argument", argument],
  ])("says what a pipeline record shows: %s", (_label, make) => {
    const f = mint(make());
    expect(f.title).toBe(
      "Discovery and credential-access commands present in logged PowerShell script content on ws07.example.com",
    );
    expect(f.description).toContain("A logged PowerShell pipeline record");
    expect(f.description).toContain("A command the record lists as CommandInvocation was invoked.");
    expect(f.description).toContain("may not have run");
    expect(f.description).not.toMatch(/script-block record|may never have run|these commands ran/i);
    expect(f.confidenceReason).toBe(SCRIPT_COMMAND_PIPELINE_FINDING_REASON);
    expect(isRuleFindingReason(f.confidenceReason)).toBe(true);
  });

  it("never states from the record kind that the matched command ran", () => {
    // The account aside: the 4103 row here records none.
    const text = (e: ForensicEvent) => mint(e).description.replace(/ by account \S+/, "");
    expect(text(untaken())).toBe(text(invoked()));
    expect(text(argument())).toBe(text(invoked()));
  });

  it.each([
    ["pipeline row first", "a1", "b1"],
    ["script row first", "b1", "a1"],
  ])("says both for a mixed group, %s", (_label, pipelineId, blockId) => {
    const f = mint(invoked(pipelineId), block(blockId));
    expect(f.description).toContain("1 of the 2 rows is a pipeline record (event 4103 or 800).");
    expect(f.description).toContain("A command such a record lists as CommandInvocation was invoked.");
    expect(f.description).toContain("The other row is not read as a pipeline record");
    expect(f.description).toContain("not that they executed");
    expect(f.confidenceReason).toBe(SCRIPT_COMMAND_PIPELINE_FINDING_REASON);
  });

  it("counts several rows of each kind", () => {
    const f = mint(invoked("a1"), untaken("a2"), block("b1"), block("b2"), block("b3"));
    expect(f.description).toContain("2 of the 5 rows are pipeline records");
    expect(f.description).toContain("The other 3 rows are not read as pipeline records");
  });
});
