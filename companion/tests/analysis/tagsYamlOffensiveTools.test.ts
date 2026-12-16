import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger, applyToForensicEvent } from "../../src/analysis/tagger.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3707: the shipped tags.yaml grades a known offensive tool when its IMAGE runs (processName), a
// copy of it on disk (path) less, and esentutl only when it targets a credential store. A tool name
// that is only mentioned — in a description or a command line — grades nothing. Synthetic events.
const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);

function tag(fields: Partial<ForensicEvent>): { severity: string; ruleIds: string[] } {
  const event: ForensicEvent = {
    id: "e1",
    timestamp: "2026-03-01T10:00:00Z",
    description: "process event",
    severity: "Low",
    relatedFindingIds: [],
    sourceScreenshots: [],
    mitreTechniques: [],
    ...fields,
  };
  const proposal = runTagger([event], RULES).perEvent[0];
  const after = proposal ? applyToForensicEvent(event, proposal) : event;
  return { severity: after.severity, ruleIds: proposal?.ruleIds ?? [] };
}

describe("offensive tool rules (#3707)", () => {
  it("grades each tool when its image runs", () => {
    expect(tag({ processName: "C:\\inetpub\\temp\\Rubeus.exe" })).toMatchObject({
      severity: "High",
      ruleIds: expect.arrayContaining(["offensive_tool_rubeus"]),
    });
    expect(tag({ processName: "Certify.exe" }).severity).toBe("High");
    expect(tag({ processName: "C:\\Users\\Public\\mimikatz.exe" }).severity).toBe("High");
    expect(tag({ processName: "/opt/impacket/secretsdump.py" }).severity).toBe("High");
    expect(tag({ processName: "C:\\temp\\SharpHound.exe" }).severity).toBe("Medium");
  });

  it("leaves Certify The Web's certify.exe alone", () => {
    const r = tag({ processName: "C:\\Program Files\\CertifyTheWeb\\certify.exe" });
    expect(r.severity).toBe("Low");
    expect(r.ruleIds).not.toContain("offensive_tool_certify");
  });

  it("a tool file on disk, not running, is Medium", () => {
    expect(tag({ path: "C:\\inetpub\\temp\\Rubeus.exe" }).severity).toBe("Medium");
    expect(tag({ path: "C:\\Program Files\\Certify The Web\\certify.exe" }).severity).toBe("Low");
  });

  it("a name only mentioned in text or arguments, or a look-alike image, grades nothing", () => {
    expect(tag({ description: "analyst note: check for Rubeus.exe and mimikatz.exe" }).ruleIds).toEqual([]);
    expect(
      tag({ processName: "C:\\Windows\\notepad.exe", commandLine: "notepad.exe C:\\notes\\rubeus.exe.txt" })
        .severity,
    ).toBe("Low");
    expect(tag({ processName: "C:\\tools\\MyRubeusHelper.exe" }).severity).toBe("Low");
  });
});

describe("esentutl credential-store rules (#3707)", () => {
  const esentutl = "C:\\Windows\\System32\\esentutl.exe";

  it("a hive or ntds.dit operand is High", () => {
    expect(
      tag({
        processName: esentutl,
        commandLine: "esentutl.exe /y /vss C:\\Windows\\System32\\config\\SYSTEM /d s",
      }),
    ).toMatchObject({ severity: "High", ruleIds: expect.arrayContaining(["esentutl_hive_copy"]) });
    expect(
      tag({
        processName: esentutl,
        commandLine: "esentutl.exe /y /vss C:\\Windows\\NTDS\\ntds.dit /d n.dit",
      }),
    ).toMatchObject({ severity: "High", ruleIds: expect.arrayContaining(["esentutl_ntds_copy"]) });
    expect(tag({ processName: esentutl, path: "HKLM\\SAM\\SAM\\Domains" }).severity).toBe("High");
  });

  it("/vss alone is Medium; a plain database command is not graded", () => {
    expect(
      tag({ processName: esentutl, commandLine: "esentutl.exe /y /vss C:\\data\\app.edb /d b.edb" }).severity,
    ).toBe("Medium");
    expect(tag({ processName: esentutl, commandLine: "esentutl.exe /mh C:\\data\\app.edb" }).ruleIds).toEqual(
      [],
    );
  });

  it("another process naming a hive is not an esentutl copy", () => {
    const r = tag({
      processName: "C:\\Windows\\System32\\cmd.exe",
      commandLine: "dir C:\\Windows\\System32\\config\\SAM",
    });
    expect(r.ruleIds).not.toContain("esentutl_hive_copy");
  });
});
