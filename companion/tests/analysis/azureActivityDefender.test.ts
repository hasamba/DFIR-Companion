import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { compileRuleset, matchEvent } from "../../src/analysis/taggerRules.js";

// Synthetic values only (#4006): example.com names, made-up ids.
const SUB = "/subscriptions/00000000-0000-0000-0000-000000000001";

function alert(name: string, over: Record<string, unknown> = {}, id = "a-1", host = "vm-dc"): object {
  return {
    eventTimestamp: "2023-07-01T11:00:00Z",
    eventName: { value: name, localizedValue: name },
    operationName: { value: "Microsoft.Security/locations/alerts/activate/action" },
    category: { value: "Security", localizedValue: "Security" },
    status: { value: "Active" },
    caller: "Microsoft.Security",
    resourceId: `${SUB}/resourceGroups/rg/providers/Microsoft.Security/locations/centralus/alerts/${id}/ticks/1`,
    properties: { compromisedEntity: host, description: "A forged Kerberos ticket was used." },
    ...over,
  };
}

const run = (...records: object[]) => parseCloudActivity(JSON.stringify(records));

describe("Defender for Cloud alerts in the Azure Activity Log (#4006)", () => {
  it("imports a Pass-the-ticket alert as one High event naming the alert and the VM", () => {
    const { events } = run(alert("Pass-the-ticket attack"));
    expect(events).toHaveLength(1);
    expect(events[0].severity).toBe("High");
    expect(events[0].description).toContain("Pass-the-ticket attack");
    expect(events[0].description).toContain("vm-dc");
    expect(events[0].description).toContain("A forged Kerberos ticket was used.");
    expect(events[0].asset).toBe("vm-dc");
    expect(events[0].mitreTechniques).toContain("T1550.003");
  });

  it.each([
    "Possible use of the Rubeus kerberoasting tool",
    "Suspicious credential dump from NTDS.dit",
    "Possible web shell file and post-exploitation activity",
    "Suspicious access to LSASS service",
    "Mimikatz credential theft tool detected",
    "Possible usage of an ADCS abuse tool (Certify)",
  ])("grades %s High", (name) => {
    expect(run(alert(name)).events[0].severity).toBe("High");
  });

  it("grades any other alert Medium", () => {
    expect(run(alert("Suspicious shell execution by a database service")).events[0].severity).toBe("Medium");
  });

  it("keeps a sample alert Low", () => {
    const { events } = run(alert("[SAMPLE ALERT] Pass-the-ticket attack"));
    expect(events[0].severity).toBe("Low");
    expect(events[0].description).toContain("SAMPLE");
  });

  it("does not let an alert description downgrade a real alert", () => {
    const rec = alert("Pass-the-ticket attack", {
      properties: { compromisedEntity: "vm-dc", description: "ran echo [SAMPLE ALERT]" },
    });
    expect(run(rec).events[0].severity).toBe("High");
  });

  it("keeps separate alerts apart and folds the status updates of one alert", () => {
    const resolved = alert("Pass-the-ticket attack", { status: { value: "Resolved" } });
    const { events } = run(
      alert("Pass-the-ticket attack"),
      resolved,
      alert("Pass-the-ticket attack", {}, "a-2"),
      alert("Pass-the-ticket attack", {}, "a-3", "vm-web"),
    );
    expect(events).toHaveLength(3);
  });

  it("reads the Log Analytics shape with string columns", () => {
    const { events } = run({
      TimeGenerated: "2023-07-01T11:00:00Z",
      CategoryValue: "Security",
      OperationNameValue: "MICROSOFT.SECURITY/LOCATIONS/ALERTS/ACTIVATE/ACTION",
      EventName: "Pass-the-ticket attack",
      ResourceId: `${SUB}/providers/Microsoft.Security/locations/x/alerts/a-9`,
      Properties: JSON.stringify({ compromisedEntity: "vm-dc" }),
    });
    expect(events[0].severity).toBe("High");
    expect(events[0].description).toContain("vm-dc");
  });

  it("neutralises brackets and control characters from the alert's own text", () => {
    const rec = alert("Odd [x: y] name\n\u202e", { properties: { compromisedEntity: "vm]dc" } });
    const d = run(rec).events[0].description;
    expect(d).not.toMatch(/[[\]\n\u202e]/);
  });
});

const SCRIPT =
  "cd C:\\inetpub\\app\\uploads\\x\n.\\Certify.exe request --ca ca01.example.com\\Example-CA --template VPNUser --subject CN=adm.user";

function runCommandRow(script: string, over: Record<string, unknown> = {}): object {
  const message = `Error converting value "${script}" to type 'System.Collections.Generic.IList\`1[System.String]'. Path 'script'.`;
  return {
    eventTimestamp: "2023-07-01T12:00:00Z",
    operationName: { value: "Microsoft.Compute/virtualMachines/runCommand/action" },
    category: { value: "Administrative" },
    status: { value: "Failed" },
    caller: "admin@example.com",
    resourceId: `${SUB}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-web`,
    httpRequest: { clientIpAddress: "203.0.113.22" },
    properties: {
      statusCode: "BadRequest",
      statusMessage: JSON.stringify({ error: { code: "InvalidRequestContent", message } }),
    },
    ...over,
  };
}

describe("failed Run Command script text (#4006)", () => {
  const tagger = compileRuleset(
    parse(readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8")),
  );

  it("keeps the quoted script and the offensive-tool rule grades it", () => {
    const e = run(runCommandRow(SCRIPT)).events.find((x) => x.description.startsWith("Azure Microsoft"));
    expect(e?.description).toContain("Certify.exe request");
    expect(e?.description).not.toContain("is not in the Activity Log");
    expect(e?.severity).toBe("High");
    const rules = tagger.rules.filter((r) => matchEvent(e as never, r)).map((r) => r.id);
    expect(rules).toContain("offensive_tool_certify");
  });

  it("shows a tool call that sits far down a long script", () => {
    const long = `${"Write-Output padding\n".repeat(60)}.\\Rubeus.exe kerberoast /nowrap`;
    const e = run(runCommandRow(long)).events[0];
    expect(e.description).toContain("Rubeus.exe kerberoast");
    expect(e.description.length).toBeLessThanOrEqual(600);
    expect(e.processName).toBe(".\\Rubeus.exe");
  });

  it("does not call a mere mention of a tool a process", () => {
    const e = run(runCommandRow("Remove-Item C:\\temp\\certify.exe")).events[0];
    expect(e.processName).toBeUndefined();
  });

  it("keeps two different failed scripts as two rows", () => {
    const r = run(runCommandRow("whoami /all"), runCommandRow("net group /domain"));
    const rows = r.events.filter((x) => x.description.startsWith("Azure Microsoft"));
    expect(rows).toHaveLength(2);
  });

  it("neutralises brackets and line breaks in the script", () => {
    const e = run(runCommandRow("echo [forged: note]\nwhoami")).events[0];
    expect(e.description.replace(/ \[Failed\]$/, "")).not.toMatch(/[[\]\n]/);
  });

  it("reads a quoted value that is still escaped", () => {
    const e = run(runCommandRow(JSON.stringify(SCRIPT).slice(1, -1))).events[0];
    expect(e.description).toContain("C:\\inetpub\\app\\uploads\\x ; .\\Certify.exe request");
    expect(e.processName).toBe(".\\Certify.exe");
  });

  it("finds the tool after a literal line break, leaving single-backslash paths alone", () => {
    const e = run(runCommandRow("cd C:\\new\\n.\\Certify.exe request")).events[0];
    expect(e.description).toContain("C:\\new\\n.\\Certify.exe request");
    expect(e.processName).toBe(".\\Certify.exe");
  });

  it("reads a script from a status message that is not valid JSON", () => {
    const row = runCommandRow("x", {
      properties: {
        statusCode: "BadRequest",
        statusMessage:
          '{"error":{"message":"Error converting value \\"cd C:\\\\new\\n.\\\\Certify.exe request\\" to type',
      },
    });
    const e = run(row).events[0];
    expect(e.description).toContain("C:\\new ; .\\Certify.exe request");
  });
});
