import { describe, expect, it } from "vitest";
import { pipelineFoldKey, readPipelineRecord } from "../../src/analysis/psPipelineRecord.js";

// #4252: event 800 of the older "Windows PowerShell" log holds its command in unnamed elements.

const OLD = "Windows PowerShell";
const COMMAND = "Get-Date -Format o";
const DETAILS = 'CommandInvocation(Get-Date): "Get-Date"';
const context = (sequence = 1, total = 1): string =>
  [`\tDetailSequence=${sequence}`, `\tDetailTotal=${total}`, "", "\tUserId=CORP\\demo-a"].join("\r\n");

const read = (data: Record<string, unknown>, eid = 800, channel = OLD) =>
  readPipelineRecord(channel, eid, data);

describe("readPipelineRecord", () => {
  it.each([
    ["a list", { Data: [COMMAND, context(), DETAILS] }],
    ["the evtx crate's list", { Data: { "#text": [COMMAND, context(), DETAILS] } }],
    ["the EVTX XML reader's keys", { Data1: COMMAND, Data2: context(), Data3: DETAILS }],
    ["Winlogbeat's keys", { param1: COMMAND, param2: context(), param3: DETAILS }],
  ])("reads the command and the details of %s, and leaves the input as it was", (_label, data) => {
    const before = structuredClone(data);
    const got = read(data);
    expect(got.commandLine).toBe(COMMAND);
    expect(got.data).toMatchObject({ ...before, CommandLine: COMMAND, Payload: DETAILS });
    expect(got.def).toEqual({ label: "Pipeline execution details", severity: "Info" });
    expect(data).toEqual(before);
  });

  it("reads the details of a record with an empty command, and the command of one with no details", () => {
    const noCommand = read({ Data: ["", context(), DETAILS] });
    expect(noCommand.commandLine).toBe("");
    expect(noCommand.data.Payload).toBe(DETAILS);
    expect(noCommand.data).not.toHaveProperty("CommandLine");
    expect(noCommand.def).toBeDefined();
    expect(read({ Data: [COMMAND, context(), ""] }).data).not.toHaveProperty("Payload");
  });

  it("says which part of the details the record holds, from the engine's own first lines only", () => {
    expect(read({ Data: [COMMAND, context(2, 3), DETAILS] }).data).toMatchObject({
      MessageNumber: "2",
      MessageTotal: "3",
    });
    const forged = "\tDetailSequence=1\r\n\tDetailTotal=1";
    expect(read({ Data: [forged, `\tUserId=x\r\n${forged}`, forged] }).data).not.toHaveProperty(
      "MessageTotal",
    );
  });

  it.each([
    ["another event number", { Data: [COMMAND, context(), DETAILS] }, 400, OLD],
    ["another channel", { Data: [COMMAND, context(), DETAILS] }, 800, "Application"],
    ["one joined string", { Data: [COMMAND, context(), DETAILS].join("\n") }, 800, OLD],
    ["a list of one joined string", { Data: [[COMMAND, context(), DETAILS].join("\n")] }, 800, OLD],
    ["a record with no elements", {}, 800, OLD],
    ["three empty elements", { Data: ["", context(), " "] }, 800, OLD],
  ])("adds nothing for %s", (_label, data, eid, channel) => {
    const got = read(data, eid, channel);
    expect(got.data).toBe(data);
    expect(got.commandLine).toBe("");
    expect(got.def).toBeUndefined();
  });
});

describe("pipelineFoldKey", () => {
  const long = `Write-Output ${"a".repeat(500)}`;

  it("adds nothing when the row's text holds the whole command", () => {
    expect(pipelineFoldKey("", "")).toBe("");
    expect(pipelineFoldKey("Get-Date -Format o", "CommandLine=Get-Date -Format o - Payload=x")).toBe("");
  });

  it("tells two commands apart that the row's text shows alike", () => {
    const shown = `CommandLine=${long.slice(0, 400)}`;
    const [a, b] = [`${long}1`, `${long}2`].map((c) => pipelineFoldKey(c, shown));
    expect(a).not.toBe("");
    expect(a).not.toBe(b);
    expect(pipelineFoldKey(`${long}1`, shown)).toBe(a);
  });
});
