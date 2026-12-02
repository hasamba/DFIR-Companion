import { describe, it, expect } from "vitest";
import { artifactRefs, flagUnknownArtifacts } from "../../src/analysis/ai/huntArtifactCheck.js";

// #3211: a fleet or technique hunt that calls an artifact the connected server does not have is kept,
// but flagged so the dashboard blocks Deploy until the analyst edits the VQL.

const hunt = (vql: string) => ({ title: "t", vql });

describe("artifactRefs (#3211)", () => {
  it("finds the dotted artifact names the VQL calls, once each", () => {
    const vql =
      "SELECT * FROM Artifact.Windows.System.Pslist() WHERE Name =~ 'x' " +
      "UNION SELECT * FROM Artifact.Windows.System.Pslist(source='a') " +
      "UNION SELECT * FROM Artifact.Generic.Client.Info ( )";
    expect(artifactRefs(vql)).toEqual(["Windows.System.Pslist", "Generic.Client.Info"]);
  });

  it("ignores a name that only appears in a string literal or a comment", () => {
    const vql =
      "SELECT 'Artifact.Made.Up()' AS Note FROM info() -- Artifact.Also.Fake()\n/* Artifact.Third.Fake() */";
    expect(artifactRefs(vql)).toEqual([]);
  });

  it("still finds a call with a comment between the name and its parenthesis", () => {
    expect(artifactRefs("SELECT * FROM Artifact.Windows.Fake /* note */ ()")).toEqual(["Windows.Fake"]);
  });

  it("returns nothing for raw-plugin VQL or VQL it cannot tokenize (inconclusive, never flagged)", () => {
    expect(artifactRefs("SELECT * FROM pslist()")).toEqual([]);
    expect(artifactRefs("SELECT * FROM Artifact.Windows.Fake() /* unterminated")).toEqual([]);
    expect(artifactRefs("")).toEqual([]);
  });

  it("does not treat a bare reference with no call as an artifact call", () => {
    expect(artifactRefs("SELECT Artifact.Windows.Fake FROM info()")).toEqual([]);
  });
});

describe("flagUnknownArtifacts (#3211)", () => {
  const server = ["Windows.System.Pslist", "Generic.Client.Info"];

  it("flags a hunt calling an artifact the server lacks, and keeps it", () => {
    const out = flagUnknownArtifacts([hunt("SELECT * FROM Artifact.Windows.Made.Up()")], server);
    expect(out).toHaveLength(1);
    expect(out[0].vql).toBe("SELECT * FROM Artifact.Windows.Made.Up()");
    expect(out[0].unknownArtifacts).toEqual(["Windows.Made.Up"]);
  });

  it("leaves a hunt whose artifacts are all on the server, or that uses raw plugins, unflagged", () => {
    const out = flagUnknownArtifacts(
      [hunt("SELECT * FROM Artifact.Windows.System.Pslist()"), hunt("SELECT * FROM pslist()")],
      server,
    );
    expect(out.map((s) => "unknownArtifacts" in s)).toEqual([false, false]);
  });

  it("matches the exact spelling: Velociraptor looks artifacts up case-sensitively", () => {
    const out = flagUnknownArtifacts([hunt("SELECT * FROM Artifact.Windows.System.pslist()")], server);
    expect(out[0].unknownArtifacts).toEqual(["Windows.System.pslist"]);
  });

  it("flags only the missing names of a hunt that mixes known and unknown artifacts", () => {
    const vql =
      "SELECT * FROM chain(a={SELECT * FROM Artifact.Generic.Client.Info()}, b={SELECT * FROM Artifact.Nope()})";
    expect(flagUnknownArtifacts([hunt(vql)], server)[0].unknownArtifacts).toEqual(["Nope"]);
  });

  it("flags nothing when no artifact list is available", () => {
    const out = flagUnknownArtifacts([hunt("SELECT * FROM Artifact.Windows.Made.Up()")], []);
    expect("unknownArtifacts" in out[0]).toBe(false);
  });

  it("returns new objects and leaves the input untouched", () => {
    const input = [hunt("SELECT * FROM Artifact.Nope()")];
    const out = flagUnknownArtifacts(input, server);
    expect(out[0]).not.toBe(input[0]);
    expect("unknownArtifacts" in input[0]).toBe(false);
  });
});
