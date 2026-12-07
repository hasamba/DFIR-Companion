import { describe, expect, it } from "vitest";
import {
  importOrder,
  lthFilesFromTree,
  mainArtifacts,
  artifactNameOf,
  type LthArtifactFile,
} from "../../../src/integrations/velociraptor/lth/lthRepo.js";
import {
  LTH_SERVER_DEFS_VQL,
  NOT_ACCEPTED,
  lthSetProgram,
  planLthSync,
  serverDefsFromRows,
  syncLthArtifacts,
} from "../../../src/integrations/velociraptor/lth/lthSync.js";

const file = (folder: string, name: string, body = "x"): LthArtifactFile => ({
  path: `artifacts/${folder}/${name}.yaml`,
  folder,
  name,
  yaml: `name: ${name}\ntype: CLIENT\n# ${body}\n`,
});

const AUTH = [
  file("03-auth-ssh", "LTH.AuthSSH"),
  file("03-auth-ssh", "LTH.AuthSSH.SSHLogin"),
  file("03-auth-ssh", "LTH.AuthSSH.AuthorizedKeys"),
];
const BASE = [
  file("01-system-baseline", "LTH.SystemBaseline.Pslist"),
  file("01-system-baseline", "LTH.SystemBaseline"),
];

describe("lthFilesFromTree", () => {
  it("keeps artifact YAML one folder down and numbered notebooks, nothing else", () => {
    const sha = "0".repeat(40);
    const got = lthFilesFromTree(
      [
        "artifacts/README.md",
        "artifacts/03-auth-ssh/LTH.AuthSSH.yaml",
        "artifacts/03-auth-ssh/deeper/LTH.X.yaml",
        "notebooks/03-authentication-ssh-dashboard.md",
        "notebooks/README.md",
        "notebooks/sources/03-authentication-ssh-dashboard.json",
      ].map((path) => ({ path, sha })),
    );
    expect(got.artifacts.map((e) => e.path)).toEqual(["artifacts/03-auth-ssh/LTH.AuthSSH.yaml"]);
    expect(got.notebooks.map((e) => e.path)).toEqual(["notebooks/03-authentication-ssh-dashboard.md"]);
  });

  it("names artifact YAML and numbered notebooks outside the expected layout, but not READMEs or sources", () => {
    const sha = "0".repeat(40);
    const got = lthFilesFromTree(
      [
        "artifacts/README.md",
        "artifacts/LTH.Top.yaml",
        "artifacts/03-auth-ssh/LTH.AuthSSH.yaml",
        "artifacts/03-auth-ssh/deeper/LTH.X.yaml",
        "artifacts/03-auth-ssh/diagram.png",
        "notebooks/03-authentication-ssh-dashboard.md",
        "notebooks/README.md",
        "notebooks/images/03.png",
        "notebooks/sources/03-authentication-ssh-dashboard.json",
      ].map((path) => ({ path, sha })),
    );
    expect(got.skipped).toEqual(["artifacts/03-auth-ssh/deeper/LTH.X.yaml", "artifacts/LTH.Top.yaml"]);
  });

  it("names a numbered notebook kept in a sub-folder", () => {
    const sha = "0".repeat(40);
    const got = lthFilesFromTree(
      ["notebooks/01-a.md", "notebooks/dashboards/15-x.md"].map((path) => ({ path, sha })),
    );
    expect(got.notebooks.map((e) => e.path)).toEqual(["notebooks/01-a.md"]);
    expect(got.skipped).toEqual(["notebooks/dashboards/15-x.md"]);
  });

  it("names nothing for a tree in the expected layout", () => {
    const sha = "0".repeat(40);
    const got = lthFilesFromTree(
      ["artifacts/03-auth-ssh/LTH.AuthSSH.yaml", "notebooks/01-a.md", "README.md"].map((path) => ({
        path,
        sha,
      })),
    );
    expect(got.skipped).toEqual([]);
  });
});

describe("artifactNameOf", () => {
  it("reads the top-level name field only", () => {
    expect(artifactNameOf("description: |\n  name: Not.This\nname: LTH.AuthSSH\n")).toBe("LTH.AuthSSH");
    expect(artifactNameOf("type: CLIENT\n")).toBeUndefined();
  });
});

describe("mainArtifacts", () => {
  it("finds the one artifact in each folder that the others are sub-artifacts of", () => {
    expect(mainArtifacts([...AUTH, ...BASE])).toEqual({
      mains: ["LTH.SystemBaseline", "LTH.AuthSSH"],
      problems: [],
    });
  });

  it("reports a folder with no single main artifact instead of guessing", () => {
    const got = mainArtifacts([file("99-odd", "LTH.A"), file("99-odd", "LTH.B")]);
    expect(got.mains).toEqual([]);
    expect(got.problems).toEqual(["artifacts/99-odd: no single main artifact"]);
  });
});

describe("importOrder", () => {
  it("puts each folder's sub-artifacts before its main artifact", () => {
    expect(importOrder([...AUTH, ...BASE]).map((f) => f.name)).toEqual([
      "LTH.SystemBaseline.Pslist",
      "LTH.SystemBaseline",
      "LTH.AuthSSH.AuthorizedKeys",
      "LTH.AuthSSH.SSHLogin",
      "LTH.AuthSSH",
    ]);
  });
});

describe("planLthSync", () => {
  it("adds what the server lacks, replaces what differs, and leaves identical text alone", () => {
    const server = new Map([
      ["LTH.AuthSSH", AUTH[0].yaml.replace(/\n/g, "\r\n")], // same text, other line endings
      ["LTH.AuthSSH.SSHLogin", "name: LTH.AuthSSH.SSHLogin\n# an older version\n"],
    ]);
    const plan = planLthSync(AUTH, server);
    expect(plan.unchanged).toBe(1);
    expect(plan.push.map((f) => [f.name, f.change])).toEqual([
      ["LTH.AuthSSH.AuthorizedKeys", "added"],
      ["LTH.AuthSSH.SSHLogin", "updated"],
    ]);
  });
});

describe("serverDefsFromRows", () => {
  it("keeps only LTH.* rows that carry their text", () => {
    const got = serverDefsFromRows([
      { name: "LTH.AuthSSH", raw: "a" },
      { name: "Generic.Client.Info", raw: "b" },
      { name: "LTH.NoRaw" },
    ]);
    expect([...got]).toEqual([["LTH.AuthSSH", "a"]]);
  });
});

describe("lthSetProgram", () => {
  it("sets each definition in order through base64, so no YAML text reaches the program", () => {
    const vql = lthSetProgram([{ name: "LTH.A", yaml: "name: LTH.A\nquery: SELECT '''x''' FROM scope()" }]);
    expect(vql).toMatch(/^SELECT \* FROM chain\(a0=\{ SELECT 'LTH\.A' AS Name/);
    expect(vql).not.toContain("'''x'''");
  });

  it("refuses a name that could end the quoted string", () => {
    expect(() => lthSetProgram([{ name: "LTH.A' OR 1", yaml: "" }])).toThrow(/unsafe artifact name/);
  });
});

describe("syncLthArtifacts", () => {
  function fakeClient(setAnswer: (program: string) => { rows: unknown[]; reason?: string } | Error) {
    const programs: { program: string; quiet?: boolean }[] = [];
    return {
      programs,
      async runProgram(program: string, _max?: number, quiet?: boolean) {
        programs.push({ program, quiet });
        if (program === LTH_SERVER_DEFS_VQL)
          return { rows: [{ name: "LTH.AuthSSH", raw: AUTH[0].yaml }], reason: "" };
        const a = setAnswer(program);
        if (a instanceof Error) throw a;
        return { rows: a.rows, reason: a.reason ?? "" };
      },
    };
  }

  it("pushes one program per folder and reports added, updated and unchanged", async () => {
    const client = fakeClient((p) => ({
      rows: [...p.matchAll(/SELECT '([^']+)' AS Name/g)].map((m) => ({ Name: m[1], Ok: true })),
    }));
    const got = await syncLthArtifacts(client, { commit: "c".repeat(40), artifacts: [...AUTH, ...BASE] });
    expect(got).toMatchObject({
      added: [
        "LTH.SystemBaseline.Pslist",
        "LTH.SystemBaseline",
        "LTH.AuthSSH.AuthorizedKeys",
        "LTH.AuthSSH.SSHLogin",
      ],
      updated: [],
      unchanged: 1,
      failed: [],
    });
    expect(client.programs.slice(1).map((p) => p.quiet)).toEqual([true, true]); // two folders, as files
  });

  it("names every artifact the server refused, with its reason, and keeps going", async () => {
    const client = fakeClient((p) =>
      p.includes("SystemBaseline")
        ? new Error("PermissionDenied: ARTIFACT_WRITER")
        : { rows: [{ Name: "LTH.AuthSSH.SSHLogin", Ok: true }] },
    );
    const got = await syncLthArtifacts(client, { commit: "c".repeat(40), artifacts: [...AUTH, ...BASE] });
    expect(got.added).toEqual(["LTH.AuthSSH.SSHLogin"]);
    expect(got.failed).toEqual([
      { name: "LTH.SystemBaseline.Pslist", reason: "PermissionDenied: ARTIFACT_WRITER" },
      { name: "LTH.SystemBaseline", reason: "PermissionDenied: ARTIFACT_WRITER" },
      { name: "LTH.AuthSSH.AuthorizedKeys", reason: NOT_ACCEPTED },
    ]);
  });
});
