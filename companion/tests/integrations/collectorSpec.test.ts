import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import {
  buildCollectorEnv,
  buildIdSuffix,
  checkAgainstDefinition,
  collectorArchChoices,
  collectorLaunchProgram,
  collectorOsValue,
  CollectorServerError,
  generateCollectorPassword,
  parseCollectorDefinition,
  REQUIRED_COLLECTOR_PARAMS,
} from "../../src/integrations/velociraptor/collectorSpec.js";
import { resolveCollectorSettings } from "../../src/analysis/bundleCollectorSettings.js";

// #3336: building Server.Utils.CreateCollector's parameters for one bundle build.

const settings = resolveCollectorSettings(undefined);

function def(overrides: Record<string, string[] | undefined> = {}, drop: string[] = []) {
  const parameters = REQUIRED_COLLECTOR_PARAMS.filter((n) => !drop.includes(n)).map((name) => ({
    name,
    type: "string",
    ...(overrides[name] ? { choices: overrides[name] } : {}),
  }));
  return parseCollectorDefinition([{ name: "Server.Utils.CreateCollector", parameters }]);
}

describe("CPU type → CreateCollector OS", () => {
  it.each([
    ["windows", "amd64", "Windows"],
    ["windows", "arm64", "WindowsArm64"],
    ["linux", "amd64", "Linux"],
    ["macos", "arm64", "MacOSArm"],
    ["macos", "amd64", "MacOS"],
  ] as const)("%s %s → %s", (os, arch, value) => {
    expect(collectorOsValue(os, arch)).toBe(value);
  });

  it("refuses a pair that does not exist", () => {
    expect(collectorOsValue("linux", "arm64")).toBeUndefined();
  });

  it("defaults: Windows 64-bit, macOS Apple Silicon; Linux has one choice", () => {
    expect(collectorArchChoices("windows")[0].arch).toBe("amd64");
    expect(collectorArchChoices("macos")[0].arch).toBe("arm64");
    expect(collectorArchChoices("linux")).toHaveLength(1);
  });

  it("offers only what the server's OS choices list (no WindowsArm64 → no ARM64)", () => {
    expect(collectorArchChoices("windows", ["Windows", "Linux"]).map((a) => a.arch)).toEqual(["amd64"]);
  });
});

describe("buildCollectorEnv", () => {
  const base = {
    collectorOs: "Windows",
    artifacts: ["Windows.A", "Generic.B"],
    settings,
    outputFileTemplate: "Collection-%Hostname%-%TIMESTAMP%-cabcd1234",
    password: "pw",
  };

  it("sends JSON text for artifacts/parameters/encryption_args and the settings' values", () => {
    const env = buildCollectorEnv({
      ...base,
      parameters: { "Windows.A": { DateAfter: "2026-01-01T00:00:00Z" }, "Linux.Gone": { X: "1" } },
      settings: { ...settings, format: "csv", compression: 9, cpuLimit: 40, outputDirectory: "D:\\out" },
      timeoutSeconds: 6000,
    });
    expect(JSON.parse(env.artifacts)).toEqual(["Windows.A", "Generic.B"]);
    // a params key for an artifact not sent is dropped — it would re-add the artifact; every artifact
    // sent has a key, {} when it has no parameters (lab-verified: otherwise nothing is collected)
    expect(JSON.parse(env.parameters)).toEqual({
      "Windows.A": { DateAfter: "2026-01-01T00:00:00Z" },
      "Generic.B": {},
    });
    expect(env).toMatchObject({
      OS: "Windows",
      target: "ZIP",
      encryption_scheme: "Password",
      opt_format: "csv",
      opt_level: "9",
      opt_cpu_limit: "40",
      opt_output_directory: "D:\\out",
      opt_timeout: "6000",
      opt_filename_template: "Collection-%Hostname%-%TIMESTAMP%-cabcd1234",
    });
    expect(JSON.parse(env.encryption_args)).toEqual({ public_key: "", password: "pw" });
    expect(Object.keys(env).sort()).toEqual([...REQUIRED_COLLECTOR_PARAMS].sort());
  });

  it("always sends both artifacts and parameters, over the same artifact set", () => {
    const cases: Array<Record<string, Record<string, string>> | undefined> = [
      undefined,
      {},
      { "Generic.B": { X: "1" } },
    ];
    for (const parameters of cases) {
      const env = buildCollectorEnv({ ...base, parameters });
      const arts = JSON.parse(env.artifacts) as string[];
      expect(arts.length).toBeGreaterThan(0);
      expect(Object.keys(JSON.parse(env.parameters)).sort()).toEqual([...arts].sort());
    }
  });

  it("no encryption sends None and no password", () => {
    const env = buildCollectorEnv({
      ...base,
      password: undefined,
      settings: { ...settings, encryption: "none" },
    });
    expect(env.encryption_scheme).toBe("None");
    expect(JSON.parse(env.encryption_args)).toEqual({ public_key: "", password: "" });
  });

  it("an encrypted build without a password is a bug, not a silent unencrypted collector", () => {
    expect(() => buildCollectorEnv({ ...base, password: undefined })).toThrow();
  });
});

describe("collectorLaunchProgram", () => {
  it("carries every analyst string only inside one base64 literal, byte for byte", () => {
    const tricky = `C:\\it's "here"\nnext line ünïcode ✓ '); SELECT * FROM info() --`;
    const env = buildCollectorEnv({
      collectorOs: "Windows",
      artifacts: ["Windows.A"],
      parameters: { "Windows.A": { Glob: tricky } },
      settings: { ...settings, outputDirectory: tricky },
      outputFileTemplate: "Collection-x",
      password: tricky,
    });
    const program = collectorLaunchProgram(env);
    const m = /base64decode\(string='([A-Za-z0-9+/=]+)'\)/.exec(program);
    expect(m).not.toBeNull();
    // Outside the literal there is nothing analyst-written.
    expect(program.replace(m![1], "")).not.toMatch(/it's|here|ünïcode|next line/);
    const back = JSON.parse(Buffer.from(m![1], "base64").toString("utf8"));
    expect(back.opt_output_directory).toBe(tricky);
    expect(JSON.parse(back.encryption_args).password).toBe(tricky);
    expect(JSON.parse(back.parameters)["Windows.A"].Glob).toBe(tricky);
    expect(program).toContain(
      "collect_client(client_id='server', artifacts='Server.Utils.CreateCollector', env=spec)",
    );
  });
});

describe("the server's CreateCollector definition", () => {
  const env = buildCollectorEnv({
    collectorOs: "WindowsArm64",
    artifacts: ["Windows.A"],
    settings,
    outputFileTemplate: "Collection-x",
    password: "pw",
  });

  it("passes when every parameter exists and fixed values are among its choices", () => {
    expect(() => checkAgainstDefinition(def({ OS: ["Windows", "WindowsArm64"] }), env)).not.toThrow();
  });

  it("fails naming a parameter the server does not have", () => {
    expect(() => checkAgainstDefinition(def({}, ["opt_cpu_limit"]), env)).toThrow(CollectorServerError);
    expect(() => checkAgainstDefinition(def({}, ["opt_cpu_limit"]), env)).toThrow(/"opt_cpu_limit"/);
  });

  it("fails naming a value the server does not accept", () => {
    expect(() => checkAgainstDefinition(def({ OS: ["Windows", "Linux"] }), env)).toThrow(/OS="WindowsArm64"/);
  });

  it("never echoes a free-text value even if the server lists choices for it", () => {
    expect(() => checkAgainstDefinition(def({ encryption_args: ["{}"] }), env)).not.toThrow();
  });

  it("a server without the artifact fails clearly", () => {
    expect(() => parseCollectorDefinition([])).toThrow(/no Server.Utils.CreateCollector/);
  });
});

describe("passwords and the build-id suffix", () => {
  it("generates 24 characters from crypto randomness, without look-alikes", () => {
    const a = generateCollectorPassword(randomBytes);
    const b = generateCollectorPassword(randomBytes);
    expect(a).toHaveLength(24);
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-HJ-NP-Za-km-z2-9]{24}$/);
  });

  it("the suffix is -c + the first 8 id characters", () => {
    expect(buildIdSuffix("1a2b3c4d-5e6f-7a8b-9c0d-ef1234567890")).toBe("-c1a2b3c4d");
  });
});
