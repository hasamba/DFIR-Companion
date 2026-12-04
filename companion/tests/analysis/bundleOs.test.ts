import { describe, expect, it } from "vitest";
import {
  artifactOs,
  bundleHuntOs,
  huntOsFor,
  inferBundleOs,
  scopeBundleToOs,
} from "../../src/analysis/bundleOs.js";

describe("artifactOs / inferBundleOs (#3336)", () => {
  it.each([
    ["Windows.System.Pslist", "windows"],
    ["Linux.Sys.Pslist", "linux"],
    ["MacOS.Network.Netstat", "macos"],
    ["Macos.Something", "macos"],
    ["DetectRaptor.Windows.Detection.Amcache", "windows"],
    ["DetectRaptor.Macos.Detection.YaraProcessMacos", "macos"],
    ["detectraptor.linux.detection.YaraProcessLinux", "linux"],
  ])("%s → %s", (name, os) => {
    expect(artifactOs(name)).toBe(os);
  });

  it.each([
    "Generic.System.Pstree",
    "Custom.DFIR.TunnelingTools",
    "Server.Utils.CreateCollector",
    "DetectRaptor.Generic.Detection.YaraFile",
    "Exchange.Foo",
  ])("%s is neutral", (name) => {
    expect(artifactOs(name)).toBeUndefined();
  });

  it("one OS among the non-neutral artifacts is that OS", () => {
    expect(inferBundleOs(["Windows.System.Pslist", "Generic.System.Pstree"])).toBe("windows");
  });

  it("two OSes is no OS", () => {
    expect(inferBundleOs(["Windows.System.Pslist", "Linux.Sys.Pslist"])).toBeUndefined();
  });

  it("only neutral artifacts is no OS", () => {
    expect(inferBundleOs(["Generic.System.Pstree", "Custom.X"])).toBeUndefined();
    expect(inferBundleOs([])).toBeUndefined();
  });
});

describe("bundleHuntOs", () => {
  it("an OS-set bundle always hunts its OS, whatever the request says", () => {
    expect(bundleHuntOs({ os: "windows" }, "linux")).toBe("windows");
    expect(bundleHuntOs({ os: "macos" }, "")).toBe("darwin");
  });

  it("a bundle with no OS keeps the analyst's choice, limited to the three client OS values", () => {
    expect(bundleHuntOs({}, "linux")).toBe("linux");
    expect(bundleHuntOs({}, "beos")).toBeUndefined();
    expect(bundleHuntOs({}, undefined)).toBeUndefined();
  });

  it("macOS maps to darwin", () => {
    expect(huntOsFor("macos")).toBe("darwin");
    expect(huntOsFor("linux")).toBe("linux");
  });
});

describe("scopeBundleToOs", () => {
  const bundle = {
    os: "windows" as const,
    artifacts: ["Windows.A", "Linux.B", "Generic.C"],
    params: { "Linux.B": { X: "1" }, "Windows.A": { Y: "2" } },
    filters: { "Linux.B": "TRUE" },
  };

  it("leaves out other-OS artifacts with their params and filters, and names them", () => {
    const s = scopeBundleToOs(bundle);
    expect(s.artifacts).toEqual(["Windows.A", "Generic.C"]);
    expect(s.params).toEqual({ "Windows.A": { Y: "2" } });
    expect(s.filters).toBeUndefined();
    expect(s.osExcludedArtifacts).toEqual(["Linux.B"]);
    expect(bundle.artifacts).toHaveLength(3); // input untouched
  });

  it("a bundle with no OS is unchanged", () => {
    const s = scopeBundleToOs({ ...bundle, os: undefined });
    expect(s.artifacts).toHaveLength(3);
    expect(s.osExcludedArtifacts).toEqual([]);
  });

  it("null stays null", () => {
    expect(scopeBundleToOs(null)).toBeNull();
  });
});
