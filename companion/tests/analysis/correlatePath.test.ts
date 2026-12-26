import { describe, it, expect } from "vitest";
import { mergedPathVolumes, pathFacts, rowPathFacts, shownPath } from "../../src/analysis/correlatePath.js";

// #4248: Falcon writes a program path on its disk volume, other tools write it with a drive letter.
const REST = "Windows\\System32\\cmd.exe";
const DRIVE = `C:\\${REST}`;
const DEVICE = `\\Device\\HarddiskVolume3\\${REST}`;

describe("pathFacts", () => {
  it("reads both spellings as one path, and each volume as its own fact", () => {
    const drive = pathFacts(DRIVE);
    const device = pathFacts(DEVICE);
    expect(drive.path).toBe(device.path);
    expect(drive.drive).toBe("c");
    expect(drive.ntVolume).toBeUndefined();
    expect(device.ntVolume).toBe("3");
    expect(device.drive).toBeUndefined();
  });

  it("ignores letter case and spaces around the path", () => {
    expect(pathFacts(` ${DRIVE.toUpperCase()} `)).toEqual(pathFacts(DRIVE));
    expect(pathFacts(` ${DEVICE.toUpperCase()} `)).toEqual(pathFacts(DEVICE));
  });

  it.each([
    ["a UNC path", "\\\\fs01.example.com\\Windows\\System32\\cmd.exe"],
    ["a path with no volume", `\\${REST}`],
    ["a path with no root", REST],
    ["a shadow copy", `\\Device\\HarddiskVolumeShadowCopy3\\${REST}`],
    ["a Unix path", "/usr/bin/bash"],
    ["a drive-relative path", "C:cmd.exe"],
  ])("returns %s whole, with no volume", (_name, path) => {
    expect(pathFacts(path)).toEqual({ path: path.toLowerCase() });
    expect(pathFacts(path).path).not.toBe(pathFacts(DRIVE).path);
  });

  it("gives no fact for an absent or blank path", () => {
    expect(pathFacts(undefined)).toEqual({});
    expect(pathFacts("  ")).toEqual({});
  });
});

describe("rowPathFacts and mergedPathVolumes", () => {
  const BOTH = { drive: "c", ntVolume: "3" };

  it("keeps both volume names only when the members know both", () => {
    expect(mergedPathVolumes([{ path: DRIVE }, {}, { path: DEVICE }])).toEqual({ pathVolumes: BOTH });
    expect(mergedPathVolumes([{ path: DRIVE, pathVolumes: BOTH }, {}])).toEqual({ pathVolumes: BOTH });
    expect(mergedPathVolumes([{ path: DRIVE }, { path: DRIVE }])).toEqual({});
    expect(mergedPathVolumes([{ path: DEVICE }, {}])).toEqual({});
  });

  it("adds the kept volume to the shown path's own facts", () => {
    expect(rowPathFacts({ path: DRIVE, pathVolumes: BOTH })).toEqual({ ...pathFacts(DRIVE), ntVolume: "3" });
    expect(rowPathFacts({ path: DEVICE, pathVolumes: BOTH })).toEqual({ ...pathFacts(DEVICE), drive: "c" });
    expect(rowPathFacts({ path: DRIVE })).toEqual(pathFacts(DRIVE));
  });

  it("the path's own volume wins, and a path with no volume takes none", () => {
    expect(rowPathFacts({ path: `D:\\${REST}`, pathVolumes: BOTH }).drive).toBe("d");
    expect(rowPathFacts({ path: "/usr/bin/bash", pathVolumes: BOTH })).toEqual({ path: "/usr/bin/bash" });
  });
});

describe("shownPath", () => {
  it("shows the drive letter when the shown row has the device form", () => {
    expect(shownPath({ path: DEVICE }, [{ path: DEVICE }, {}, { path: DRIVE }])).toBe(DRIVE);
  });

  it("shows the drive letter when the shown row has no path", () => {
    expect(shownPath({}, [{}, { path: DEVICE }, { path: DRIVE }])).toBe(DRIVE);
  });

  it("keeps the shown row's own drive-letter path", () => {
    expect(shownPath({ path: DRIVE }, [{ path: DRIVE.toLowerCase() }, { path: DRIVE }])).toBe(DRIVE);
  });

  it("keeps the device form when no member names the same file with a drive letter", () => {
    expect(shownPath({ path: DEVICE }, [{ path: DEVICE }, { path: "C:\\Temp\\cmd.exe" }])).toBe(DEVICE);
  });

  it("keeps any other path as written, and none when no member has one", () => {
    expect(shownPath({ path: `\\${REST}` }, [{ path: `\\${REST}` }, { path: DRIVE }])).toBe(`\\${REST}`);
    expect(shownPath({}, [{}, {}])).toBeUndefined();
  });
});
