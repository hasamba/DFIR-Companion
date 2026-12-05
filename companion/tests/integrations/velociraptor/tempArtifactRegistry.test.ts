// #3334: the per-server-set registry of the temporary artifacts this install launched. Its exact YAML
// is what a reader registers again after a cleanup, so it must survive byte for byte.
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  createTempArtifactRegistries,
  type TempLaunch,
} from "../../../src/integrations/velociraptor/tempArtifactRegistry.js";

const NAME = `Custom.Collect.Companion.svc_on_host.D${"a".repeat(32)}`;
const OTHER = `Custom.Hunt.Companion.files.D${"b".repeat(32)}`;
const YAML = `name: ${NAME}\ndescription: "x"\ntype: CLIENT\nsources:\n  - name: Pivot0\n    query: |\n      SELECT * FROM info()\n`;
const SET = "set-1";

const flow = (flowId: string, at = "2026-12-01T00:00:00.000Z"): TempLaunch => ({
  kind: "flow",
  clientId: "C.1",
  flowId,
  launchedAt: at,
});

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "dfir-temp-reg-"));
}

describe("temp-artifact registry", () => {
  it("records a launch with the exact YAML and identity, and merges later launches without truncating", async () => {
    const dir = tmp();
    const reg = createTempArtifactRegistries(dir).forSet(SET);
    for (let i = 0; i < 40; i++)
      await reg.recordLaunch({
        name: NAME,
        definition: YAML,
        serverIdentity: "id-A",
        launch: flow(`F.${i}`, `2026-12-01T00:00:${String(i).padStart(2, "0")}.000Z`),
      });
    const rec = await reg.get(NAME);
    expect(rec?.definition).toBe(YAML);
    expect(rec?.serverIdentity).toBe("id-A");
    expect(rec?.launches).toHaveLength(40);
    expect(rec?.firstLaunchedAt).toBe("2026-12-01T00:00:00.000Z");
    expect(rec?.lastLaunchedAt).toBe("2026-12-01T00:00:39.000Z");
    // persisted: a fresh process reads the same record
    const again = await createTempArtifactRegistries(dir).forSet(SET).get(NAME);
    expect(again).toEqual(rec);
    const file = JSON.parse(readFileSync(join(dir, `temp-artifacts-${SET}.json`), "utf8"));
    expect(file.version).toBe(1);
    expect(file.artifacts[NAME].definition).toBe(YAML);
  });

  it("starts a fresh record when the same name is launched on another server", async () => {
    const reg = createTempArtifactRegistries(tmp()).forSet(SET);
    await reg.recordLaunch({ name: NAME, definition: YAML, serverIdentity: "id-A", launch: flow("F.1") });
    await reg.markDeleted(NAME, "2026-12-02T00:00:00.000Z");
    await reg.recordLaunch({ name: NAME, definition: YAML, serverIdentity: "id-B", launch: flow("F.2") });
    const rec = await reg.get(NAME);
    expect(rec?.serverIdentity).toBe("id-B");
    expect(rec?.launches.map((l) => (l.kind === "flow" ? l.flowId : l.huntId))).toEqual(["F.2"]);
    expect(rec?.deletedAt).toBeUndefined();
  });

  it("a relaunch clears deletedAt", async () => {
    const reg = createTempArtifactRegistries(tmp()).forSet(SET);
    await reg.recordLaunch({ name: NAME, definition: YAML, serverIdentity: "id-A", launch: flow("F.1") });
    expect((await reg.markDeleted(NAME, "2026-12-02T00:00:00.000Z")).saved).toBe(true);
    expect((await reg.get(NAME))?.deletedAt).toBe("2026-12-02T00:00:00.000Z");
    await reg.recordLaunch({ name: NAME, definition: YAML, serverIdentity: "id-A", launch: flow("F.2") });
    expect((await reg.get(NAME))?.deletedAt).toBeUndefined();
  });

  it("keeps a change in memory and marks the name unsaved when the write fails, then clears it on a later write", async () => {
    let fail = true;
    const logs: string[] = [];
    const reg = createTempArtifactRegistries(tmp(), {
      log: (m) => logs.push(m),
      write: async (path, text) => {
        if (fail) throw new Error("disk full");
        writeFileSync(path, text);
      },
    }).forSet(SET);
    await expect(
      reg.recordLaunch({ name: NAME, definition: YAML, serverIdentity: "id-A", launch: flow("F.1") }),
    ).resolves.toBeUndefined(); // never throws
    expect((await reg.get(NAME))?.launches).toHaveLength(1);
    expect(reg.isUnsaved(NAME)).toBe(true);
    expect(logs.join("\n")).toContain("[velociraptor] temp-artifact registry:");
    fail = false;
    await reg.recordLaunch({
      name: OTHER,
      definition: YAML.replace(NAME, OTHER),
      serverIdentity: "id-A",
      launch: flow("F.2"),
    });
    expect(reg.isUnsaved(NAME)).toBe(false);
    expect(reg.isUnsaved(OTHER)).toBe(false);
  });

  it("markDeleted reports a failed save", async () => {
    let fail = false;
    const reg = createTempArtifactRegistries(tmp(), {
      log: () => undefined,
      write: async (path, text) => {
        if (fail) throw new Error("locked");
        writeFileSync(path, text);
      },
    }).forSet(SET);
    await reg.recordLaunch({ name: NAME, definition: YAML, serverIdentity: "id-A", launch: flow("F.1") });
    fail = true;
    expect(await reg.markDeleted(NAME, "2026-12-02T00:00:00.000Z")).toEqual({ saved: false });
    expect((await reg.get(NAME))?.deletedAt).toBe("2026-12-02T00:00:00.000Z"); // memory keeps it
  });

  it("renames a corrupt file aside and starts empty", async () => {
    const dir = tmp();
    writeFileSync(join(dir, `temp-artifacts-${SET}.json`), "{not json");
    const logs: string[] = [];
    const reg = createTempArtifactRegistries(dir, { log: (m) => logs.push(m) }).forSet(SET);
    expect(await reg.list()).toEqual([]);
    expect(readdirSync(dir).some((f) => f.startsWith(`temp-artifacts-${SET}.json.corrupt-`))).toBe(true);
    expect(logs.join("\n")).toContain("corrupt");
  });

  it("treats a stored definition that could break out of the launch literal as corrupt", async () => {
    const dir = tmp();
    const bad = {
      version: 1,
      artifacts: {
        [NAME]: {
          name: NAME,
          definition: "name: x\n''' bad",
          serverIdentity: "id",
          firstLaunchedAt: "2026-12-01T00:00:00.000Z",
          lastLaunchedAt: "2026-12-01T00:00:00.000Z",
          launches: [],
        },
      },
    };
    writeFileSync(join(dir, `temp-artifacts-${SET}.json`), JSON.stringify(bad));
    const reg = createTempArtifactRegistries(dir, { log: () => undefined }).forSet(SET);
    expect(await reg.list()).toEqual([]);
  });

  it("does not overwrite an intact file it could not read, and merges once the read succeeds", async () => {
    const dir = tmp();
    const first = createTempArtifactRegistries(dir).forSet(SET);
    await first.recordLaunch({
      name: OTHER,
      definition: YAML.replace(NAME, OTHER),
      serverIdentity: "id-A",
      launch: flow("F.0"),
    });
    let readFails = true;
    const reg = createTempArtifactRegistries(dir, {
      log: () => undefined,
      read: async (path) => {
        if (readFails) throw Object.assign(new Error("EBUSY"), { code: "EBUSY" });
        return readFileSync(path, "utf8");
      },
    }).forSet(SET);
    await reg.recordLaunch({ name: NAME, definition: YAML, serverIdentity: "id-A", launch: flow("F.1") });
    expect(reg.isUnsaved(NAME)).toBe(true);
    // the file still holds the other record only
    expect(
      Object.keys(JSON.parse(readFileSync(join(dir, `temp-artifacts-${SET}.json`), "utf8")).artifacts),
    ).toEqual([OTHER]);
    readFails = false;
    const names = (await reg.list()).map((r) => r.name).sort();
    expect(names).toEqual([NAME, OTHER].sort());
    expect(reg.isUnsaved(NAME)).toBe(false);
  });

  it("refuses an invalid name or definition, and caches one registry per set", async () => {
    const regs = createTempArtifactRegistries(tmp(), { log: () => undefined });
    const reg = regs.forSet(SET);
    expect(regs.forSet(SET)).toBe(reg);
    await reg.recordLaunch({
      name: "Custom.Other",
      definition: YAML,
      serverIdentity: "i",
      launch: flow("F.1"),
    });
    expect(await reg.list()).toEqual([]);
    expect(() => regs.forSet("../x")).toThrow();
  });
});
