import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFile, writeFile } from "node:fs/promises";
import { ArtifactBundleStore, BUILT_IN_BUNDLES } from "../../src/analysis/artifactBundleStore.js";
import { artifactFitsOs } from "../../src/analysis/bundleOs.js";

describe("ArtifactBundleStore", () => {
  let root: string;
  let store: ArtifactBundleStore;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-bundles-"));
    store = new ArtifactBundleStore(root);
  });

  describe("list()", () => {
    it("returns the built-in bundles when no custom bundles exist", async () => {
      const bundles = await store.list();
      const ids = bundles.map((b) => b.id);
      expect(ids).toContain("best-practice");
      expect(bundles.length).toBe(BUILT_IN_BUNDLES.length);
    });

    it("merges custom bundles after the built-ins", async () => {
      await store.save({ name: "My Triage", description: "d", artifacts: ["Windows.System.Pslist"] });
      const bundles = await store.list();
      const custom = bundles.filter((b) => !b.builtIn);
      expect(custom).toHaveLength(1);
      expect(custom[0].name).toBe("My Triage");
      expect(custom[0].artifacts).toEqual(["Windows.System.Pslist"]);
    });

    it("returns built-ins even when the bundles dir does not exist", async () => {
      const fresh = new ArtifactBundleStore(join(root, "nope"));
      expect((await fresh.list()).length).toBe(BUILT_IN_BUNDLES.length);
    });
  });

  describe("get()", () => {
    it("returns a built-in bundle by id", async () => {
      const b = await store.get("best-practice");
      expect(b).not.toBeNull();
      expect(b!.builtIn).toBe(true);
      expect(b!.artifacts.length).toBeGreaterThan(0);
    });

    it("includes the tunneling-tools detection in Best Practice", async () => {
      const b = await store.get("best-practice");
      expect(b!.artifacts).toContain("Custom.DFIR.TunnelingTools");
    });

    it("returns null for an unknown id", async () => {
      expect(await store.get("nope")).toBeNull();
    });
  });

  describe("save()", () => {
    it("assigns a uuid, marks builtIn false, and trims artifact names", async () => {
      const b = await store.save({ name: "A", description: "", artifacts: [" Windows.System.Pslist ", ""] });
      expect(b.id).toBeTruthy();
      expect(b.builtIn).toBe(false);
      expect(b.artifacts).toEqual(["Windows.System.Pslist"]);
    });

    // The client inlines a filter as `WHERE (${filter})`, so one able to close that parenthesis
    // would smuggle a second statement into every hunt read (#843). Refused here, by name.
    it("refuses a WHERE filter that is not one contained boolean expression", async () => {
      await expect(
        store.save({
          name: "A",
          description: "",
          artifacts: ["Windows.System.Pslist"],
          filters: { "Windows.System.Pslist": "1=1) LIMIT 1; SELECT * FROM execve(argv=['id']) WHERE (1=1" },
        }),
      ).rejects.toThrow(/invalid WHERE filter for Windows\.System\.Pslist/);
      await expect(
        store.save({ name: "A", description: "", artifacts: ["X"], filters: { X: "Name =~ 'open" } }),
      ).rejects.toThrow(/invalid WHERE filter/);
      const ok = await store.save({
        name: "A",
        description: "",
        artifacts: ["X"],
        filters: { X: "NOT OSPath =~ 'pagefile' AND (Size > 1 OR Size < 0);" },
      });
      expect(ok.filters).toEqual({ X: "NOT OSPath =~ 'pagefile' AND (Size > 1 OR Size < 0)" });
    });

    it("persists so a new store instance can read it", async () => {
      await store.save({
        id: "persistent",
        name: "P",
        description: "d",
        artifacts: ["Generic.System.Pstree"],
      });
      const store2 = new ArtifactBundleStore(root);
      expect((await store2.get("persistent"))?.name).toBe("P");
    });

    it("persists a positive relative expiry and drops a non-positive one", async () => {
      const withExpiry = await store.save({
        name: "E",
        description: "",
        artifacts: ["A.B"],
        expirySeconds: 86_400,
      });
      expect(withExpiry.expirySeconds).toBe(86_400);
      const noExpiry = await store.save({
        name: "E2",
        description: "",
        artifacts: ["A.B"],
        expirySeconds: 0,
      });
      expect(noExpiry.expirySeconds).toBeUndefined();
    });

    it("clamps a saved timeout into the 60s..24h band the run-time override uses", async () => {
      const inBand = await store.save({
        name: "T",
        description: "",
        artifacts: ["A.B"],
        timeoutSeconds: 900.7,
      });
      expect(inBand.timeoutSeconds).toBe(900);
      const tooSmall = await store.save({
        name: "T2",
        description: "",
        artifacts: ["A.B"],
        timeoutSeconds: 5,
      });
      expect(tooSmall.timeoutSeconds).toBe(60);
      const tooBig = await store.save({
        name: "T3",
        description: "",
        artifacts: ["A.B"],
        timeoutSeconds: 999_999,
      });
      expect(tooBig.timeoutSeconds).toBe(86_400);
    });

    it("drops a zero, negative, or NaN timeout instead of persisting a corrupt value", async () => {
      // NaN matters most: JSON.stringify writes it as null, so it would round-trip as a corrupt value.
      for (const bad of [0, -1, Number.NaN]) {
        const saved = await store.save({
          id: `bad-${String(bad)}`,
          name: "T",
          description: "",
          artifacts: ["A.B"],
          timeoutSeconds: bad,
        });
        expect(saved.timeoutSeconds).toBeUndefined();
        expect((await store.get(`bad-${String(bad)}`))?.timeoutSeconds).toBeUndefined();
      }
    });

    it("keeps a CPU limit percent in 1..100 and drops anything else (unset = no limit)", async () => {
      const kept = await store.save({
        name: "C",
        description: "",
        artifacts: ["A.B"],
        cpuLimitPercent: 50.9,
      });
      expect(kept.cpuLimitPercent).toBe(50);
      expect((await store.get(kept.id))?.cpuLimitPercent).toBe(50);
      const capped = await store.save({
        name: "C2",
        description: "",
        artifacts: ["A.B"],
        cpuLimitPercent: 250,
      });
      expect(capped.cpuLimitPercent).toBe(100);
      for (const bad of [0, -5, Number.NaN, "50" as unknown as number]) {
        const saved = await store.save({
          name: "C3",
          description: "",
          artifacts: ["A.B"],
          cpuLimitPercent: bad,
        });
        expect(saved.cpuLimitPercent).toBeUndefined();
      }
    });

    it("saving with a built-in id stores an editable override (builtIn stays, customized flagged)", async () => {
      const saved = await store.save({
        id: "best-practice",
        name: "Best Practice (mine)",
        description: "edited",
        artifacts: ["Windows.System.Pslist"],
      });
      expect(saved.builtIn).toBe(true);
      expect(saved.customized).toBe(true);
      const got = await store.get("best-practice");
      expect(got?.name).toBe("Best Practice (mine)");
      expect(got?.builtIn).toBe(true);
      expect(got?.customized).toBe(true);
      const inList = (await store.list()).find((b) => b.id === "best-practice");
      expect(inList?.name).toBe("Best Practice (mine)");
      expect(inList?.customized).toBe(true);
    });

    it("persists timeScopeParamNames and drops malformed entries", async () => {
      const saved = await store.save({
        name: "Scoped",
        description: "",
        artifacts: ["Windows.EventLogs.Evtx"],
        timeScopeParamNames: {
          "Windows.EventLogs.Evtx": { start: "EarliestTime", end: "LatestTime" },
          "Bad.Types": { start: 42, end: null }, // non-string → dropped
          "Bad.Shape": "nope", // not an object → dropped
          "Empty.Pair": {}, // nothing usable → dropped
        } as never,
      });
      expect(saved.timeScopeParamNames).toEqual({
        "Windows.EventLogs.Evtx": { start: "EarliestTime", end: "LatestTime" },
      });

      const reloaded = await store.get(saved.id);
      expect(reloaded?.timeScopeParamNames).toEqual({
        "Windows.EventLogs.Evtx": { start: "EarliestTime", end: "LatestTime" },
      });
    });

    it("leaves timeScopeParamNames undefined when none are given", async () => {
      const saved = await store.save({ name: "Plain", description: "", artifacts: ["Windows.NTFS.MFT"] });
      expect(saved.timeScopeParamNames).toBeUndefined();
    });

    it("keeps a timeScopeParamNames entry with only start or only end", async () => {
      const saved = await store.save({
        name: "Partial",
        description: "",
        artifacts: ["A.B", "C.D"],
        timeScopeParamNames: {
          "A.B": { start: "EarliestTime" },
          "C.D": { end: "LatestTime" },
        },
      });
      expect(saved.timeScopeParamNames).toEqual({
        "A.B": { start: "EarliestTime" },
        "C.D": { end: "LatestTime" },
      });
    });

    it("drops whitespace-only timeScopeParamNames values and truncates to 100 chars", async () => {
      const long = "X".repeat(150);
      const saved = await store.save({
        name: "Edge",
        description: "",
        artifacts: ["A.B"],
        timeScopeParamNames: {
          "A.B": { start: "   ", end: long },
        },
      });
      expect(saved.timeScopeParamNames?.["A.B"].start).toBeUndefined();
      expect(saved.timeScopeParamNames?.["A.B"].end).toBe("X".repeat(100));
      expect(saved.timeScopeParamNames?.["A.B"].end?.length).toBe(100);
    });
  });

  describe("delete()", () => {
    it("deletes a custom bundle", async () => {
      const b = await store.save({ name: "Del", description: "", artifacts: ["Windows.System.Pslist"] });
      expect(await store.delete(b.id)).toBe(true);
      expect(await store.get(b.id)).toBeNull();
    });

    it("returns false when the custom bundle does not exist", async () => {
      expect(await store.delete("no-such")).toBe(false);
    });

    it("editing a built-in then deleting resets it to the shipped default", async () => {
      const def = BUILT_IN_BUNDLES.find((b) => b.id === "best-practice")!;
      await store.save({
        id: "best-practice",
        name: "My Edit",
        description: "x",
        artifacts: ["Windows.System.Pslist"],
      });
      expect((await store.get("best-practice"))?.name).toBe("My Edit");
      expect(await store.delete("best-practice")).toBe(true); // removes the override
      const reset = await store.get("best-practice");
      expect(reset?.name).toBe(def.name);
      expect(reset?.customized).toBe(false);
    });

    it("returns false for a pristine built-in (nothing to reset)", async () => {
      expect(await store.delete("best-practice")).toBe(false);
      expect(store.isBuiltIn("best-practice")).toBe(true);
      expect(store.isBuiltIn("not-a-builtin")).toBe(false);
    });
  });

  it("persists per-artifact params and ships them on the Best Practice built-in (Hayabusa RuleLevel/RuleStatus)", async () => {
    const saved = await store.save({
      name: "P",
      description: "",
      artifacts: ["Windows.Hayabusa.Rules"],
      params: { "Windows.Hayabusa.Rules": { RuleLevel: "Critical, High, and Medium" } },
    });
    expect(saved.params).toEqual({ "Windows.Hayabusa.Rules": { RuleLevel: "Critical, High, and Medium" } });
    const bp = await store.get("best-practice");
    expect(bp?.params?.["Windows.Hayabusa.Rules"]?.RuleLevel).toBe("Critical, High, and Medium");
    expect(bp?.params?.["Windows.Hayabusa.Rules"]?.RuleStatus).toBe("Stable and Experimental");
  });

  it("ships Hayabusa Full from Low severity up, every status, excluding only the noisy rules", async () => {
    const full = await store.get("hayabusa-full");
    expect(full).not.toBeNull();
    expect(full?.builtIn).toBe(true);
    expect(full?.artifacts).toEqual(["Windows.Hayabusa.Rules"]);
    expect(full?.superTimelineOnly).toBeFalsy();
    const params = full?.params?.["Windows.Hayabusa.Rules"];
    expect(params?.RuleLevel).toBe("Critical, High, Medium, and Low");
    expect(params?.RuleStatus).toBe("All Rules");
    // Replaces the artifact's default list, which also drops eight per-event Sysmon/WMI rules.
    expect(params?.RuleExclusions).toBe(
      "RuleTitleRegex,Reason\nnoisy,All rules marked noisy should be disabled by default.\n",
    );
  });

  it("ships Best Practice with PersistenceSniper alongside the other persistence artifacts", async () => {
    const bp = await store.get("best-practice");
    expect(bp?.artifacts).toContain("Windows.Forensics.PersistenceSniper");
  });

  it("persists per-artifact WHERE filters and ships them on the Best Practice - Big Hogs built-in", async () => {
    const saved = await store.save({
      name: "F",
      description: "",
      artifacts: ["A.B"],
      filters: { "A.B": "NOT X =~ 'y'" },
    });
    expect(saved.filters).toEqual({ "A.B": "NOT X =~ 'y'" });
    const bigHogs = await store.get("best-practice-big-hogs");
    expect(bigHogs?.filters?.["DetectRaptor.Generic.Detection.YaraFile"]).toContain("pagefile");
  });

  it("ships Best Practice - Big Hogs with the slow artifacts and its own longer timeout", async () => {
    const bigHogs = await store.get("best-practice-big-hogs");
    expect(bigHogs).not.toBeNull();
    expect(bigHogs?.builtIn).toBe(true);
    expect(bigHogs?.artifacts).toEqual([
      "DetectRaptor.Generic.Detection.YaraFile",
      "DetectRaptor.Generic.Detection.YaraWebshell",
      "DetectRaptor.Windows.Detection.MFT",
      "Generic.Scanner.ThorZIP",
    ]);
    expect(bigHogs?.timeoutSeconds).toBe(7200);
    const bp = await store.get("best-practice");
    expect(bp?.artifacts).not.toContain("DetectRaptor.Generic.Detection.YaraFile");
    expect(bp?.artifacts).not.toContain("Generic.Scanner.ThorZIP");
    expect(bp?.artifacts).not.toContain("DetectRaptor.Generic.Detection.YaraWebshell");
    expect(bp?.artifacts).not.toContain("DetectRaptor.Windows.Detection.MFT");
  });

  it("sanitizes params — drops nested objects and coerces values to strings", async () => {
    // untrusted shape (as it arrives from the route body) — numbers coerced, nested objects dropped
    const params = { "A.B": { Keep: 5, Drop: { nested: 1 } } } as unknown as Record<
      string,
      Record<string, string>
    >;
    const saved = await store.save({ name: "P", description: "", artifacts: ["A.B"], params });
    expect(saved.params).toEqual({ "A.B": { Keep: "5" } });
  });

  it("stores a '__proto__' artifact key as an own property instead of hitting the prototype setter", async () => {
    // Built with JSON.parse, not an object literal: in a literal, `__proto__:` is proto-setter
    // syntax rather than a key. JSON.parse gives a real own property — which is exactly how these
    // arrive, as a parsed request body.
    const filters = JSON.parse('{"__proto__":"NOT OSPath =~ \'x\'","A.B":"NOT Z"}');
    const params = JSON.parse('{"__proto__":{"Evil":"yes"},"A.B":{"Keep":"1"}}');
    const timeScopeParamNames = JSON.parse('{"__proto__":{"start":"Evil"},"A.B":{"start":"EarliestTime"}}');
    const saved = await store.save({
      name: "PP",
      description: "",
      artifacts: ["A.B"],
      filters,
      params,
      timeScopeParamNames,
    });

    // The accumulators are null-prototype, so nothing was reassigned via the inherited setter...
    expect(Object.getPrototypeOf(saved.filters!)).toBeNull();
    expect(Object.getPrototypeOf(saved.params!)).toBeNull();
    expect(Object.getPrototypeOf(saved.timeScopeParamNames!)).toBeNull();
    // ...and no global prototype was polluted.
    expect(({} as Record<string, unknown>).Evil).toBeUndefined();
    expect(({} as Record<string, unknown>).start).toBeUndefined();
    expect(({} as Record<string, unknown>)["A.B"]).toBeUndefined();

    // The entry is kept predictably rather than silently dropped, alongside the normal ones.
    expect(Object.keys(saved.filters!)).toEqual(["__proto__", "A.B"]);
    expect(saved.params!["__proto__"]).toEqual({ Evil: "yes" });
    expect(Object.keys(saved.timeScopeParamNames!)).toEqual(["__proto__", "A.B"]);
    expect(saved.timeScopeParamNames!["A.B"]).toEqual({ start: "EarliestTime" });

    // And it survives the JSON round-trip as a plain, unpolluted object.
    const reloaded = await store.get(saved.id);
    expect(Object.getPrototypeOf(reloaded!.filters!)).toBe(Object.prototype);
    expect(Object.prototype.hasOwnProperty.call(reloaded!.filters!, "__proto__")).toBe(true);
    expect(reloaded!.filters!["A.B"]).toBe("NOT Z");
  });

  it("ships a super-timeline triage built-in flagged superTimelineOnly (no detection artifacts)", async () => {
    const bundle = await store.get("super-timeline-triage");
    expect(bundle).not.toBeNull();
    expect(bundle?.superTimelineOnly).toBe(true);
    expect(bundle?.builtIn).toBe(true);
    expect(bundle?.artifacts).toContain("Windows.NTFS.MFT");
    expect(bundle?.artifacts).not.toContain("Windows.Applications.Edge.History");
    expect(bundle?.artifacts.some((a) => /sigma|yara|hayabusa/i.test(a))).toBe(false);
  });

  it("preserves superTimelineOnly across an edit (override round-trip)", async () => {
    const original = await store.get("super-timeline-triage");
    await store.save({ ...original!, artifacts: [...original!.artifacts, "Windows.Some.Extra"] });
    const reloaded = await store.get("super-timeline-triage");
    expect(reloaded?.superTimelineOnly).toBe(true);
  });

  it("every built-in bundle has a name, description, and at least one artifact", () => {
    for (const b of BUILT_IN_BUNDLES) {
      expect(b.name).toBeTruthy();
      expect(b.description).toBeTruthy();
      expect(b.artifacts.length).toBeGreaterThan(0);
    }
  });
});

describe("bundle OS (#3336)", () => {
  let root: string;
  let store: ArtifactBundleStore;
  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-bundles-os-"));
    store = new ArtifactBundleStore(root);
  });

  it("every built-in loads with the OS of the table; best-practice is Windows", async () => {
    const want: Record<string, string> = {
      "best-practice": "windows",
      "best-practice-linux": "linux",
      "best-practice-macos": "macos",
      "best-practice-big-hogs": "windows",
      "hayabusa-full": "windows",
      "super-timeline-triage": "windows",
      "threat-hunt-starter": "windows",
      "linux-triage": "linux",
      "lth-linux": "linux",
    };
    const list = await store.list();
    for (const [id, os] of Object.entries(want)) {
      const b = list.find((x) => x.id === id);
      expect(b?.os, id).toBe(os);
      expect(b?.osConfirmed, id).toBe(true);
    }
  });

  it("the best-practice split leaves no other-OS artifact in any built-in", () => {
    for (const b of BUILT_IN_BUNDLES)
      expect(
        b.artifacts.filter((a) => !artifactFitsOs(a, b.os!)),
        b.id,
      ).toEqual([]);
    const bp = BUILT_IN_BUNDLES.find((b) => b.id === "best-practice")!;
    expect(bp.params?.["Windows.Hayabusa.Rules"]).toBeDefined();
    expect(BUILT_IN_BUNDLES.find((b) => b.id === "best-practice-linux")?.artifacts).toContain(
      "Linux.Sigma.Triage",
    );
    expect(BUILT_IN_BUNDLES.find((b) => b.id === "best-practice-macos")?.artifacts).toContain(
      "MacOS.Network.Netstat",
    );
  });

  it("a custom Windows + Generic bundle loads as Windows, guessed", async () => {
    const raw = { id: "c1", name: "C1", description: "", artifacts: ["Windows.A", "Generic.B"] };
    await writeFile(join(root, "c1.json"), JSON.stringify(raw));
    const b = await store.get("c1");
    expect(b?.os).toBe("windows");
    expect(b?.osConfirmed).toBe(false);
    expect((await store.list()).find((x) => x.id === "c1")?.osConfirmed).toBe(false);
  });

  it("a mixed bundle loads with no OS", async () => {
    const raw = { id: "c2", name: "C2", description: "", artifacts: ["Windows.A", "Linux.B"] };
    await writeFile(join(root, "c2.json"), JSON.stringify(raw));
    const b = await store.get("c2");
    expect(b?.os).toBeUndefined();
  });

  it("an editor save confirms the OS; a save without the flag keeps a guess a guess", async () => {
    const raw = { id: "c3", name: "C3", description: "", artifacts: ["Linux.A"] };
    await writeFile(join(root, "c3.json"), JSON.stringify(raw));
    const guessed = (await store.get("c3"))!;
    await store.save({ ...guessed, osConfirmed: undefined, timeScopeParamNames: {} });
    expect((await store.get("c3"))?.osConfirmed).toBe(false);
    await store.save({ ...guessed, os: "linux", osConfirmed: true });
    expect((await store.get("c3"))?.osConfirmed).toBe(true);
  });

  it("an override cannot change a built-in's OS", async () => {
    const bp = (await store.get("best-practice"))!;
    await store.save({ ...bp, os: "linux" });
    expect((await store.get("best-practice"))?.os).toBe("windows");
  });

  it("collector settings round-trip, and a password is never part of them", async () => {
    const saved = await store.save({
      name: "Col",
      description: "",
      artifacts: ["Windows.A"],
      os: "windows",
      osConfirmed: true,
      collector: { encryption: "analyst", format: "csv", compression: 9, password: "x" } as never,
    });
    const back = await store.get(saved.id);
    expect(back?.collector).toEqual({ encryption: "analyst", format: "csv", compression: 9 });
    expect(await readFile(join(root, `${saved.id}.json`), "utf8")).not.toContain("password");
  });

  it("a custom bundle saved earlier under a new built-in id stays the analyst's own", async () => {
    const raw = {
      id: "best-practice-linux",
      name: "Mine",
      description: "",
      artifacts: ["Linux.X"],
      builtIn: false,
    };
    await writeFile(join(root, "best-practice-linux.json"), JSON.stringify(raw));
    const list = await store.list();
    const mine = list.filter((b) => b.id === "best-practice-linux");
    expect(mine).toHaveLength(1);
    expect(mine[0]).toMatchObject({ name: "Mine", builtIn: false });
    expect((await store.get("best-practice-linux"))?.builtIn).toBe(false);
  });
});

describe("ArtifactBundleStore — repository upstream (LTH Linux)", () => {
  let root: string;
  let store: ArtifactBundleStore;
  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-bundles-up-"));
    store = new ArtifactBundleStore(root);
  });

  it("ships LTH Linux for Linux, super-timeline only, crediting its repository", async () => {
    const b = await store.get("lth-linux");
    expect(b).toMatchObject({ builtIn: true, os: "linux", upstream: "lth-linux", superTimelineOnly: true });
    expect(b?.description).toContain("github.com/mmrjb/linux-threat-hunting-with-velociraptor");
    expect(b?.artifacts).toHaveLength(14);
  });

  it("keeps the upstream through an analyst's edit, which saves an override", async () => {
    const saved = await store.save({
      id: "lth-linux",
      name: "LTH Linux",
      description: "d",
      artifacts: ["LTH.AuthSSH"],
    });
    expect(saved.upstream).toBe("lth-linux");
    expect(await store.get("lth-linux")).toMatchObject({
      customized: true,
      upstream: "lth-linux",
      artifacts: ["LTH.AuthSSH"],
    });
  });

  it("never lets a custom bundle file claim an upstream", async () => {
    await writeFile(
      join(root, "mine.json"),
      JSON.stringify({ id: "mine", name: "Mine", artifacts: ["LTH.AuthSSH"], upstream: "lth-linux" }),
    );
    expect((await store.get("mine"))?.upstream).toBeUndefined();
    expect((await store.list()).find((b) => b.id === "mine")?.upstream).toBeUndefined();
  });

  it("leaves a custom bundle an analyst saved earlier under the lth-linux id alone", async () => {
    await writeFile(
      join(root, "lth-linux.json"),
      JSON.stringify({ id: "lth-linux", name: "Old", artifacts: ["Linux.Sys.Pslist"] }),
    );
    expect(await store.get("lth-linux")).toMatchObject({ name: "Old", builtIn: false });
    expect((await store.get("lth-linux"))?.upstream).toBeUndefined();
  });
});
