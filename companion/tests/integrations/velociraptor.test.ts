import { eventEvidenceClasses } from "../../src/analysis/refutationGate.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { describe, it, expect, vi } from "vitest";
import { BUILT_IN_BUNDLES } from "../../src/analysis/artifactBundleStore.js";
import { HuntSpecError } from "../../src/integrations/velociraptor/huntSpec.js";
import {
  ARTIFACT_CATALOG_TTL_MS,
  parseVqlOutput,
  sanitizeVqlDurations,
  splitVqlStatements,
  VelociraptorClient,
  extractMonitoredArtifacts,
  loadVelociraptorConfig,
  buildVelociraptorClient,
  retryTransientSpawn,
  spawnErrorMessage,
  matchClient,
  normalizeClientRow,
  normalizeHuntExpirySeconds,
  DEFAULT_HUNT_EXPIRY_SECONDS,
  parseArtifactParams,
  parseArtifactSources,
  spawnVqlRunner,
  VeloOutputLimitError,
  type VeloClientRecord,
  type VelociraptorApiConfig,
  type VqlRunner,
} from "../../src/integrations/velociraptor/velociraptorApi.js";
import { hostClientIds } from "../../src/integrations/velociraptor/clientInventory.js";
import { catalogSources } from "../../src/integrations/velociraptor/artifactCatalog.js";
import {
  artifactToolProblem,
  launchWithUnheldToolHint,
  parseArtifactTools,
  parseToolInventory,
  toolsNotHeldByServer,
  unheldToolsHint,
} from "../../src/integrations/velociraptor/artifactTools.js";
import {
  noLaunchIdMessage,
  translateVelociraptorError,
  vqlLogErrors,
} from "../../src/integrations/velociraptor/vqlDiagnostics.js";
import { constants } from "node:buffer";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SPLIT_UTF8_TEXT, splitUtf8Script, writeNodeShim, writeOnceScript } from "../helpers/splitUtf8.js";

const cfg: VelociraptorApiConfig = {
  apiConfigPath: "/tmp/api.config.yaml",
  binary: "velociraptor",
  timeoutMs: 5000,
  maxRows: 3,
  maxOutputBytes: 1024,
};

describe("parseVqlOutput", () => {
  it("parses a JSON array of rows", () => {
    expect(parseVqlOutput('[{"a":1},{"a":2}]')).toEqual([{ a: 1 }, { a: 2 }]);
  });
  it("parses JSONL output", () => {
    expect(parseVqlOutput('{"a":1}\n{"a":2}\n')).toEqual([{ a: 1 }, { a: 2 }]);
  });
  it("wraps a single object in an array", () => {
    expect(parseVqlOutput('{"a":1}')).toEqual([{ a: 1 }]);
  });
  it("skips non-JSON noise lines in JSONL mode", () => {
    expect(parseVqlOutput('log line\n{"a":1}')).toEqual([{ a: 1 }]);
  });
  it("returns [] for empty or non-JSON output", () => {
    expect(parseVqlOutput("")).toEqual([]);
    expect(parseVqlOutput("not json")).toEqual([]);
  });
});

describe("sanitizeVqlDurations", () => {
  it("rewrites day suffix to seconds arithmetic", () => {
    expect(sanitizeVqlDurations("WHERE TimeCreated > now() - 30d")).toBe(
      "WHERE TimeCreated > now() - 30 * 86400",
    );
  });
  it("rewrites hour suffix", () => {
    expect(sanitizeVqlDurations("now() - 24h")).toBe("now() - 24 * 3600");
  });
  it("rewrites week suffix", () => {
    expect(sanitizeVqlDurations("now() - 2w")).toBe("now() - 2 * 604800");
  });
  it("rewrites minute suffix", () => {
    expect(sanitizeVqlDurations("now() - 15m")).toBe("now() - 15 * 60");
  });
  it("handles whitespace between operator and number", () => {
    expect(sanitizeVqlDurations("now() -  7d")).toBe("now() - 7 * 86400");
  });
  it("rewrites addition context too", () => {
    expect(sanitizeVqlDurations("now() + 1d")).toBe("now() + 1 * 86400");
  });
  it("does not touch standalone 'd' not preceded by operator+number", () => {
    expect(sanitizeVqlDurations("SELECT d FROM foo()")).toBe("SELECT d FROM foo()");
  });
  it("does not mangle file paths like %4Operational or 30day_archive", () => {
    const q = 'parse_evtx(files="C:/Logs/Windows Defender%4Operational.evtx")';
    expect(sanitizeVqlDurations(q)).toBe(q);
    const q2 = 'glob(globs="C:/data/30day_archive/**")';
    expect(sanitizeVqlDurations(q2)).toBe(q2);
  });
  it("rewrites the exact failing query from issue", () => {
    const input =
      'SELECT * FROM parse_evtx(files="C:/Windows/System32/Winevt/Logs/Microsoft-Windows-Windows Defender%4Operational.evtx") WHERE System.EventID.Value = 5001 AND TimeCreated > now() - 30d';
    const out = sanitizeVqlDurations(input);
    expect(out).toContain("30 * 86400");
    expect(out).not.toContain("30d");
    expect(out).toContain("%4Operational");
  });
});

describe("splitVqlStatements", () => {
  it("strips the leading comment so the query does not start with '--' (the CLI flag-parse bug)", () => {
    const vql = '-- file presence (exact path) + its hashes\nSELECT OSPath FROM glob(globs="C:/x")';
    const out = splitVqlStatements(vql);
    expect(out).toHaveLength(1);
    expect(out[0].startsWith("--")).toBe(false);
    expect(out[0]).toBe('SELECT OSPath FROM glob(globs="C:/x")');
  });
  it("splits multiple blank-line-separated pivots into separate statements", () => {
    const vql = "-- a\nSELECT 1\n\n-- b\nSELECT 2";
    expect(splitVqlStatements(vql)).toEqual(["SELECT 1", "SELECT 2"]);
  });
  it("drops comment-only chunks and keeps inline comments on VQL lines", () => {
    const vql = "-- header only\n\nSELECT 1 -- inline keeps";
    expect(splitVqlStatements(vql)).toEqual(["SELECT 1 -- inline keeps"]);
  });
  it("returns [] when there is no real VQL", () => {
    expect(splitVqlStatements("-- just a comment\n-- another")).toEqual([]);
    expect(splitVqlStatements("   ")).toEqual([]);
  });
});

describe("VelociraptorClient.run (server-side)", () => {
  it("splits VQL into statements (comments stripped) and returns rows", async () => {
    let seen: string[] = [];
    const runner: VqlRunner = async (statements) => {
      seen = statements;
      return { rows: [{ Pid: 1 }, { Pid: 2 }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).run("-- c\nSELECT * FROM pslist()");
    expect(seen).toEqual(["SELECT * FROM pslist()"]);
    expect(res.rows).toHaveLength(2);
    expect(res.total).toBe(2);
  });

  it("caps rows at maxRows and flags truncation", async () => {
    const runner: VqlRunner = async () => ({ rows: [1, 2, 3, 4, 5].map((n) => ({ n })), raw: "" });
    const res = await new VelociraptorClient(cfg, runner).run("SELECT 1");
    expect(res.rows).toHaveLength(3); // maxRows
    expect(res.total).toBe(5);
    expect(res.truncated).toBe(true);
  });

  it("rejects a query that has no runnable VQL", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(new VelociraptorClient(cfg, runner).run("-- only a comment")).rejects.toThrow(
      /No runnable VQL/,
    );
  });

  it("propagates runner errors", async () => {
    const runner: VqlRunner = async () => {
      throw new Error("boom");
    };
    await expect(new VelociraptorClient(cfg, runner).run("SELECT 1")).rejects.toThrow(/boom/);
  });
});

describe("normalizeHuntExpirySeconds", () => {
  it("defaults to one hour on missing / non-positive / non-numeric input", () => {
    expect(DEFAULT_HUNT_EXPIRY_SECONDS).toBe(3600);
    expect(normalizeHuntExpirySeconds(undefined)).toBe(3600);
    expect(normalizeHuntExpirySeconds(null)).toBe(3600);
    expect(normalizeHuntExpirySeconds(0)).toBe(3600);
    expect(normalizeHuntExpirySeconds(-5)).toBe(3600);
    expect(normalizeHuntExpirySeconds("nope")).toBe(3600);
    expect(normalizeHuntExpirySeconds(NaN)).toBe(3600);
  });
  it("passes through the relative presets", () => {
    expect(normalizeHuntExpirySeconds(3600)).toBe(3600); // 1 hour
    expect(normalizeHuntExpirySeconds(86_400)).toBe(86_400); // 1 day
    expect(normalizeHuntExpirySeconds(604_800)).toBe(604_800); // 1 week
    expect(normalizeHuntExpirySeconds("86400")).toBe(86_400); // numeric string
  });
  it("clamps to [60s, 30d] and floors fractional seconds", () => {
    expect(normalizeHuntExpirySeconds(10)).toBe(60); // below the floor
    expect(normalizeHuntExpirySeconds(99_999_999)).toBe(2_592_000); // above the 30-day ceiling
    expect(normalizeHuntExpirySeconds(3600.9)).toBe(3600);
  });
  it("honors a custom fallback", () => {
    expect(normalizeHuntExpirySeconds(undefined, 86_400)).toBe(86_400);
  });
});

describe("VelociraptorClient: a triple quote never reaches the server-side wrapper (G2)", () => {
  it("launchHunt and collectOnClient refuse it before running anything", async () => {
    const runs: string[][] = [];
    const runner: VqlRunner = async (statements) => {
      runs.push(statements);
      return { rows: [], raw: "" };
    };
    const client = new VelociraptorClient(cfg, runner);
    const vql = "SELECT 'x' AS A FROM info()\nLET Z = " + "'".repeat(3) + " AS B FROM info()";
    await expect(client.launchHunt(vql, "t")).rejects.toThrow(/triple-quoted/);
    await expect(client.collectOnClient("C.webserver1", vql, "t")).rejects.toThrow(/triple-quoted/);
    expect(runs).toHaveLength(0);
  });

  it("refuses a Unicode line separator inside a string (I-1)", async () => {
    const runs: string[][] = [];
    const runner: VqlRunner = async (statements) => {
      runs.push(statements);
      return { rows: [], raw: "" };
    };
    const client = new VelociraptorClient(cfg, runner);
    await expect(client.launchHunt("SELECT 'a\u2028b' AS A FROM info()", "t")).rejects.toThrow(/character/);
    expect(runs).toHaveLength(0);
  });
});

describe("VelociraptorClient.launchHunt", () => {
  it("packages the pivots as a CLIENT artifact and launches a hunt across all clients", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0]; // launchHunt runs one orchestration program
      return { rows: [{ Hunt: { HuntId: "H.ABC123", state: "RUNNING" } }], raw: "" };
    };
    const res = await new VelociraptorClient({ ...cfg, guiUrl: "https://velo.example/" }, runner).launchHunt(
      '-- file presence\nSELECT OSPath FROM glob(globs="C:/**/x.exe")',
      "find x.exe",
    );
    expect(res.huntId).toBe("H.ABC123");
    expect(res.artifact).toMatch(/^Custom\.Hunt\.Companion\.find_x_exe\.D[0-9a-f]{32}$/); // #3323 digest
    expect(res.sources).toEqual(["Pivot0"]);
    expect(res.state).toBe("RUNNING");
    expect(res.guiUrl).toBe("https://velo.example/app/index.html?org_id=root#/hunts/H.ABC123");
    // The orchestration program defines a CLIENT artifact and launches a hunt on it.
    expect(program).toContain("artifact_set(");
    expect(program).toContain("type: CLIENT");
    expect(program).toContain("hunt(");
    expect(program).toContain(`artifacts='${res.artifact}'`);
    expect(program).toContain("expires=now() + 3600"); // default one-hour expiry
    expect(program).not.toContain("-- file presence"); // comments stripped from the artifact source
  });

  it("uses a supplied relative expiry (seconds)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.EXP", state: "RUNNING" } }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).launchHunt("SELECT 1", "x", { expirySeconds: 604_800 });
    expect(program).toContain("expires=now() + 604800"); // one week
  });

  it("makes one artifact source per pivot statement", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.X1", state: "RUNNING" } }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).launchHunt("SELECT 1\n\nSELECT 2", "multi");
    expect(res.sources).toEqual(["Pivot0", "Pivot1"]);
    expect(program).toContain("name: Pivot0");
    expect(program).toContain("name: Pivot1");
  });

  it("strips backslashes/quotes from an event-label description (YAML/VQL safety)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.X2", state: "RUNNING" } }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).launchHunt(
      'SELECT OSPath FROM glob(globs="C:/x")',
      "Velociraptor detection: Mimikatz Tools - \\\\.\\C:\\Tools\\mimidrv.sys",
    );
    expect(program).not.toContain("\\"); // no backslashes survive into the embedded YAML/VQL
    expect(program).toContain('description: "Velociraptor detection: Mimikatz Tools - .C:Toolsmimidrv.sys"');
  });

  it("throws when no hunt id comes back", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ Hunt: {} }], raw: "" });
    await expect(new VelociraptorClient(cfg, runner).launchHunt("SELECT 1", "x")).rejects.toThrow(/hunt id/);
  });
});

// A runner for the collect flow: branches on the inventory query (FROM clients) vs the collect program
// (collect_client). `clientRows` are returned for listClients(); the collect program returns a flow.
function collectRunner(clientRows: unknown[], flow: Record<string, unknown> = { flow_id: "F.flow1" }) {
  const programs: string[] = [];
  const runner: VqlRunner = async (statements) => {
    const p = statements[0];
    programs.push(p);
    if (p.includes("collect_client(")) return { rows: [{ Flow: flow }], raw: "" };
    if (p.includes("FROM clients(")) return { rows: clientRows, raw: "" };
    return { rows: [], raw: "" };
  };
  return { runner, programs };
}

describe("VelociraptorClient.listClients", () => {
  it("normalizes clients() rows into inventory records", async () => {
    const runner: VqlRunner = async () => ({
      rows: [
        {
          client_id: "C.win11",
          os_info: { hostname: "WIN11", fqdn: "WIN11.windomain.local" },
          last_seen_at: "2026-06-01",
        },
        { client_id: "C.kali", os_info: { hostname: "kaliPurple", fqdn: "kaliPurple.windomain.local" } },
        { client_id: "bogus", os_info: { hostname: "x" } }, // invalid id → dropped
      ],
      raw: "",
    });
    const out = await new VelociraptorClient(cfg, runner).listClients();
    expect(out).toEqual([
      { clientId: "C.win11", hostname: "WIN11", fqdn: "WIN11.windomain.local", lastSeen: "2026-06-01" },
      { clientId: "C.kali", hostname: "kaliPurple", fqdn: "kaliPurple.windomain.local" },
    ]);
  });

  // The run form's label picker offers what the fleet actually carries, so the snapshot has to ask
  // for it. Drop the column and the picker is empty on a server full of labelled clients.
  it("asks clients() for each client's labels", async () => {
    const programs: string[] = [];
    const runner: VqlRunner = async (statements) => {
      programs.push(statements[0]);
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).listClients();
    expect(programs[0]).toMatch(/SELECT [^"]*\blabels\b[^"]*FROM clients\(\)/);
  });

  // #2887: a read that comes back at the row limit may have left clients out, and says so.
  it("listClientSnapshot flags a read that reached the row limit", async () => {
    const programs: string[] = [];
    const rows = Array.from({ length: 100_000 }, (_, i) => ({ client_id: `C.c${i}`, os_info: {} }));
    const runner: VqlRunner = async (statements) => {
      programs.push(statements[0]);
      return { rows, raw: "" };
    };
    const snap = await new VelociraptorClient(cfg, runner).listClientSnapshot();
    expect(snap.truncated).toBe(true);
    expect(snap.clients).toHaveLength(100_000);
    expect(programs[0]).toContain("LIMIT 100000");
  });

  it("listClientSnapshot does not flag a smaller fleet", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ client_id: "C.a", os_info: {} }], raw: "" });
    const snap = await new VelociraptorClient(cfg, runner).listClientSnapshot();
    expect(snap).toEqual({ clients: [{ clientId: "C.a", hostname: "", fqdn: "" }], truncated: false });
  });
});

describe("VelociraptorClient.collectOnClient", () => {
  it("packages the VQL as a CLIENT artifact and collect_clients the given client id", async () => {
    const { runner, programs } = collectRunner([]);
    const res = await new VelociraptorClient(
      { ...cfg, guiUrl: "https://velo.example/" },
      runner,
    ).collectOnClient(
      "C.abc",
      "-- persistence\nSELECT Name FROM Artifact.Windows.System.Services()",
      "services on WIN11",
      "WIN11.windomain.local",
    );
    expect(res.clientId).toBe("C.abc");
    expect(res.flowId).toBe("F.flow1");
    expect(res.hostname).toBe("WIN11.windomain.local");
    expect(res.artifact).toMatch(/^Custom\.Collect\.Companion\.services_on_WIN11\.D[0-9a-f]{32}$/); // #3323
    expect(res.guiUrl).toBe("https://velo.example/app/index.html?org_id=root#/collected/C.abc/F.flow1");
    expect(res.sources).toEqual(["Pivot0"]); // for reading results back via collectionResults
    const prog = programs.find((p) => p.includes("collect_client(")) || "";
    expect(prog).toContain("type: CLIENT");
    expect(prog).toContain(`collect_client(client_id='C.abc', artifacts=['${res.artifact}'])`);
    expect(prog).not.toContain("-- persistence"); // comments stripped from the artifact source
  });

  // #4208: only a whole-artifact query gets a name that counts as that evidence.
  it.each([
    ["SELECT * FROM Artifact.Windows.Forensics.Prefetch()", "Whole__Windows_Forensics_Prefetch"],
    ["-- gap\nselect *\nfrom Artifact.Windows.NTFS.MFT( );", "Whole__Windows_NTFS_MFT"],
    ["SELECT * FROM Artifact.Windows.NTFS.MFT() WHERE OSPath =~ 'x'", "Check_proxy_logs"],
    ["SELECT * FROM Artifact.Windows.NTFS.MFT(MFTFilename='x')", "Check_proxy_logs"],
    ["SELECT * FROM Artifact.Windows.NTFS.MFT/Sub()", "Check_proxy_logs"],
    ["SELECT OSPath FROM glob(globs='C:/x/*')", "Check_proxy_logs"],
    ["SELECT * FROM Artifact.Windows.A()\n\nSELECT * FROM Artifact.Windows.B()", "Check_proxy_logs"],
    ["SELECT * FROM Artifact.Custom.Hunt.Companion.Check_proxy_logs()", "Check_proxy_logs"],
  ])("names a launch from its query: %s", async (vql, stem) => {
    const { runner, programs } = collectRunner([]);
    const res = await new VelociraptorClient(cfg, runner).collectOnClient("C.1", vql, "Check proxy logs");
    expect(res.artifact.replace(/\.D[0-9a-f]{32}$/, "")).toBe(`Custom.Collect.Companion.${stem}`);
    expect(programs.join("")).toContain('description: "Check proxy logs"');
  });

  it("marks a typed title shaped like a one-computer collection", async () => {
    const { runner } = collectRunner([]);
    const res = await new VelociraptorClient(cfg, runner).collectOnClient(
      "C.1",
      "SELECT OSPath FROM glob(globs='C:/x/*')",
      "Collect Windows NTFS MFT on WS01",
    );
    expect(res.artifact).toMatch(/\.Query__Collect_Windows_NTFS_MFT_on_WS01\.D[0-9a-f]{32}$/);
  });

  it("names a windowed one-computer collection after the artifact it was told", async () => {
    const { runner } = collectRunner([]);
    const res = await new VelociraptorClient(cfg, runner).collectOnClient(
      "C.1",
      "SELECT * FROM Artifact.Windows.EventLogs.Evtx(DateAfter='2099-01-01T00:00:00Z')",
      "Collect Windows.EventLogs.Evtx on WS01",
      "WS01",
      "Windows.EventLogs.Evtx",
    );
    expect(res.artifact).toMatch(/\.Whole__Windows_EventLogs_Evtx\.D[0-9a-f]{32}$/);
  });

  it("imports the results of a whole-artifact hunt as that evidence", async () => {
    let program = "";
    const runner: VqlRunner = async ([p]) => {
      program = p;
      return { rows: p.includes("hunt(") ? [{ Hunt: { HuntId: "H.ABC123" } }] : [], raw: "" };
    };
    const client = new VelociraptorClient(cfg, runner);
    const hunt = await client.launchHunt("SELECT * FROM Artifact.Windows.Forensics.Prefetch()", "my title");
    expect(program).toContain("description='DFIR Companion: my title'");
    await client.huntResults(hunt.huntId, hunt.artifact, hunt.sources);
    expect(program).toContain(`artifact='${hunt.artifact}/Pivot0'`);
    const row = {
      _Source: `${hunt.artifact}/Pivot0`,
      Fqdn: "WS01",
      Executable: "A.EXE",
      RunCount: 1,
      LastRunTimes: ["2099-01-01T00:00:00Z"],
    };
    const { events } = parseVelociraptorJson(JSON.stringify([row]));
    expect(events.length).toBeGreaterThan(0);
    const found = new Set(
      events.flatMap((e, n) => [
        ...eventEvidenceClasses({
          relatedFindingIds: [],
          sourceScreenshots: [],
          ...e,
          id: `e${n}`,
          sources: ["Velociraptor"],
        }),
      ]),
    );
    expect([...found]).toEqual(["execution"]);
  });

  it("reads the flow id leniently (FlowId / session_id fallbacks)", async () => {
    const a = collectRunner([], { FlowId: "F.aa" });
    expect((await new VelociraptorClient(cfg, a.runner).collectOnClient("C.1", "SELECT 1", "x")).flowId).toBe(
      "F.aa",
    );
    const b = collectRunner([], { session_id: "F.bb" });
    expect((await new VelociraptorClient(cfg, b.runner).collectOnClient("C.1", "SELECT 1", "x")).flowId).toBe(
      "F.bb",
    );
  });

  it("defaults the echoed hostname to the client id when none is given", async () => {
    const { runner } = collectRunner([]);
    expect((await new VelociraptorClient(cfg, runner).collectOnClient("C.1", "SELECT 1", "x")).hostname).toBe(
      "C.1",
    );
  });

  it("rejects an invalid client id", async () => {
    const { runner } = collectRunner([]);
    await expect(
      new VelociraptorClient(cfg, runner).collectOnClient("not-an-id", "SELECT 1", "x"),
    ).rejects.toThrow(/invalid Velociraptor client id/);
  });

  it("throws when the collection flow id is missing/invalid", async () => {
    const { runner } = collectRunner([], {});
    await expect(new VelociraptorClient(cfg, runner).collectOnClient("C.1", "SELECT 1", "x")).rejects.toThrow(
      /flow id/,
    );
  });

  it("throws when the VQL is empty or only comments", async () => {
    const { runner } = collectRunner([]);
    await expect(
      new VelociraptorClient(cfg, runner).collectOnClient("C.1", "-- only a comment", "x"),
    ).rejects.toThrow(/No runnable VQL/);
  });
});

describe("VelociraptorClient.collectionResults", () => {
  it("reads a flow's rows via source(client_id, flow_id, artifact/source)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Name: "PSEXESVC", Pid: 42 }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).collectionResults(
      "C.abc",
      "F.flow1",
      "Custom.Collect.Companion.x",
      ["Pivot0"],
    );
    expect(res.rows).toHaveLength(1);
    expect(program).toContain(
      "source(client_id='C.abc', flow_id='F.flow1', artifact='Custom.Collect.Companion.x/Pivot0')",
    );
  });

  it("chains multiple sources", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).collectionResults(
      "C.abc",
      "F.flow1",
      "Custom.Collect.Companion.x",
      ["Pivot0", "Pivot1"],
    );
    expect(program).toContain("chain(");
    expect(program).toContain("artifact='Custom.Collect.Companion.x/Pivot0'");
    expect(program).toContain("artifact='Custom.Collect.Companion.x/Pivot1'");
  });

  it("validates the client / flow / artifact ids", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    const c = new VelociraptorClient(cfg, runner);
    await expect(c.collectionResults("bad", "F.1", "Custom.X")).rejects.toThrow(/client id/);
    await expect(c.collectionResults("C.1", "bad", "Custom.X")).rejects.toThrow(/flow id/);
    await expect(c.collectionResults("C.1", "F.1", "bad name")).rejects.toThrow(/artifact name/);
  });
});

describe("VelociraptorClient.flowStatus", () => {
  it("surfaces an endpoint-side ERROR (status message) from the flow", async () => {
    let program = "";
    const runner: VqlRunner = async (s) => {
      program = s[0];
      return {
        rows: [{ state: "ERROR", status: "handles: Unexpected arg process\n", total_collected_rows: 0 }],
        raw: "",
      };
    };
    const st = await new VelociraptorClient(cfg, runner).flowStatus("C.abc", "F.flow1");
    expect(st.state).toBe("ERROR");
    expect(st.error).toBe("handles: Unexpected arg process");
    expect(program).toContain("FROM flows(client_id='C.abc') WHERE session_id='F.flow1'");
  });

  it("reports a FINISHED flow with no error", async () => {
    const runner: VqlRunner = async () => ({
      rows: [{ state: "FINISHED", status: "", total_collected_rows: 3 }],
      raw: "",
    });
    const st = await new VelociraptorClient(cfg, runner).flowStatus("C.abc", "F.flow1");
    expect(st.state).toBe("FINISHED");
    expect(st.error).toBe("");
    expect(st.rows).toBe(3);
  });

  it("returns an empty state when the flow is not found", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    expect(await new VelociraptorClient(cfg, runner).flowStatus("C.abc", "F.flow1")).toEqual({
      state: "",
      error: "",
      rows: 0,
    });
  });
});

describe("VelociraptorClient.huntStatus", () => {
  it("returns the hunt's state when found", async () => {
    let program = "";
    const runner: VqlRunner = async (s) => {
      program = s[0];
      return { rows: [{ state: "RUNNING" }], raw: "" };
    };
    const st = await new VelociraptorClient(cfg, runner).huntStatus("H.ABC123");
    expect(st).toEqual({ state: "RUNNING" });
    expect(program).toContain("FROM hunts() WHERE hunt_id='H.ABC123'");
    expect(program).toContain("SELECT state, expires");
  });

  it("returns null when the hunt is not found (deleted)", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    expect(await new VelociraptorClient(cfg, runner).huntStatus("H.GONE1")).toBeNull();
  });

  it("trims a missing/blank state field to an empty string, not undefined", async () => {
    const runner: VqlRunner = async () => ({ rows: [{}], raw: "" });
    expect(await new VelociraptorClient(cfg, runner).huntStatus("H.ABC123")).toEqual({ state: "" });
  });

  it("throws on an invalid hunt id", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(new VelociraptorClient(cfg, runner).huntStatus("not-a-hunt-id")).rejects.toThrow(
      /invalid hunt id/,
    );
  });

  // Velociraptor's `hunts()` plugin reports `expires` as MICROSECONDS since the epoch (matching
  // create_time/start_time) — confirmed against a live server. Converted to an ISO string so callers
  // never have to know the unit.
  it("converts the hunt's microsecond expires field to an ISO string", async () => {
    const runner: VqlRunner = async () => ({
      rows: [{ state: "STOPPED", expires: 1_783_586_781_000_000 }],
      raw: "",
    });
    const st = await new VelociraptorClient(cfg, runner).huntStatus("H.ABC123");
    expect(st).toEqual({ state: "STOPPED", expires: new Date(1_783_586_781_000).toISOString() });
  });

  it("omits expires when the field is missing or zero", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ state: "RUNNING", expires: 0 }], raw: "" });
    expect(await new VelociraptorClient(cfg, runner).huntStatus("H.ABC123")).toEqual({ state: "RUNNING" });
  });

  // #1612 — the hunt's client counts decide whether an empty result can settle an evidence class.
  describe("client counts (#1612)", () => {
    const status = (stats: unknown) =>
      new VelociraptorClient(cfg, async () => ({ rows: [{ state: "STOPPED", stats }], raw: "" })).huntStatus(
        "H.ABC123",
      );

    it("selects the hunt's stats", async () => {
      let program = "";
      const runner: VqlRunner = async (s) => {
        program = s[0];
        return { rows: [{ state: "RUNNING" }], raw: "" };
      };
      await new VelociraptorClient(cfg, runner).huntStatus("H.ABC123");
      expect(program).toContain("SELECT state, expires, stats FROM hunts()");
    });

    it("reads scheduled, finished and error counts, numbers or numeric strings", async () => {
      const stats = {
        total_clients_scheduled: "3",
        total_finished_clients: 3,
        total_clients_with_results: 1,
        total_clients_with_errors: 1,
      };
      expect((await status(stats))?.clients).toEqual({ scheduled: 3, completed: 3, errors: 1 });
    });

    it("falls back to total_clients_with_results when the server has no finished count", async () => {
      const stats = { total_clients_scheduled: 2, total_clients_with_results: 2 };
      expect((await status(stats))?.clients).toEqual({ scheduled: 2, completed: 2, errors: 0 });
    });

    it("reads an absent counter as zero, because protobuf JSON omits zero fields", async () => {
      expect((await status({}))?.clients).toEqual({ scheduled: 0, completed: 0, errors: 0 });
    });

    it("reports no counts when stats are missing or any counter is malformed", async () => {
      expect((await status(undefined))?.clients).toBeUndefined();
      expect((await status("junk"))?.clients).toBeUndefined();
      for (const bad of ["x", "", -1, 1.5, Number.MAX_SAFE_INTEGER + 2, null, true]) {
        const stats = {
          total_clients_scheduled: 1,
          total_finished_clients: 1,
          total_clients_with_errors: bad,
        };
        expect((await status(stats))?.clients).toBeUndefined();
      }
    });
  });
});

describe("VelociraptorClient.getHuntArtifacts", () => {
  it("returns the hunt's configured artifact list", async () => {
    let program = "";
    const runner: VqlRunner = async (s) => {
      program = s[0];
      return { rows: [{ artifacts: ["Windows.NTFS.MFT", "Windows.Forensics.Usn"] }], raw: "" };
    };
    const arts = await new VelociraptorClient(cfg, runner).getHuntArtifacts("H.ABC");
    expect(arts).toEqual(["Windows.NTFS.MFT", "Windows.Forensics.Usn"]);
    expect(program).toContain("FROM hunts() WHERE hunt_id='H.ABC'");
  });

  it("returns [] when the hunt is not found or has no artifacts", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    expect(await new VelociraptorClient(cfg, runner).getHuntArtifacts("H.ABC")).toEqual([]);
  });

  it("rejects an invalid hunt id", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(new VelociraptorClient(cfg, runner).getHuntArtifacts("not-a-hunt")).rejects.toThrow(
      /hunt id/i,
    );
  });
});

describe("VelociraptorClient.getFlowInfo", () => {
  // A runner branching on the flows() query vs the EXACT client_info(client_id=) lookup. The client
  // record is projected as `client_info(...) AS Info FROM scope()` (client_info is a VQL function,
  // not a row plugin), so the runner wraps the provided client row under `Info` exactly as the real
  // subprocess would. It also captures the statements so a test can assert the emitted VQL rather
  // than trusting a loose match.
  function flowRunner(flowRow: Record<string, unknown>, clientRows: unknown[], seen?: string[]): VqlRunner {
    return async (statements) => {
      const p = statements[0];
      seen?.push(p);
      if (p.includes("FROM flows(")) return { rows: [flowRow], raw: "" };
      if (p.includes("client_info(")) return { rows: clientRows.map((r) => ({ Info: r })), raw: "" };
      return { rows: [], raw: "" };
    };
  }

  it("resolves the host with client_info() projected via FROM scope(), not a clients() search", async () => {
    const seen: string[] = [];
    const runner = flowRunner(
      { artifacts_with_results: ["Windows.NTFS.MFT"] },
      [{ client_id: "C.dead", os_info: { hostname: "DESKTOP-01" } }],
      seen,
    );
    const info = await new VelociraptorClient(cfg, runner).getFlowInfo("C.dead", "F.001");
    expect(info.hostname).toBe("DESKTOP-01");
    const clientQuery = seen.find((q) => q.includes("client_info(") || q.includes("clients("));
    expect(clientQuery).toContain("client_info(client_id='C.dead')");
    expect(clientQuery).toContain("FROM scope()");
    expect(clientQuery).not.toContain("FROM client_info(");
    expect(clientQuery).not.toContain("clients(search=");
  });

  it("returns the flow's artifacts (preferring artifacts_with_results) and resolves the host", async () => {
    const runner = flowRunner(
      {
        artifacts_with_results: ["Windows.NTFS.MFT"],
        req_artifacts: ["Windows.NTFS.MFT", "Windows.Forensics.Usn"],
      },
      [{ client_id: "C.dead", os_info: { hostname: "DESKTOP-01" } }],
    );
    const info = await new VelociraptorClient(cfg, runner).getFlowInfo("C.dead", "F.001");
    expect(info.artifacts).toEqual(["Windows.NTFS.MFT"]);
    expect(info.hostname).toBe("DESKTOP-01");
  });

  it("falls back to request.artifacts when nothing produced results", async () => {
    const runner = flowRunner({ artifacts_with_results: [], req_artifacts: ["Windows.NTFS.MFT"] }, [
      { client_id: "C.dead", os_info: { fqdn: "DESKTOP-01.corp.local" } },
    ]);
    const info = await new VelociraptorClient(cfg, runner).getFlowInfo("C.dead", "F.001");
    expect(info.artifacts).toEqual(["Windows.NTFS.MFT"]);
    expect(info.hostname).toBe("DESKTOP-01.corp.local"); // fqdn fallback when no hostname
  });

  it("returns an empty hostname when the client id isn't in the inventory", async () => {
    const runner = flowRunner({ req_artifacts: ["Windows.NTFS.MFT"] }, []);
    const info = await new VelociraptorClient(cfg, runner).getFlowInfo("C.dead", "F.001");
    expect(info).toEqual({ artifacts: ["Windows.NTFS.MFT"], hostname: "" });
  });

  it("rejects an invalid client id", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(new VelociraptorClient(cfg, runner).getFlowInfo("not-an-id", "F.001")).rejects.toThrow(
      /client id/i,
    );
  });

  it("rejects an invalid flow id", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(new VelociraptorClient(cfg, runner).getFlowInfo("C.dead", "not-a-flow")).rejects.toThrow(
      /flow id/i,
    );
  });

  it("accepts a hunt-launched flow id (the .H suffix) and queries it verbatim", async () => {
    let queried = "";
    const runner: VqlRunner = async (statements) => {
      const p = statements[0];
      if (p.includes("FROM flows(")) {
        queried = p;
        return { rows: [{ artifacts_with_results: ["Windows.NTFS.MFT"] }], raw: "" };
      }
      return { rows: [], raw: "" };
    };
    const info = await new VelociraptorClient(cfg, runner).getFlowInfo(
      "C.9e5afcaf10536cd9",
      "F.D93M3ERL39HVE.H",
    );
    expect(info.artifacts).toEqual(["Windows.NTFS.MFT"]);
    expect(queried).toContain("F.D93M3ERL39HVE.H"); // the ".H" reached the query, not a truncated id
  });
});

describe("VelociraptorClient.collectFromHost (live resolve)", () => {
  it("enumerates the fleet, matches the host (FQDN ⇄ short name), and collects on that client", async () => {
    // Case asset is an FQDN, but the client enrolled with the SHORT name — the old whole-FQDN search missed it.
    const { runner, programs } = collectRunner([{ client_id: "C.abc", os_info: { hostname: "win11" } }]);
    const res = await new VelociraptorClient(cfg, runner).collectFromHost(
      "WIN11.windomain.local",
      "SELECT Name FROM Artifact.Windows.System.Services()",
      "services on WIN11",
    );
    expect(res.clientId).toBe("C.abc");
    expect(res.hostname).toBe("WIN11.windomain.local");
    // The resolve query enumerates clients() (no brittle host search); the host is matched in TS, never embedded.
    expect(programs[0]).toContain("FROM clients()");
    expect(programs[0]).not.toContain("search=");
    const collectProg = programs.find((p) => p.includes("collect_client(")) || "";
    expect(collectProg).toContain("collect_client(client_id='C.abc'");
  });

  it("throws when no client matches the host", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(
      new VelociraptorClient(cfg, runner).collectFromHost("GHOST", "SELECT 1", "x"),
    ).rejects.toThrow(/No enrolled Velociraptor client matches host "GHOST"/);
  });

  it("says the client list was cut when the host is missing from a list read at the row limit (#2887)", async () => {
    const rows = Array.from({ length: 100_000 }, (_, i) => ({ client_id: `C.c${i}`, os_info: {} }));
    const runner: VqlRunner = async () => ({ rows, raw: "" });
    await expect(
      new VelociraptorClient(cfg, runner).collectFromHost("GHOST", "SELECT 1", "x"),
    ).rejects.toThrow(/the server returned only the first 100,000 clients/);
  });

  it("throws when the VQL is empty or only comments (before resolving)", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(
      new VelociraptorClient(cfg, runner).collectFromHost("h", "-- only a comment", "x"),
    ).rejects.toThrow(/No runnable VQL/);
  });
});

describe("normalizeClientRow", () => {
  it("reads client_id + os_info casing-tolerantly", () => {
    expect(
      normalizeClientRow({
        client_id: "C.a",
        os_info: { hostname: "h", fqdn: "h.d.local" },
        last_seen_at: "t",
      }),
    ).toEqual({ clientId: "C.a", hostname: "h", fqdn: "h.d.local", lastSeen: "t" });
    expect(normalizeClientRow({ ClientId: "C.b", OsInfo: { Hostname: "H", Fqdn: "H.D" } })).toEqual({
      clientId: "C.b",
      hostname: "H",
      fqdn: "H.D",
    });
  });

  it("returns null for a row with no valid client id", () => {
    expect(normalizeClientRow({ client_id: "nope", os_info: { hostname: "h" } })).toBeNull();
    expect(normalizeClientRow({})).toBeNull();
  });

  it("carries the client's labels, casing-tolerantly, trimmed and deduped", () => {
    expect(
      normalizeClientRow({
        client_id: "C.a",
        os_info: { hostname: "h" },
        labels: ["WORKSTATION", " dmz ", "dmz", "", 7],
      }),
    ).toEqual({ clientId: "C.a", hostname: "h", fqdn: "", labels: ["WORKSTATION", "dmz", "7"] });
    expect(normalizeClientRow({ ClientId: "C.b", Labels: ["SERVER"] })).toEqual({
      clientId: "C.b",
      hostname: "",
      fqdn: "",
      labels: ["SERVER"],
    });
  });

  // Same contract as lastSeen: an absent field stays absent. The inventory is a snapshot of up to
  // 100,000 clients written to disk, and most of a fleet carries no label at all.
  it("omits labels entirely when the row has none", () => {
    expect(normalizeClientRow({ client_id: "C.c", os_info: { hostname: "h" } })).not.toHaveProperty("labels");
    expect(normalizeClientRow({ client_id: "C.d", labels: ["", "  "] })).not.toHaveProperty("labels");
    expect(normalizeClientRow({ client_id: "C.e", labels: "not-an-array" })).not.toHaveProperty("labels");
  });
});

describe("matchClient", () => {
  const recs: VeloClientRecord[] = [
    { clientId: "C.win11", hostname: "WIN11", fqdn: "WIN11.windomain.local" },
    { clientId: "C.web", hostname: "web01", fqdn: "web01.corp.local" },
  ];

  it("matches a short-name-enrolled client against an FQDN target (the #70 bug)", () => {
    expect(matchClient(recs, "WIN11.windomain.local")?.clientId).toBe("C.win11");
  });

  it("matches an FQDN-enrolled client against a short-name target", () => {
    expect(
      matchClient([{ clientId: "C.x", hostname: "", fqdn: "win11.windomain.local" }], "WIN11")?.clientId,
    ).toBe("C.x");
  });

  it("prefers an exact full match over a first-label match", () => {
    const two: VeloClientRecord[] = [
      { clientId: "C.short", hostname: "web01", fqdn: "" }, // short-label match
      { clientId: "C.full", hostname: "", fqdn: "web01.corp.local" }, // exact FQDN match
    ];
    expect(matchClient(two, "web01.corp.local")?.clientId).toBe("C.full");
  });

  it("skips malformed ids and returns undefined when nothing matches", () => {
    expect(matchClient([{ clientId: "bad", hostname: "pc1", fqdn: "" }], "pc1")).toBeUndefined();
    expect(matchClient(recs, "unknown-host")).toBeUndefined();
    expect(matchClient([], "pc1")).toBeUndefined();
  });

  // #3331: an IP literal is not an FQDN — its first dot cut keyed every address on a /8 together.
  it("never matches an IP target to another address's client", () => {
    const ipRecs: VeloClientRecord[] = [
      { clientId: "C.ip77", hostname: "203.0.113.77", fqdn: "203.0.113.77" },
    ];
    expect(matchClient(ipRecs, "203.0.113.8")).toBeUndefined();
    expect(hostClientIds(ipRecs, "203.0.113.8")).toEqual([]);
    expect(matchClient(ipRecs, "203.0.113.77")?.clientId).toBe("C.ip77");
  });

  it("never matches an IPv4-mapped IPv6 target to another address's client", () => {
    const v6: VeloClientRecord[] = [{ clientId: "C.v6", hostname: "::ffff:10.1.2.4", fqdn: "" }];
    expect(matchClient(v6, "::ffff:10.1.2.3")).toBeUndefined();
    expect(hostClientIds(v6, "::ffff:10.1.2.3")).toEqual([]);
  });

  it("does not match a name-shaped first label to an IP-named client", () => {
    const ipRecs: VeloClientRecord[] = [{ clientId: "C.ip77", hostname: "203.0.113.77", fqdn: "" }];
    expect(matchClient(ipRecs, "203")).toBeUndefined();
  });

  it("still matches an FQDN target to its short-name client", () => {
    const named: VeloClientRecord[] = [{ clientId: "C.ws01", hostname: "WS-01", fqdn: "" }];
    expect(matchClient(named, "ws-01.corp.example")?.clientId).toBe("C.ws01");
    expect(hostClientIds(named, "ws-01.corp.example")).toEqual(["C.ws01"]);
  });
});

describe("VelociraptorClient.huntResults", () => {
  it("reads a single-source hunt's results via artifact/source notation", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Name: "evil.exe", ClientId: "C.1" }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntResults("H.ABC123", "Custom.Hunt.Companion.x", [
      "Pivot0",
    ]);
    expect(program).toBe(
      "SELECT * FROM hunt_results(hunt_id='H.ABC123', artifact='Custom.Hunt.Companion.x/Pivot0') LIMIT 4",
    );
    expect(res.rows).toHaveLength(1);
  });

  it("injects an analyst WHERE filter BEFORE the LIMIT (so it drops noise at the source)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).huntResults(
      "H.ABC123",
      "DetectRaptor.X",
      [],
      "NOT OSPath =~ 'pagefile'",
    );
    expect(program).toBe(
      "SELECT * FROM hunt_results(hunt_id='H.ABC123', artifact='DetectRaptor.X') WHERE (NOT OSPath =~ 'pagefile') LIMIT 4",
    );
  });

  it("chains hunt_results across multiple sources (artifact/source refs)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).huntResults("H.ABC123", "Custom.Hunt.Companion.x", [
      "Pivot0",
      "Pivot1",
    ]);
    expect(program).toContain("chain(");
    expect(program).toContain("artifact='Custom.Hunt.Companion.x/Pivot0'");
    expect(program).toContain("artifact='Custom.Hunt.Companion.x/Pivot1'");
  });

  // sanitizeWhere used to strip only a TRAILING ';', so a filter could close the `WHERE (` wrapper
  // and append a statement (#843, #853). It is refused now, in both result readers.
  it("refuses a WHERE filter that breaks out of its parentheses or carries a statement separator", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    const c = new VelociraptorClient(cfg, runner);
    const smuggled = "1=1) LIMIT 1; SELECT * FROM execve(argv=['sh','-c','id']) WHERE (1=1";
    await expect(c.huntResults("H.ABC123", "DetectRaptor.X", [], smuggled)).rejects.toThrow(
      /invalid WHERE filter/,
    );
    await expect(c.huntResults("H.ABC123", "DetectRaptor.X", [], "a = 1; SELECT 1")).rejects.toThrow(
      /invalid WHERE filter/,
    );
    await expect(
      c.collectionResults("C.abc", "F.def", "DetectRaptor.X", [], "Name =~ 'unterminated"),
    ).rejects.toThrow(/invalid WHERE filter/);
  });

  it("rejects malformed ids (no VQL-string injection)", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    const c = new VelociraptorClient(cfg, runner);
    await expect(c.huntResults("H.x' OR 1=1--", "Custom.x", [])).rejects.toThrow(/invalid hunt id/);
    await expect(c.huntResults("H.ABC", "bad name", [])).rejects.toThrow(/invalid artifact/);
  });

  // `maxRows` is the DASHBOARD's cap — how many rows a result table renders. Applying it to a
  // COLLECTION read truncates evidence: a real THOR scan streams ~1000 lines of startup chatter before
  // its findings, so the default 1000 cut the scan off mid-run and the 40 warnings it reported never
  // reached the case. Collection reads get their own, much larger cap — the same split the stdout byte
  // cap already makes (collectMaxOutputBytes vs maxOutputBytes).
  it("reads a hunt with the COLLECTION row cap, not the dashboard's", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: Array.from({ length: 10 }, (_, i) => ({ i })), raw: "" };
    };
    const res = await new VelociraptorClient({ ...cfg, collectMaxRows: 10 }, runner).huntResults(
      "H.ABC123",
      "Generic.Scanner.ThorZIP",
      [],
      undefined,
      true,
    );
    expect(program).toContain("LIMIT 11"); // collectMaxRows + 1, not maxRows (3) + 1
    expect(res.rows).toHaveLength(10); // and the result is not sliced back down to 3
    expect(res.truncated).toBe(false);
  });

  // Codex review, P1: `huntResults`/`collectionResults` are ALSO the auto-polled dashboard endpoints
  // (/velociraptor/hunt-results, /velociraptor/collect-results). Defaulting them to the 100k collection
  // cap would make every poll read and ship up to 100x more rows, defeating DFIR_VELOCIRAPTOR_MAX_ROWS.
  // The big cap is opt-in, and only the ingestion readers opt in.
  it("keeps the dashboard's view cap on a plain read — the collection cap is opt-in", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: Array.from({ length: 10 }, (_, i) => ({ i })), raw: "" };
    };
    const res = await new VelociraptorClient({ ...cfg, collectMaxRows: 10 }, runner).huntResults(
      "H.ABC123",
      "Generic.Scanner.ThorZIP",
    );
    expect(program).toContain("LIMIT 4"); // maxRows (3) + 1, NOT collectMaxRows
    expect(res.rows).toHaveLength(3);
    expect(res.truncated).toBe(true);
  });

  it("falls back to maxRows for a collection read when no collection cap is configured", () => {
    expect(
      loadVelociraptorConfig({ DFIR_VELOCIRAPTOR_API_CONFIG: "/x/api.yaml" })!.collectMaxRows,
    ).toBeGreaterThan(1000);
  });
});

describe("VelociraptorClient.listClientArtifacts", () => {
  it("queries artifact_definitions and returns name+description without the row cap", async () => {
    let program = "";
    const rows = Array.from({ length: 10 }, (_, i) => ({
      name: `Windows.Test.A${i}`,
      description: `d${i}`,
      type: "CLIENT",
      sources: [{ query: "SELECT 1" }],
    }));
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows, raw: "" };
    };
    const out = await new VelociraptorClient(cfg, runner).listClientArtifacts(); // cfg.maxRows = 3
    expect(program).toContain("artifact_definitions()");
    expect(out).toHaveLength(10); // metadata, NOT capped at maxRows
    expect(out[0]).toEqual({ name: "Windows.Test.A0", description: "d0", parameters: [] });
  });

  it("filters the type in TS — version-tolerant of casing/spacing (CLIENT_EVENT / Client Event / client-event)", async () => {
    const rows = [
      { name: "Windows.System.Pslist", description: "p", type: "CLIENT" },
      { name: "Windows.Events.ProcessCreation", description: "e1", type: "CLIENT_EVENT" },
      { name: "Windows.Events.DNSQueries", description: "e2", type: "Client Event" }, // spaced
      { name: "Windows.Events.ServiceCreation", description: "e3", type: "client-event" }, // hyphen
      { name: "Server.Foo", description: "s", type: "SERVER_EVENT" },
    ];
    const runner: VqlRunner = async () => ({ rows, raw: "" });
    const client = new VelociraptorClient(cfg, runner);
    expect((await client.listClientArtifacts("client_event")).map((a) => a.name)).toEqual([
      "Windows.Events.ProcessCreation",
      "Windows.Events.DNSQueries",
      "Windows.Events.ServiceCreation",
    ]);
    expect((await client.listClientArtifacts("client")).map((a) => a.name)).toEqual([
      "Windows.System.Pslist",
    ]);
  });
});

describe("listClientArtifacts — parameter metadata", () => {
  it("returns each artifact's parameters with lowercased types", async () => {
    const runner: VqlRunner = async () => ({
      rows: [
        {
          name: "Windows.EventLogs.Evtx",
          description: "Event logs",
          type: "CLIENT",
          parameters: [
            { name: "DateAfter", type: "timestamp", description: "" },
            { name: "DateBefore", type: "Timestamp" },
            { name: "EvtxGlob", type: "string" },
          ],
        },
      ],
      raw: "",
    });
    const arts = await new VelociraptorClient(cfg, runner).listClientArtifacts();
    expect(arts[0].parameters).toEqual([
      { name: "DateAfter", type: "timestamp" },
      { name: "DateBefore", type: "timestamp" },
      { name: "EvtxGlob", type: "string" },
    ]);
  });

  it("tolerates a server that reports no parameter metadata", async () => {
    const runner: VqlRunner = async () => ({
      rows: [
        { name: "Windows.NTFS.MFT", description: "MFT", type: "CLIENT" }, // key absent
        { name: "Windows.Sys.Users", description: "Users", type: "CLIENT", parameters: null },
        { name: "Windows.Sys.Programs", description: "Programs", type: "CLIENT", parameters: "junk" },
      ],
      raw: "",
    });
    const arts = await new VelociraptorClient(cfg, runner).listClientArtifacts();
    expect(arts.map((a) => a.parameters)).toEqual([[], [], []]);
  });
});

describe("listClientArtifacts — tool metadata", () => {
  it("asks for the tools column and keeps it, omitting the key for artifacts with none", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return {
        rows: [
          {
            name: "Generic.Scanner.ThorZIP",
            description: "THOR",
            type: "CLIENT",
            tools: [{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url" }],
          },
          { name: "Windows.System.Pslist", description: "p", type: "CLIENT", tools: [], sources: [{}] },
        ],
        raw: "",
      };
    };
    const arts = await new VelociraptorClient(cfg, runner).listClientArtifacts();
    expect(program).toContain("tools");
    expect(arts[0].tools).toEqual([{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url" }]);
    expect(arts[1]).toEqual({ name: "Windows.System.Pslist", description: "p", parameters: [] });
  });
});

describe("parseArtifactParams", () => {
  it("keeps only the valid entries, in order, from a mixed-validity array", () => {
    const out = parseArtifactParams([
      { name: "DateAfter", type: "Timestamp" }, // valid, type lowercased
      { name: "EvtxGlob" }, // valid, no type -> key omitted
      { type: "string" }, // missing name -> dropped
      null, // null element -> dropped
      "DateBefore", // bare string element -> dropped
      [{ name: "Nested" }], // nested array element -> dropped
    ]);
    expect(out).toEqual([{ name: "DateAfter", type: "timestamp" }, { name: "EvtxGlob" }]);
    expect(out[1]).not.toHaveProperty("type");
  });
});

describe("VelociraptorClient.listClientArtifacts caching", () => {
  const artifactRows = [
    { name: "Windows.System.Pslist", description: "p", type: "CLIENT" },
    { name: "Windows.Events.DNSQueries", description: "e", type: "CLIENT_EVENT" },
  ];
  // A runner that counts how many times the underlying (subprocess-spawning) query actually ran.
  const countingRunner = (): { runner: VqlRunner; calls: () => number } => {
    let calls = 0;
    return {
      runner: async () => {
        calls++;
        return { rows: artifactRows, raw: "" };
      },
      calls: () => calls,
    };
  };

  it("serves two rapid calls from ONE underlying query", async () => {
    const { runner, calls } = countingRunner();
    const client = new VelociraptorClient(cfg, runner);
    const a = await client.listClientArtifacts("client");
    const b = await client.listClientArtifacts("client");
    expect(calls()).toBe(1);
    expect(a).toEqual(b);
    expect(a.map((x) => x.name)).toEqual(["Windows.System.Pslist"]);
  });

  it("shares ONE query across concurrent callers (the interactive-preview burst)", async () => {
    const { runner, calls } = countingRunner();
    const client = new VelociraptorClient(cfg, runner);
    const [a, b, c] = await Promise.all([
      client.listClientArtifacts("client"),
      client.listClientArtifacts("client"),
      client.listClientArtifacts("client"),
    ]);
    expect(calls()).toBe(1);
    expect(a).toEqual(b);
    expect(b).toEqual(c);
  });

  it("caches per type — client and client_event do not share an entry", async () => {
    const { runner, calls } = countingRunner();
    const client = new VelociraptorClient(cfg, runner);
    expect((await client.listClientArtifacts("client")).map((a) => a.name)).toEqual([
      "Windows.System.Pslist",
    ]);
    expect((await client.listClientArtifacts("client_event")).map((a) => a.name)).toEqual([
      "Windows.Events.DNSQueries",
    ]);
    expect(calls()).toBe(2);
    await client.listClientArtifacts("client");
    await client.listClientArtifacts("client_event");
    expect(calls()).toBe(2); // both types now cached
  });

  it("re-queries once the TTL expires", async () => {
    vi.useFakeTimers();
    try {
      const { runner, calls } = countingRunner();
      const client = new VelociraptorClient(cfg, runner);
      await client.listClientArtifacts("client");
      await client.listClientArtifacts("client");
      expect(calls()).toBe(1);
      vi.advanceTimersByTime(ARTIFACT_CATALOG_TTL_MS + 1);
      await client.listClientArtifacts("client");
      expect(calls()).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("bypasses the cache with { refresh: true } (the picker's Browse button / run-bundle pre-flight)", async () => {
    const { runner, calls } = countingRunner();
    const client = new VelociraptorClient(cfg, runner);
    await client.listClientArtifacts("client");
    await client.listClientArtifacts("client", { refresh: true });
    expect(calls()).toBe(2);
    await client.listClientArtifacts("client");
    expect(calls()).toBe(2); // the bypassing call repopulated the cache
  });

  it("invalidateArtifactCache() forces the next call to re-query", async () => {
    const { runner, calls } = countingRunner();
    const client = new VelociraptorClient(cfg, runner);
    await client.listClientArtifacts("client");
    client.invalidateArtifactCache();
    await client.listClientArtifacts("client");
    expect(calls()).toBe(2);
  });

  it("never serves a FAILED fetch from cache", async () => {
    let calls = 0;
    const runner: VqlRunner = async () => {
      calls++;
      if (calls === 1) throw new Error("velociraptor exited with code 1");
      return { rows: artifactRows, raw: "" };
    };
    const client = new VelociraptorClient(cfg, runner);
    await expect(client.listClientArtifacts("client")).rejects.toThrow(/exited with code 1/);
    expect((await client.listClientArtifacts("client")).map((a) => a.name)).toEqual([
      "Windows.System.Pslist",
    ]);
    expect(calls).toBe(2);
  });

  it("hands each caller its own array — a mutation cannot poison the cache", async () => {
    const { runner } = countingRunner();
    const client = new VelociraptorClient(cfg, runner);
    // The mutation IS the test: it proves the getter hands out a copy, which is the guarantee
    // the rule generalises to getters nobody has written a test for.
    // eslint-disable-next-line no-restricted-syntax
    (await client.listClientArtifacts("client")).push({ name: "Injected", description: "", parameters: [] });
    expect((await client.listClientArtifacts("client")).map((a) => a.name)).toEqual([
      "Windows.System.Pslist",
    ]);
  });
});

describe("VelociraptorClient.launchArtifactHunt", () => {
  it("launches a hunt over the chosen artifacts and returns the hunt id + gui link", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.B1", state: "RUNNING" } }], raw: "" };
    };
    const res = await new VelociraptorClient(
      { ...cfg, guiUrl: "https://velo.example/" },
      runner,
    ).launchArtifactHunt(["Windows.System.Pslist", "Windows.Network.Netstat"], "Fast Triage");
    expect(res.huntId).toBe("H.B1");
    expect(res.artifacts).toEqual(["Windows.System.Pslist", "Windows.Network.Netstat"]);
    expect(res.guiUrl).toBe("https://velo.example/app/index.html?org_id=root#/hunts/H.B1");
    expect(program).toContain("hunt(");
    expect(program).toContain("artifacts=['Windows.System.Pslist', 'Windows.Network.Netstat']");
    expect(program).toContain("expires=now() + 3600"); // default one-hour expiry
  });

  it("uses a supplied relative expiry (seconds)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.BEXP", state: "RUNNING" } }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).launchArtifactHunt(
      ["Windows.System.Pslist"],
      "x",
      {},
      { expirySeconds: 86_400 },
    );
    expect(program).toContain("expires=now() + 86400"); // one day
  });

  it("adds include/exclude label + OS clauses", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      if (!program) program = statements[0]; // the hunt, not the condition read-back after it
      return { rows: [{ Hunt: { HuntId: "H.B2", state: "RUNNING" } }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).launchArtifactHunt(["Windows.System.Pslist"], "x", {
      includeLabels: ["workstations"],
      excludeLabels: ["servers", "dept.hr"],
      os: "windows",
    });
    expect(program).toContain("include_labels=['workstations']");
    expect(program).toContain("exclude_labels=['servers', 'dept.hr']");
    // #3387: Velociraptor drops both label lists when a hunt also names an OS, so labels win.
    expect(program).not.toContain("os=");
  });

  // #3791: stripping the quote used to exclude a different label, so the hunt reached the excluded hosts.
  it("refuses a label that could end the quoted literal, launching nothing", async () => {
    const seen: string[] = [];
    const runner: VqlRunner = async (statements) => {
      seen.push(statements[0]);
      return { rows: [{ Hunt: { HuntId: "H.B2", state: "RUNNING" } }], raw: "" };
    };
    const launch = new VelociraptorClient(cfg, runner).launchArtifactHunt(["Windows.System.Pslist"], "x", {
      excludeLabels: ["servers", "bad'; DROP"],
      os: "windows",
    });
    await expect(launch).rejects.toThrow(/exclude label "bad'; DROP" cannot be used in a hunt/);
    expect(seen).toEqual([]);
  });

  it("names the OS when no labels are set (#3387)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.B5", state: "RUNNING" } }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).launchArtifactHunt(["Linux.Sys.Pslist"], "x", {
      os: "linux",
    });
    expect(program).toContain("os='linux'");
    expect(res.targetNotes).toEqual([]);
  });

  it("says the OS was left out for labels, and warns when the server stored other labels (#3387)", async () => {
    const programs: string[] = [];
    const runner: VqlRunner = async (statements) => {
      programs.push(statements[0]);
      if (statements[0].startsWith("SELECT condition FROM hunts(hunt_id='H.B6')"))
        return { rows: [{ condition: { labels: { label: [] }, excluded_labels: { label: [] } } }], raw: "" };
      return { rows: [{ Hunt: { HuntId: "H.B6", state: "RUNNING" } }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).launchArtifactHunt(["Linux.Sys.Pslist"], "x", {
      includeLabels: ["in-scope"],
      os: "linux",
    });
    expect(res.targetNotes?.[0]).toMatch(/targets the labels and names no OS/);
    expect(res.targetNotes?.[1]).toMatch(/include labels: none \(asked in-scope\)/);
  });

  it("ignores an unknown os and omits empty label clauses", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.B4", state: "RUNNING" } }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).launchArtifactHunt(["Windows.System.Pslist"], "x", {
      os: "solaris" as never,
    });
    expect(program).not.toContain("os=");
    expect(program).not.toContain("include_labels=");
    expect(program).not.toContain("exclude_labels=");
  });

  it("puts ?org_id before the # fragment and honors a custom org", async () => {
    const runner: VqlRunner = async () => ({
      rows: [{ Hunt: { HuntId: "H.ORG1", state: "RUNNING" } }],
      raw: "",
    });
    const res = await new VelociraptorClient(
      { ...cfg, guiUrl: "https://velo:5888", guiOrg: "OACME" },
      runner,
    ).launchArtifactHunt(["Windows.System.Pslist"], "x");
    expect(res.guiUrl).toBe("https://velo:5888/app/index.html?org_id=OACME#/hunts/H.ORG1");
  });

  it("adds a collection timeout clause when timeoutSeconds is set, omits it otherwise", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.B5", state: "RUNNING" } }], raw: "" };
    };
    const c = new VelociraptorClient(cfg, runner);
    await c.launchArtifactHunt(["Windows.System.Pslist"], "x", {}, { timeoutSeconds: 3600 });
    expect(program).toContain("timeout=3600");
    await c.launchArtifactHunt(["Windows.System.Pslist"], "x", {}, { timeoutSeconds: 0 });
    expect(program).not.toContain("timeout=");
  });

  it("adds a cpu_limit clause when cpuLimit is set, omits it otherwise", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.B6", state: "RUNNING" } }], raw: "" };
    };
    const c = new VelociraptorClient(cfg, runner);
    await c.launchArtifactHunt(["Windows.System.Pslist"], "x", {}, { cpuLimit: 40 });
    expect(program).toContain("cpu_limit=40");
    await c.launchArtifactHunt(["Windows.System.Pslist"], "x", {}, { cpuLimit: 0 });
    expect(program).not.toContain("cpu_limit=");
    await c.launchArtifactHunt(["Windows.System.Pslist"], "x", {}, { cpuLimit: 400 });
    expect(program).toContain("cpu_limit=100");
  });

  it("passes per-artifact parameters as a hunt spec (only for artifacts in the hunt)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.SP1", state: "RUNNING" } }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).launchArtifactHunt(
      ["Windows.Hayabusa.Rules", "Windows.System.Pslist"],
      "x",
      {},
      {
        params: {
          "Windows.Hayabusa.Rules": { RuleLevel: "Critical, High, and Medium" },
          "Not.In.Hunt": { X: "y" },
        },
      },
    );
    expect(program).toContain(
      "spec=dict(`Windows.Hayabusa.Rules`=dict(RuleLevel='Critical, High, and Medium'))",
    );
    expect(program).not.toContain("Not.In.Hunt"); // params for an artifact not in the hunt are dropped
  });

  // A targeting glob is ~400 chars and the value sanitizer used to cap every param at 200. Truncating
  // this one lands mid-branch and leaves an unbalanced `{`, which globs to NOTHING — a whole-disk YARA
  // scan that reports zero files and no error. Assert the SHIPPED bundle value survives byte for byte.
  it("carries a long PathGlob into the spec without truncating it", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.SP3", state: "RUNNING" } }], raw: "" };
    };
    const artifact = "DetectRaptor.Generic.Detection.YaraFile";
    const glob = BUILT_IN_BUNDLES.find((b) => b.id === "best-practice-big-hogs")?.params?.[artifact]
      ?.PathGlob;
    expect(glob, "Big Hogs must ship a YaraFile PathGlob").toBeTruthy();
    expect(glob!.length).toBeGreaterThan(200); // the case this test exists for
    await new VelociraptorClient(cfg, runner).launchArtifactHunt(
      [artifact],
      "x",
      {},
      {
        params: { [artifact]: { PathGlob: glob! } },
      },
    );
    expect(program).toContain(`PathGlob='${glob}'`);
    // Balanced braces in what actually reached the wire — the truncation symptom, checked directly.
    const sent = program.match(/PathGlob='([^']*)'/)![1];
    expect(sent.split("{").length).toBe(sent.split("}").length);
  });

  // A CSV-typed parameter (Hayabusa's RuleExclusions) is a header row plus data rows. The value
  // sanitizer used to fold newlines into spaces, so Velociraptor read ONE header row with no data —
  // the "noisy" exclusion silently vanished. Quotes and backslashes were stripped the same way.
  it("carries a multi-line CSV parameter into the spec byte for byte", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.SP4", state: "RUNNING" } }], raw: "" };
    };
    const csv = "RuleTitleRegex,Reason\nnoisy,All rules marked noisy should be disabled by default.\n";
    const path = `C:\\Users\\it's "here"`;
    await new VelociraptorClient(cfg, runner).launchArtifactHunt(
      ["Windows.Hayabusa.Rules"],
      "x",
      {},
      { params: { "Windows.Hayabusa.Rules": { RuleExclusions: csv, ROOT: path, RuleLevel: "All" } } },
    );
    const decoded = (key: string) => {
      const m = program.match(new RegExp(`${key}=base64decode\\(string='([A-Za-z0-9+/=]*)'\\)`));
      expect(m, `${key} must be sent through base64decode`).toBeTruthy();
      return Buffer.from(m![1], "base64").toString("utf8");
    };
    expect(decoded("RuleExclusions")).toBe(csv);
    expect(decoded("ROOT")).toBe(path);
    expect(program).toContain("RuleLevel='All'"); // a plain value stays a readable literal
  });

  it("refuses a parameter value too long to send, instead of truncating it", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ Hunt: { HuntId: "H.SP5" } }], raw: "" });
    await expect(
      new VelociraptorClient(cfg, runner).launchArtifactHunt(
        ["Windows.Hayabusa.Rules"],
        "x",
        {},
        { params: { "Windows.Hayabusa.Rules": { RuleExclusions: "a".repeat(70_000) } } },
      ),
    ).rejects.toThrow(/RuleExclusions.*too long/);
  });

  it("omits the spec clause when there are no params", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Hunt: { HuntId: "H.SP2", state: "RUNNING" } }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).launchArtifactHunt(["Windows.System.Pslist"], "x");
    expect(program).not.toContain("spec=");
  });

  it("rejects an injection-y artifact name and an empty list", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ Hunt: { HuntId: "H.B3" } }], raw: "" });
    const c = new VelociraptorClient(cfg, runner);
    await expect(c.launchArtifactHunt(["Windows.System.Pslist", "bad name'"], "x")).rejects.toThrow(
      /invalid artifact/,
    );
    // A bundle's own bad artifact name is the analyst's input (a 400 at the route), not a server fault.
    await expect(c.launchArtifactHunt(["bad name'"], "x")).rejects.toBeInstanceOf(HuntSpecError);
    await expect(c.launchArtifactHunt([], "x")).rejects.toThrow(/no artifacts/);
  });

  it("throws when no hunt id comes back", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ Hunt: {} }], raw: "" });
    await expect(
      new VelociraptorClient(cfg, runner).launchArtifactHunt(["Windows.System.Pslist"], "x"),
    ).rejects.toThrow(/hunt id/);
  });

  // The failure this whole path used to hide: hunt() refused, said exactly why in its log, and the
  // analyst was shown a guess about ACLs instead (wrong — the api_client was an administrator).
  it("quotes the server's own reason when hunt() returned no id", async () => {
    const runner: VqlRunner = async () => ({
      rows: [{ Hunt: null }],
      raw: '{"Hunt":null}',
      stderr: [
        "[INFO] 2026-08-18T16:37:00Z Starting Org Manager service. ",
        "[INFO] 2026-08-18T16:37:00Z Compiled all artifacts. ",
        '[INFO] 2026-08-18T16:37:00Z hunt: Get "todo.thor-lite.zip.download.url": unsupported protocol scheme "" ',
        "[INFO] 2026-08-18T16:37:00Z Time 1: : Sending response part 0 15 B (1 rows). ",
      ].join("\n"),
    });
    await expect(
      new VelociraptorClient(cfg, runner).launchArtifactHunt(["Generic.Scanner.ThorZIP"], "x"),
    ).rejects.toThrow(/todo\.thor-lite\.zip\.download\.url/);
    // …and no longer blames a permission hunt() does not even use.
    await expect(
      new VelociraptorClient(cfg, runner).launchArtifactHunt(["Generic.Scanner.ThorZIP"], "x"),
    ).rejects.not.toThrow(/COLLECT_CLIENT|ARTIFACT_WRITER/);
  });
});

describe("vqlLogErrors", () => {
  const startup = [
    "[INFO] 2026-08-18T16:36:58Z Loaded api config from /tmp/api.config.yaml ",
    "[INFO] 2026-08-18T16:36:58Z Starting services for Org  (root) ",
    "[INFO] 2026-08-18T16:36:58Z Installing Dummy inventory_service. Will download tools to temp directory. ",
    "[INFO] 2026-08-18T16:36:58Z Loaded 421 built in artifacts in 141.138176ms ",
    "[INFO] 2026-08-18T16:37:00Z Compiled all artifacts. ",
    "[INFO] 2026-08-18T16:37:00Z Time 1: : Sending response part 0 15 B (1 rows). ",
    "[INFO] 2026-08-18T16:37:00Z Exiting notification service for Org  (root)! ",
  ];

  it("keeps a plugin's scope log and drops every startup line", () => {
    const log = [
      ...startup,
      '[INFO] 2026-08-18T16:37:00Z hunt: Get "todo.thor-lite.zip.download.url": unsupported protocol scheme "" ',
    ].join("\n");
    expect(vqlLogErrors(log)).toBe(
      'hunt: Get "todo.thor-lite.zip.download.url": unsupported protocol scheme ""',
    );
  });

  it("returns nothing when the log is only startup noise", () => {
    expect(vqlLogErrors(startup.join("\n"))).toBe("");
    expect(vqlLogErrors("")).toBe("");
  });

  it("keeps a VQL compile error and any non-INFO level", () => {
    expect(vqlLogErrors("[INFO] 2026-08-18T16:34:54Z ERROR:Symbol hunt_delete not found. ")).toBe(
      "ERROR:Symbol hunt_delete not found.",
    );
    expect(vqlLogErrors("[ERROR] 2026-08-18T16:34:54Z connection refused ")).toBe("connection refused");
  });

  it("passes through stderr that is not a log line at all", () => {
    // The gRPC ceiling failure — printed by the binary itself, never as a [LEVEL] line. Losing it
    // would break translateVelociraptorError's actionable message.
    expect(vqlLogErrors("rpc error: received message larger than max (5000000 vs 4194304)")).toBe(
      "rpc error: received message larger than max (5000000 vs 4194304)",
    );
  });

  it("reports one failure once, however many statements logged it", () => {
    const dup = [
      "[INFO] 2026-01-01T00:00:00Z hunt: no such artifact ",
      "[INFO] 2026-01-01T00:00:01Z hunt: no such artifact ",
    ];
    expect(vqlLogErrors(dup.join("\n"))).toBe("hunt: no such artifact");
  });
});

describe("noLaunchIdMessage", () => {
  it("leads with the server's reason and names the permission it was given", () => {
    const msg = noLaunchIdMessage("bundle hunt", "START_HUNT", "hunt: permission denied");
    expect(msg).toContain("no bundle hunt id");
    expect(msg).toContain("hunt: permission denied");
    expect(msg).toContain("START_HUNT");
    expect(msg).not.toContain("ARTIFACT_WRITER"); // a bundle hunt collects EXISTING artifacts
  });

  it("still reads as a sentence when no reason was captured", () => {
    expect(noLaunchIdMessage("hunt", "START_HUNT")).not.toContain("Velociraptor said");
  });
});

// Each launch path needs a DIFFERENT permission (acls/acls.go), and naming the wrong one sends the
// analyst to grant something that cannot fix their failure. collect_client() in particular does not
// care about START_HUNT.
describe("per-path permission guidance", () => {
  const runner: VqlRunner = async () => ({ rows: [{}], raw: "" });
  const client = () => new VelociraptorClient(cfg, runner);

  it("tells a bundle hunt about START_HUNT only", async () => {
    await expect(client().launchArtifactHunt(["Windows.System.Pslist"], "x")).rejects.toThrow(
      /lacks START_HUNT\./,
    );
  });

  it("tells a custom-artifact hunt about ARTIFACT_WRITER and START_HUNT", async () => {
    await expect(client().launchHunt("SELECT 1 FROM scope()", "x")).rejects.toThrow(
      /ARTIFACT_WRITER and START_HUNT/,
    );
  });

  it("tells a single-client collection about COLLECT_CLIENT, never START_HUNT", async () => {
    const e = await client()
      .collectOnClient("C.1234", "SELECT 1 FROM scope()", "x")
      .catch((err: Error) => err);
    expect((e as Error).message).toContain("ARTIFACT_WRITER and COLLECT_CLIENT");
    expect((e as Error).message).not.toContain("START_HUNT");
  });
});

describe("parseArtifactTools / artifactToolProblem", () => {
  const info = (tools: unknown) => ({ tools: parseArtifactTools(tools) });

  it("flags a placeholder download URL — the THOR case that killed the whole hunt", () => {
    const a = info([{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url", hash: "" }]);
    expect(a.tools).toEqual([{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url" }]);
    expect(artifactToolProblem(a)).toMatch(/ThorZIP/);
    expect(artifactToolProblem(a)).toMatch(/todo\.thor-lite\.zip\.download\.url/);
  });

  // The finding this test exists for: `artifact_definitions().tools` echoes the artifact YAML, so an
  // uploaded or re-pointed tool STILL shows the placeholder there. Judging from it alone kept dropping
  // an artifact the analyst had already fixed — and would 400 a THOR-only bundle.
  it("lets the server's inventory overrule the placeholder the artifact declares", () => {
    const declared = info([{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url" }]);
    const uploaded = parseToolInventory([
      { name: "ThorZIP", url: "todo.thor-lite.zip.download.url", hash: "9f809ea14b71" },
    ]);
    const repointed = parseToolInventory([
      { name: "ThorZIP", url: "https://velo.example/files/thor-lite.zip" },
    ]);
    expect(artifactToolProblem(declared, uploaded)).toBeUndefined();
    expect(artifactToolProblem(declared, repointed)).toBeUndefined();
    // Still broken in the inventory, or absent from it → still dropped.
    const stillBroken = parseToolInventory([
      { name: "ThorZIP", url: "todo.thor-lite.zip.download.url", hash: "" },
    ]);
    expect(artifactToolProblem(declared, stillBroken)).toMatch(/ThorZIP/);
    expect(artifactToolProblem(declared, parseToolInventory([]))).toMatch(/ThorZIP/);
  });

  // Measured on a live 0.77.2 server: every inventory row carries a filestore_path and most carry a
  // serve_url, INCLUDING the unconfigured ThorZIP that failed the hunt. Only `hash` means the file is
  // really there, so treating the derived fields as evidence would defeat the whole check.
  it("counts only a recorded hash as the server holding the file", () => {
    const derivedOnly = parseToolInventory([
      {
        name: "ThorZIP",
        url: "todo.thor-lite.zip.download.url",
        filestore_path: "5269de405dbcfe27c34d4d45faf1cab4",
        serve_url: "https://velo.example:7000/public/5269de405dbcfe27c34d4d45faf1cab4",
        serve_urls: ["https://velo.example:7000/public/5269de405dbcfe27c34d4d45faf1cab4"],
      },
    ]);
    expect(derivedOnly.get("ThorZIP")?.materialized).toBeUndefined();
    expect(
      artifactToolProblem(info([{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url" }]), derivedOnly),
    ).toMatch(/ThorZIP/);
  });

  it("accepts a real URL, an empty URL, and a tool the server already holds", () => {
    expect(
      artifactToolProblem(info([{ name: "Chainsaw", url: "https://github.com/x/y/releases/z.zip" }])),
    ).toBeUndefined();
    // Empty is NOT a problem: a healthy server has many such tools and hunts using them compile.
    expect(artifactToolProblem(info([{ name: "OSQueryLinux", url: "" }]))).toBeUndefined();
    // Uploaded: the placeholder url survives, but the server recorded a hash for the file it holds.
    expect(
      artifactToolProblem(
        info([{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url", hash: "abc123" }]),
      ),
    ).toBeUndefined();
    expect(artifactToolProblem({})).toBeUndefined(); // an artifact with no tools at all
  });

  it("degrades to [] on any shape the server didn't promise", () => {
    expect(parseArtifactTools(null)).toEqual([]);
    expect(parseArtifactTools("junk")).toEqual([]);
    expect(parseArtifactTools([null, 7, {}, { name: "" }])).toEqual([]);
  });
});

describe("VelociraptorClient.huntResultsByArtifact", () => {
  it("builds an artifact-map keyed by artifact, dropping artifacts with no rows yet", async () => {
    const runner: VqlRunner = async (statements) => {
      const p = statements[0];
      if (p.includes("Pslist")) return { rows: [{ Name: "evil.exe" }], raw: "" };
      return { rows: [], raw: "" }; // Netstat returns nothing yet
    };
    const { results, skipped } = await new VelociraptorClient(cfg, runner).huntResultsByArtifact("H.ABC123", [
      "Windows.System.Pslist",
      "Windows.Network.Netstat",
    ]);
    expect(Object.keys(results)).toEqual(["Windows.System.Pslist"]);
    expect(results["Windows.System.Pslist"]).toHaveLength(1);
    expect(skipped).toEqual([]);
  });

  it("is resilient: an artifact whose fetch fails (oversized) is skipped WITH its reason, the rest still import", async () => {
    const runner: VqlRunner = async (statements) => {
      const p = statements[0];
      if (p.includes("Hayabusa")) throw new Error("output exceeded 52428800 bytes");
      return { rows: [{ Name: "ok" }], raw: "" };
    };
    const { results, skipped } = await new VelociraptorClient(cfg, runner).huntResultsByArtifact("H.ABC123", [
      "Windows.Hayabusa.Rules",
      "Windows.System.Pslist",
    ]);
    expect(skipped).toEqual([{ name: "Windows.Hayabusa.Rules", error: "output exceeded 52428800 bytes" }]);
    expect(Object.keys(results)).toEqual(["Windows.System.Pslist"]);
  });

  it("applies the per-artifact WHERE filter from the filters map", async () => {
    // Collect every statement, not just the last: the read is followed by an artifact_definitions()
    // lookup for the artifact's named sources, so keeping one variable would assert on the catalog.
    const programs: string[] = [];
    const runner: VqlRunner = async (statements) => {
      programs.push(statements[0]);
      return { rows: [{ a: 1 }], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).huntResultsByArtifact("H.OK1", ["DetectRaptor.X"], {
      "DetectRaptor.X": "NOT OSPath =~ 'pagefile'",
    });
    const read = programs.find((p) => p.includes("hunt_results("));
    expect(read).toContain("WHERE (NOT OSPath =~ 'pagefile')");
  });

  it("rejects a malformed hunt id and skips invalid artifact names", async () => {
    const runner: VqlRunner = async () => ({ rows: [{ a: 1 }], raw: "" });
    const c = new VelociraptorClient(cfg, runner);
    await expect(c.huntResultsByArtifact("bad id", ["Windows.System.Pslist"])).rejects.toThrow(
      /invalid hunt id/,
    );
    const { results } = await c.huntResultsByArtifact("H.OK1", ["bad name", "Windows.System.Pslist"]);
    expect(Object.keys(results)).toEqual(["Windows.System.Pslist"]);
  });

  it("reads a fleet-hunt artifact's NAMED sources as artifact/source (#157 — else 0 rows / false 'no evidence')", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ a: 1 }], raw: "" };
    };
    const { results } = await new VelociraptorClient(cfg, runner).huntResultsByArtifact(
      "H.OK1",
      ["Custom.Hunt.Companion.x"],
      undefined,
      { "Custom.Hunt.Companion.x": ["Pivot0"] },
    );
    expect(program).toContain("artifact='Custom.Hunt.Companion.x/Pivot0'");
    expect(results["Custom.Hunt.Companion.x"]).toHaveLength(1);
  });

  // #1645 — this reader used to keep only `.rows`, so the Hunting Profile said "returned nothing" for
  // an artifact whose named sources were never read.
  it("names the artifacts not read in full, with or without rows, and leaves complete reads out", async () => {
    const runner: VqlRunner = async (statements) => {
      const p = statements[0];
      if (p.includes("FROM artifact_definitions(")) throw new Error("server down");
      if (p.includes("Windows.System.Pslist")) return { rows: [{ Name: "a" }], raw: "" };
      return { rows: [], raw: "" };
    };
    const out = await new VelociraptorClient(cfg, runner).huntResultsByArtifact(
      "H.OK1",
      ["Windows.System.TaskScheduler", "Windows.System.Pslist", "Custom.Hunt.Companion.x"],
      undefined,
      { "Custom.Hunt.Companion.x": ["Pivot0"] }, // an explicit source list is a complete read
    );
    expect(out.unread).toEqual([
      { name: "Windows.System.TaskScheduler", rows: 0 },
      { name: "Windows.System.Pslist", rows: 1 },
    ]);
    expect(out.truncated).toEqual([]);
  });

  it("names a read cut short at the row cap", async () => {
    const runner: VqlRunner = async (statements) => {
      const p = statements[0];
      if (p.includes("FROM artifact_definitions("))
        return { rows: [{ name: "Windows.System.Pslist", type: "CLIENT", sources: [{}] }], raw: "" };
      return { rows: Array.from({ length: 5 }, (_, i) => ({ i })), raw: "" };
    };
    const out = await new VelociraptorClient({ ...cfg, maxRows: 3 }, runner).huntResultsByArtifact("H.OK1", [
      "Windows.System.Pslist",
    ]);
    expect(out.unread).toEqual([]);
    expect(out.truncated).toEqual([{ name: "Windows.System.Pslist", kept: 3, total: 5 }]);
  });
});

describe("retryTransientSpawn", () => {
  const noSleep = async () => {};
  const launchErr = (code: string) => Object.assign(new Error(`spawn ${code}`), { spawnCode: code });

  it("retries a transient spawn lock (EPERM) then succeeds", async () => {
    let calls = 0;
    const out = await retryTransientSpawn(
      async () => {
        calls++;
        if (calls < 3) throw launchErr("EPERM");
        return "ok";
      },
      { sleep: noSleep },
    );
    expect(out).toBe("ok");
    expect(calls).toBe(3);
  });

  it("does NOT retry a query failure (no spawnCode)", async () => {
    let calls = 0;
    await expect(
      retryTransientSpawn(
        async () => {
          calls++;
          throw new Error("velociraptor exited with code 1");
        },
        { sleep: noSleep },
      ),
    ).rejects.toThrow(/exited with code 1/);
    expect(calls).toBe(1);
  });

  it("does NOT retry a non-transient launch failure (ENOENT — wrong binary path)", async () => {
    let calls = 0;
    await expect(
      retryTransientSpawn(
        async () => {
          calls++;
          throw launchErr("ENOENT");
        },
        { sleep: noSleep },
      ),
    ).rejects.toThrow(/ENOENT/);
    expect(calls).toBe(1);
  });

  it("rethrows the transient error after exhausting the retry budget", async () => {
    let calls = 0;
    await expect(
      retryTransientSpawn(
        async () => {
          calls++;
          throw launchErr("EPERM");
        },
        { retries: 2, sleep: noSleep },
      ),
    ).rejects.toThrow(/EPERM/);
    expect(calls).toBe(3); // initial + 2 retries
  });
});

describe("spawnErrorMessage", () => {
  it("adds AV/EDR + GUI guidance for a persistent EPERM/EACCES block", () => {
    const m = spawnErrorMessage("velociraptor.exe", { message: "spawn EPERM", code: "EPERM" });
    expect(m).toContain("velociraptor.exe");
    expect(m).toContain("spawn EPERM");
    expect(m).toMatch(/antivirus\/EDR/i);
    expect(m).toMatch(/lsass\.dmp/);
    expect(m).toMatch(/Velociraptor GUI/);
    expect(spawnErrorMessage("v", { message: "x", code: "EACCES" })).toMatch(/exclusion/);
  });

  it("stays terse for other codes (e.g. ENOENT — wrong path)", () => {
    const m = spawnErrorMessage("nope.exe", { message: "spawn ENOENT", code: "ENOENT" });
    expect(m).toBe('Failed to run velociraptor binary "nope.exe": spawn ENOENT');
  });
});

describe("translateVelociraptorError", () => {
  it("points a gRPC message-size failure at the CLIENT-side api_client.yaml's max_grpc_recv_size field, not a CLI flag or the server config", () => {
    const m = translateVelociraptorError(
      "velociraptor-v0.76.5-windows-amd64.exe: error: query: rpc error: code = ResourceExhausted desc = grpc: received message larger than max (18006256 vs. 4194304)",
    );
    expect(m).toContain("received message larger than max");
    expect(m).toContain("max_grpc_recv_size");
    expect(m).toContain("api_client.yaml");
    expect(m).not.toContain("--max_message_size"); // that flag doesn't exist — must never be suggested again
    expect(m).not.toContain("Frontend.resources.max_upload_size"); // wrong setting — a different data path (server config, not this gRPC connection)
  });

  it("passes through any other stderr unchanged", () => {
    expect(translateVelociraptorError("unknown long flag '--max_message_size', try --help")).toBe(
      "unknown long flag '--max_message_size', try --help",
    );
    expect(translateVelociraptorError("")).toBe("");
  });
});

// The upload readers first ask Velociraptor what the hunt / flow collected and read contents only
// for a positively identified non-AI-Agent-Forensics collection (#2690); answer that probe here.
const withProbe =
  (runner: VqlRunner): VqlRunner =>
  async (statements, opts) =>
    /FROM hunts\(\)|FROM flows\(/.test(statements[0])
      ? {
          rows: [
            { artifacts: ["Generic.Scanner.ThorZIP"], request: { artifacts: ["Generic.Scanner.ThorZIP"] } },
          ],
          raw: "",
        }
      : runner(statements, opts);

describe("VelociraptorClient.huntUploads", () => {
  it("reads .json upload content, drops empties, and substitutes the hunt id into the VQL", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return {
        rows: [
          { ClientId: "C.1", Path: "C:/t/report.json", Name: "report.json", Content: '{"a":1}' },
          { ClientId: "C.2", Path: "C:/t/empty.json", Name: "empty.json", Content: "" },
        ],
        raw: "",
      };
    };
    const ups = await new VelociraptorClient(cfg, withProbe(runner)).huntUploads("H.UP1");
    expect(program).toContain("hunt_flows(hunt_id='H.UP1')");
    expect(program).not.toContain("__HUNT_ID__");
    expect(ups).toHaveLength(1); // the empty-content row is dropped
    expect(ups[0]).toEqual({ name: "report.json", clientId: "C.1", content: '{"a":1}' });
  });

  it("uses the configured override VQL (DFIR_VELOCIRAPTOR_UPLOAD_VQL) when set", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(
      { ...cfg, uploadVql: "SELECT * FROM custom(hunt='__HUNT_ID__')" },
      withProbe(runner),
    ).huntUploads("H.UP2");
    expect(program).toBe("SELECT * FROM custom(hunt='H.UP2')");
  });

  it("rejects a malformed hunt id (no VQL-string injection)", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(new VelociraptorClient(cfg, withProbe(runner)).huntUploads("bad id")).rejects.toThrow(
      /invalid hunt id/,
    );
  });

  it("broadens the upload filter beyond .json to common text-report extensions", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(cfg, withProbe(runner)).huntUploads("H.UP3");
    expect(program).toContain("(json|jsonl|ndjson|csv|txt|log)");
    expect(program).not.toContain("\\.json$'"); // the old json-only filter is gone
  });
});

describe("VelociraptorClient.flowUploads", () => {
  it("reads one flow's upload content and substitutes both client id and flow id into the VQL", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return {
        rows: [
          { ClientId: "C.dead", Path: "C:/t/report.json", Name: "report.json", Content: '{"a":1}' },
          { ClientId: "C.dead", Path: "C:/t/empty.json", Name: "empty.json", Content: "" },
        ],
        raw: "",
      };
    };
    const ups = await new VelociraptorClient(cfg, withProbe(runner)).flowUploads("C.dead", "F.CFF001");
    expect(program).toContain("client_id='C.dead'");
    expect(program).toContain("flow_id='F.CFF001'");
    expect(program).not.toContain("__CLIENT_ID__");
    expect(program).not.toContain("__FLOW_ID__");
    expect(ups).toHaveLength(1); // the empty-content row is dropped
    expect(ups[0]).toEqual({ name: "report.json", clientId: "C.dead", content: '{"a":1}' });
  });

  it("uses the configured override VQL (DFIR_VELOCIRAPTOR_FLOW_UPLOAD_VQL) when set", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(
      { ...cfg, flowUploadVql: "SELECT * FROM custom(client='__CLIENT_ID__', flow='__FLOW_ID__')" },
      withProbe(runner),
    ).flowUploads("C.dead", "F.CFF001");
    expect(program).toBe("SELECT * FROM custom(client='C.dead', flow='F.CFF001')");
  });

  it("rejects a malformed client id or flow id (no VQL-string injection)", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(
      new VelociraptorClient(cfg, withProbe(runner)).flowUploads("bad id", "F.CFF001"),
    ).rejects.toThrow(/invalid client id/);
    await expect(
      new VelociraptorClient(cfg, withProbe(runner)).flowUploads("C.dead", "bad id"),
    ).rejects.toThrow(/invalid flow id/);
  });
});

describe("VelociraptorClient.collectionResults — collection row cap", () => {
  it("reads a collection flow with the COLLECTION row cap, not the dashboard's", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: Array.from({ length: 10 }, (_, i) => ({ i })), raw: "" };
    };
    const res = await new VelociraptorClient({ ...cfg, collectMaxRows: 10 }, runner).collectionResults(
      "C.abc",
      "F.flow1",
      "Generic.Scanner.ThorZIP",
      [],
      undefined,
      true,
    );
    expect(program).toContain("LIMIT 11");
    expect(res.rows).toHaveLength(10);
  });
});

describe("loadVelociraptorConfig / buildVelociraptorClient", () => {
  it("returns null/undefined when DFIR_VELOCIRAPTOR_API_CONFIG is unset", () => {
    expect(loadVelociraptorConfig({})).toBeNull();
    expect(buildVelociraptorClient({})).toBeUndefined();
  });
  it("loads config with defaults when the api config path is set", () => {
    const c = loadVelociraptorConfig({ DFIR_VELOCIRAPTOR_API_CONFIG: "/x/api.yaml" });
    expect(c).toMatchObject({ apiConfigPath: "/x/api.yaml", binary: "velociraptor" });
    expect(c!.timeoutMs).toBeGreaterThan(0);
    expect(c!.maxRows).toBeGreaterThan(0);
  });
  it("defaults the collection output cap to 400 MB, below Node's max string length", () => {
    const c = loadVelociraptorConfig({ DFIR_VELOCIRAPTOR_API_CONFIG: "/x/api.yaml" });
    expect(c!.collectMaxOutputBytes).toBe(400 * 1024 * 1024);
    // The collected bytes decode into ONE string; past this limit the decode throws.
    expect(c!.collectMaxOutputBytes).toBeLessThan(constants.MAX_STRING_LENGTH);
  });
  it("honors binary/timeout/row overrides", () => {
    const c = loadVelociraptorConfig({
      DFIR_VELOCIRAPTOR_API_CONFIG: "/x/api.yaml",
      DFIR_VELOCIRAPTOR_BINARY: "/opt/velociraptor.exe",
      DFIR_VELOCIRAPTOR_TIMEOUT_MS: "12000",
      DFIR_VELOCIRAPTOR_MAX_ROWS: "50",
    });
    expect(c).toMatchObject({ binary: "/opt/velociraptor.exe", timeoutMs: 12000, maxRows: 50 });
    expect(buildVelociraptorClient({ DFIR_VELOCIRAPTOR_API_CONFIG: "/x/api.yaml" })).toBeInstanceOf(
      VelociraptorClient,
    );
  });
});

describe("VelociraptorClient.monitorResults", () => {
  it("reads ONE client's monitoring set via source() with the window", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ _ts: 1500 }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).monitorResults(
      "C.abc",
      "Windows.Events.ProcessCreation",
      1000,
      2000,
    );
    expect(program).toContain("source(client_id='C.abc'");
    expect(program).toContain("artifact='Windows.Events.ProcessCreation'");
    expect(program).toContain("start_time=1000");
    expect(program).toContain("end_time=2000");
    expect(res.rows).toHaveLength(1);
  });

  it("reads ALL clients via the foreach(clients()) VQL when given the '*' sentinel (no client id injected)", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return {
        rows: [
          { _ts: 1, ClientId: "C.a" },
          { _ts: 2, ClientId: "C.b" },
        ],
        raw: "",
      };
    };
    const res = await new VelociraptorClient(cfg, runner).monitorResults(
      "*",
      "Windows.Events.ProcessCreation",
      1000,
      2000,
    );
    expect(program).toContain("clients()");
    expect(program).toContain("artifact='Windows.Events.ProcessCreation'");
    expect(program).not.toContain("client_id='*'"); // sentinel never lands in the literal
    expect(res.rows).toHaveLength(2);
  });

  it("rejects an invalid (non-sentinel) client id", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    await expect(new VelociraptorClient(cfg, runner).monitorResults("bad", "A.B", 0, 1)).rejects.toThrow(
      /invalid client id/,
    );
  });

  it("honors the DFIR_VELOCIRAPTOR_MONITOR_ALL_VQL override", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(
      { ...cfg, monitorAllVql: "CUSTOM __ARTIFACT__ __START__ __END__ __LIMIT__" },
      runner,
    ).monitorResults("*", "A.B", 5, 9);
    expect(program).toBe("CUSTOM A.B 5 9 4"); // maxRows(3)+1
  });
});

describe("VelociraptorClient.listMonitoredArtifacts", () => {
  it("returns de-duplicated artifact names from the monitoring state", async () => {
    const runner: VqlRunner = async () => ({
      rows: [
        { artifact: "Windows.Events.ProcessCreation" },
        { artifact: "Windows.Events.DNSQueries" },
        { artifact: "Windows.Events.ProcessCreation" }, // dup
        { artifact: "" }, // dropped
        { artifact: "bad name!" }, // invalid → dropped
      ],
      raw: "",
    });
    const out = await new VelociraptorClient(cfg, runner).listMonitoredArtifacts();
    expect(out).toEqual(["Windows.Events.ProcessCreation", "Windows.Events.DNSQueries"]);
  });

  it("tolerates bare-string and Name-keyed rows", async () => {
    const runner: VqlRunner = async () => ({
      rows: ["Windows.Events.DNSQueries", { Name: "Generic.Client.Stats" }],
      raw: "",
    });
    const out = await new VelociraptorClient(cfg, runner).listMonitoredArtifacts();
    expect(out).toEqual(["Windows.Events.DNSQueries", "Generic.Client.Stats"]);
  });

  it("returns [] (no throw) when nothing is configured", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    expect(await new VelociraptorClient(cfg, runner).listMonitoredArtifacts()).toEqual([]);
  });

  it("walks a real GetClientMonitoringState() proto row (the default VQL shape)", async () => {
    // One row, the whole ClientEventTable proto under `State` — artifacts.artifacts + specs + label_events.
    const runner: VqlRunner = async () => ({
      rows: [
        {
          State: {
            artifacts: {
              artifacts: ["Generic.Client.Stats", "Windows.Events.ProcessCreation"],
              specs: [{ artifact: "Generic.Client.Stats" }, { artifact: "Windows.Events.DNSQueries" }],
            },
            label_events: [
              { label: "servers", artifacts: { artifacts: ["Windows.Events.ServiceCreation"] } },
            ],
          },
        },
      ],
      raw: "",
    });
    const out = await new VelociraptorClient(cfg, runner).listMonitoredArtifacts();
    expect(out).toEqual([
      "Generic.Client.Stats",
      "Windows.Events.ProcessCreation",
      "Windows.Events.DNSQueries",
      "Windows.Events.ServiceCreation",
    ]);
  });
});

describe("extractMonitoredArtifacts", () => {
  it("handles the bare (unwrapped) ClientEventTable proto", () => {
    expect(extractMonitoredArtifacts([{ artifacts: { artifacts: ["A.B", "C.D"] } }])).toEqual(["A.B", "C.D"]);
  });
  it("tolerates PascalCase proto fields", () => {
    expect(
      extractMonitoredArtifacts([
        { State: { Artifacts: { Artifacts: ["A.B"], Specs: [{ Artifact: "C.D" }] } } },
      ]),
    ).toEqual(["A.B", "C.D"]);
  });
  it("handles override shapes (bare strings / { artifact })", () => {
    expect(extractMonitoredArtifacts(["A.B", { artifact: "C.D" }, { Name: "E.F" }])).toEqual([
      "A.B",
      "C.D",
      "E.F",
    ]);
  });
  it("dedupes across the global table and label tables, dropping invalid names", () => {
    expect(
      extractMonitoredArtifacts([
        {
          State: {
            artifacts: { artifacts: ["A.B", "bad name!", "A.B"] },
            label_events: [{ artifacts: { artifacts: ["A.B", "C.D"] } }],
          },
        },
      ]),
    ).toEqual(["A.B", "C.D"]);
  });
  it("returns [] for empty / junk input", () => {
    expect(extractMonitoredArtifacts([])).toEqual([]);
    expect(extractMonitoredArtifacts([null, 5, { nope: 1 }])).toEqual([]);
  });
});

// Real spawns against a shim binary, so these exercise the actual pipe/collect/parse path. The
// argv is fixed (`--api_config … query --format jsonl …`), which is why this needs an executable
// shim rather than `node -e`.
describe.skipIf(process.platform === "win32")("spawnVqlRunner output decoding", () => {
  const shimDir = mkdtempSync(join(tmpdir(), "velo-shim-"));
  const runOpts = { timeoutMs: 10_000, maxOutputBytes: 1024 * 1024 };

  // Non-ASCII usernames and paths are routine in real case data. A chunk boundary landing inside
  // one used to leave U+FFFD in the parsed row — JSON.parse still succeeds, so nothing errors and
  // the evidence is simply wrong from here on: the wrong username reaches the timeline, IOC
  // matching on it misses, and dedup treats it as a different entity.
  it("reassembles a character split across two stdout chunks into the parsed row", async () => {
    const shim = writeNodeShim(
      join(shimDir, "velo-split"),
      splitUtf8Script({ before: '{"Username":"', after: '","Host":"WS-01"}\n' }),
    );
    const { rows } = await spawnVqlRunner({ ...cfg, binary: shim })(["SELECT * FROM info()"], runOpts);
    expect(rows).toEqual([{ Username: SPLIT_UTF8_TEXT, Host: "WS-01" }]);
  });

  // DFIR_VELOCIRAPTOR_MAX_OUTPUT is documented and reported in bytes, but the guard used to compare
  // the accumulated string's UTF-16 length — so a query returning CJK could buffer 3x the cap.
  it("counts maxOutputBytes in bytes, not UTF-16 code units", async () => {
    const shim = writeNodeShim(join(shimDir, "velo-big"), writeOnceScript("日".repeat(40))); // 120 bytes
    await expect(
      spawnVqlRunner({ ...cfg, binary: shim })(["SELECT * FROM info()"], {
        timeoutMs: 10_000,
        maxOutputBytes: 60,
      }),
    ).rejects.toThrow(/exceeded 60 bytes/);
  });

  // #3821: the cap rejection is tagged, so a live monitor can narrow its window instead of failing.
  it("rejects an over-cap read with a VeloOutputLimitError carrying the byte limit", async () => {
    const shim = writeNodeShim(join(shimDir, "velo-big-tag"), writeOnceScript("x".repeat(200)));
    const err = await spawnVqlRunner({ ...cfg, binary: shim })(["SELECT * FROM info()"], {
      timeoutMs: 10_000,
      maxOutputBytes: 60,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(VeloOutputLimitError);
    expect((err as VeloOutputLimitError).limitBytes).toBe(60);
  });

  // Without `-v` the CLI logs NOTHING: a refused hunt() exits 0 with `{"Hunt":null}` and an empty
  // stderr, which is why the Companion could only guess at the cause for the whole life of the feature.
  it("runs the binary verbosely and hands the caller its stderr", async () => {
    const shim = writeNodeShim(
      join(shimDir, "velo-argv"),
      'process.stdout.write(JSON.stringify({argv:process.argv.slice(2)})+"\\n");' +
        'process.stderr.write("[INFO] t hunt: nope\\n");',
    );
    const { rows, stderr } = await spawnVqlRunner({ ...cfg, binary: shim })(
      ["SELECT 1 FROM scope()"],
      runOpts,
    );
    const argv = (rows[0] as { argv: string[] }).argv;
    expect(argv).toContain("-v");
    expect(argv).toContain("--nobanner");
    expect(argv.indexOf("-v")).toBeLessThan(argv.indexOf("query")); // global flags precede the command
    expect(stderr).toContain("hunt: nope");
  });

  // #3336: the offline-collector launch carries a password, so it runs without -v — through the real
  // runner's option forwarding and retry wrapper, not just the type.
  it("a quiet run drops -v and keeps the rest", async () => {
    const shim = writeNodeShim(
      join(shimDir, "velo-argv-quiet"),
      'process.stdout.write(JSON.stringify({argv:process.argv.slice(2)})+"\\n");',
    );
    const { rows } = await spawnVqlRunner({ ...cfg, binary: shim })(["SELECT 1 FROM scope()"], {
      ...runOpts,
      quiet: true,
    });
    const argv = (rows[0] as { argv: string[] }).argv;
    expect(argv).not.toContain("-v");
    expect(argv).toContain("--nobanner");
  });

  it("lets output through when its byte length is within the cap", async () => {
    const shim = writeNodeShim(join(shimDir, "velo-ok"), writeOnceScript('{"Path":"日本語"}\n')); // 25 bytes
    const { rows } = await spawnVqlRunner({ ...cfg, binary: shim })(["SELECT * FROM info()"], {
      timeoutMs: 10_000,
      maxOutputBytes: 200,
    });
    expect(rows).toEqual([{ Path: "日本語" }]);
  });
});

// ── source-qualified artifact refs (the THOR import failure) ────────────────────────────────────
// `flows().artifacts_with_results` reports a MULTI-SOURCE artifact one source at a time, in the
// `Artifact/Source` form — e.g. "Generic.Scanner.ThorZIP/ThorResultsJson". getFlowInfo() hands those
// names straight to collectionResults(), so a reader that rejects the slash drops the artifact
// entirely: on a live import that was every THOR row in the collection, lost behind a per-artifact
// "invalid artifact name" log line while the 17 single-source artifacts imported fine.
describe("source-qualified artifact refs", () => {
  it("collectionResults reads an Artifact/Source ref that getFlowInfo returned", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Rule: "Suspicious file" }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).collectionResults(
      "C.14f7b543888d1fbe",
      "F.DA2A4A9E0J2PK.H",
      "Generic.Scanner.ThorZIP/ThorResultsJson",
    );
    expect(res.rows).toHaveLength(1);
    expect(program).toContain("artifact='Generic.Scanner.ThorZIP/ThorResultsJson'");
  });

  it("collectionResults does not stack a qualified ref on top of an explicit source", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [], raw: "" };
    };
    await new VelociraptorClient(cfg, runner).collectionResults(
      "C.abc",
      "F.flow1",
      "Generic.Scanner.ThorZIP/ThorResultsJson",
      ["ThorExec"],
    );
    expect(program).toContain("artifact='Generic.Scanner.ThorZIP/ThorResultsJson'");
    expect(program).not.toContain("ThorResultsJson/ThorExec"); // never "A/B/C"
  });

  it("huntResults reads an Artifact/Source ref", async () => {
    let program = "";
    const runner: VqlRunner = async (statements) => {
      program = statements[0];
      return { rows: [{ Rule: "Suspicious file" }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntResults(
      "H.DA2A4A9E0J2PK",
      "Generic.Scanner.ThorZIP/ThorResultsJson",
    );
    expect(res.rows).toHaveLength(1);
    expect(program).toContain("artifact='Generic.Scanner.ThorZIP/ThorResultsJson'");
  });

  it("still rejects a genuinely malformed name", async () => {
    const runner: VqlRunner = async () => ({ rows: [], raw: "" });
    const c = new VelociraptorClient(cfg, runner);
    await expect(c.collectionResults("C.1", "F.1", "bad name")).rejects.toThrow(/artifact name/); // ARTIFACT half stays strict
    await expect(c.collectionResults("C.1", "F.1", "A/'; DROP --")).rejects.toThrow(/artifact name/);
    await expect(c.collectionResults("C.1", "F.1", "A/back\\slash")).rejects.toThrow(/artifact name/);
    await expect(c.huntResults("H.1", "A/B/../C")).rejects.toThrow(/artifact name/);
  });

  // The P2 half of the same defect: the ref is legal, the SOURCE simply is not an identifier.
  it("reads a source whose name carries spaces, hyphens or a slash", async () => {
    const asked: string[] = [];
    const runner: VqlRunner = async (statements) => {
      const m = /artifact='([^']+)'/.exec(statements[0]);
      if (m) asked.push(m[1]);
      return { rows: [{ a: 1 }], raw: "" };
    };
    const c = new VelociraptorClient(cfg, runner);
    await c.huntResults("H.1", "Windows.Detection.HyperV/Microsoft-Windows-Hyper-V-VMMS-Admin");
    await c.collectionResults("C.1", "F.1", "MacOS.Forensics.KnockKnock/Login/Logout Hooks");
    await c.huntResults("H.1", "Linux.Forensics.RecentlyUsed", ["Recent Entries"]);
    expect(asked).toEqual([
      "Windows.Detection.HyperV/Microsoft-Windows-Hyper-V-VMMS-Admin",
      "MacOS.Forensics.KnockKnock/Login/Logout Hooks", // the source itself contains the slash
      "Linux.Forensics.RecentlyUsed/Recent Entries",
    ]);
  });
});

// ── multi-source bundle artifacts (the other half of the THOR failure) ──────────────────────────
// A bundle hunt asks for the artifact NAMES it launched, with no sources. For a multi-source artifact
// Velociraptor stores nothing under the bare name, so the read returns zero rows AND no error — which
// the collect records as "this artifact found nothing". That is how a completed THOR scan was reported
// as a clean host. The recovery re-reads the artifact's named sources from the catalog.
describe("parseArtifactSources", () => {
  it("keeps named sources and drops unnamed ones", () => {
    expect(parseArtifactSources([{ name: "ThorExec" }, { name: "ThorResultsJson" }])).toEqual([
      "ThorExec",
      "ThorResultsJson",
    ]);
    expect(parseArtifactSources([{ query: "SELECT 1" }])).toEqual([]);
    expect(parseArtifactSources([{ name: "  " }])).toEqual([]);
  });
  it("de-duplicates", () => {
    expect(parseArtifactSources([{ name: "A" }, { name: "A" }])).toEqual(["A"]);
  });

  // A source name is free-form YAML text, not an identifier. 40 of the 180 source names in the
  // shipped artifact set carry a space, a hyphen or a slash — judging them by the ARTIFACT charset
  // dropped every one of their rows.
  it("keeps the punctuated source names real artifacts use", () => {
    expect(
      parseArtifactSources([
        { name: "Recent Entries" },
        { name: "Microsoft-Windows-Hyper-V-VMMS-Admin" },
        { name: "Login/Logout Hooks" },
        { name: "Sliver PsExec - Services Registry Key" },
        { name: "Dir. Services Plugins" },
      ]),
    ).toEqual([
      "Recent Entries",
      "Microsoft-Windows-Hyper-V-VMMS-Admin",
      "Login/Logout Hooks",
      "Sliver PsExec - Services Registry Key",
      "Dir. Services Plugins",
    ]);
  });

  it("still drops a name that a single-quoted VQL literal cannot carry", () => {
    expect(parseArtifactSources([{ name: "a'b" }, { name: "back\\slash" }, { name: "nl\nline" }])).toEqual(
      [],
    );
    expect(parseArtifactSources([{ name: "../etc" }, { name: "a/../b" }])).toEqual([]); // no traversal segment
  });
  it("degrades to [] for any unexpected shape", () => {
    expect(parseArtifactSources(undefined)).toEqual([]);
    expect(parseArtifactSources("sources")).toEqual([]);
    expect(parseArtifactSources([null, 7])).toEqual([]);
  });
});

// #1635 review — a definition that cannot prove its source list complete must say so, or an artifact
// whose named sources went unread is recorded as a clean empty.
describe("catalogSources", () => {
  it("is complete for a list of unnamed or safe named sources", () => {
    expect(catalogSources([{ query: "SELECT 1" }])).toEqual({});
    expect(catalogSources([{ name: "Analysis" }])).toEqual({ sources: ["Analysis"] });
  });
  it("is unknown when the column is missing or not a list", () => {
    expect(catalogSources(undefined)).toEqual({ sourcesUnknown: true });
    expect(catalogSources("sources")).toEqual({ sourcesUnknown: true });
  });
  it("is unknown when an element is malformed or a named source was dropped as unsafe", () => {
    expect(catalogSources([null, { name: "Analysis" }])).toEqual({
      sources: ["Analysis"],
      sourcesUnknown: true,
    });
    expect(catalogSources([{ name: "a'b" }])).toEqual({ sourcesUnknown: true });
  });
});

describe("VelociraptorClient.huntArtifactRows", () => {
  it("flags an artifact whose catalog row has no source metadata (TaskScheduler)", async () => {
    const runner: VqlRunner = async (statements) => {
      if (statements[0].includes("FROM artifact_definitions("))
        return { rows: [{ name: "Windows.System.TaskScheduler", type: "CLIENT" }], raw: "" };
      return { rows: [], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntArtifactRows(
      "H.1",
      "Windows.System.TaskScheduler",
    );
    expect(res.rows).toEqual([]);
    expect(res.sourcesUnknown).toBe(true);
  });

  // A runner that only knows rows for the source-qualified refs — the multi-source server behaviour.
  function multiSourceRunner(programs: string[]): VqlRunner {
    return async (statements) => {
      const p = statements[0];
      programs.push(p);
      if (p.includes("FROM artifact_definitions("))
        return {
          rows: [
            {
              name: "Generic.Scanner.ThorZIP",
              type: "CLIENT",
              sources: [{ name: "ThorExec" }, { name: "ThorResultsJson" }],
            },
          ],
          raw: "",
        };
      if (p.includes("ThorResultsJson") || p.includes("ThorExec"))
        return { rows: [{ Rule: "Suspicious file" }], raw: "" };
      return { rows: [], raw: "" }; // bare-name read: empty, no error
    };
  }

  // Codex review, P2. An artifact with BOTH an unnamed source and named ones is read twice and the two
  // results are concatenated. Each read is capped on its own, so two 75k reads under a 100k cap merged
  // to 150k rows reporting `truncated: false` — over the ceiling, and with the new incomplete-collection
  // warning suppressed precisely when it was most warranted. The MERGED result has to obey the cap too.
  it("caps the MERGED result of a two-read artifact, and says it truncated", async () => {
    const rows = (tag: string, n: number) => Array.from({ length: n }, (_, i) => ({ tag, i }));
    const runner: VqlRunner = async (statements) => {
      const p = statements[0];
      if (p.includes("FROM artifact_definitions("))
        return {
          rows: [{ name: "Both.Sources", type: "CLIENT", sources: [{ name: "Named" }] }],
          raw: "",
        };
      return { rows: p.includes("/Named") ? rows("named", 3) : rows("bare", 3), raw: "" };
    };
    const res = await new VelociraptorClient({ ...cfg, collectMaxRows: 4 }, runner).huntArtifactRows(
      "H.ABC123",
      "Both.Sources",
      [],
      undefined,
      true,
    );
    expect(res.rows).toHaveLength(4); // 3 + 3 merged, then held to the collection cap
    expect(res.truncated).toBe(true); // and SAID so, so the collect reports an incomplete artifact
  });

  it("reads a named-sources-only artifact (THOR) whose bare name returns nothing", async () => {
    const programs: string[] = [];
    const res = await new VelociraptorClient(cfg, multiSourceRunner(programs)).huntArtifactRows(
      "H.DA2A4A9E0J2PK",
      "Generic.Scanner.ThorZIP",
    );
    expect(res.rows).toHaveLength(1); // was 0 → the artifact read as "no findings"
    expect(programs.some((p) => p.includes("artifact='Generic.Scanner.ThorZIP/ThorResultsJson'"))).toBe(true);
  });

  // The shape that made "retry only when the bare read is empty" wrong. DetectRaptor.Windows.Registry
  // .NetworkProvider, Custom.Windows.System.Powershell.PSReadline.QuickWins and dozens more in the
  // shipped bundle declare an UNNAMED source alongside named ones: the bare read returns the unnamed
  // source's rows and looks like a clean success, so a retry-on-empty rule never fires and every named
  // source stays lost. Both were among the artifacts that "imported fine" in the live case.
  it("merges the named sources of a MIXED artifact whose bare read already returned rows", async () => {
    const programs: string[] = [];
    const runner: VqlRunner = async (statements) => {
      const p = statements[0];
      programs.push(p);
      if (p.includes("FROM artifact_definitions("))
        return {
          rows: [
            {
              name: "DetectRaptor.Windows.Registry.NetworkProvider",
              type: "CLIENT",
              sources: [{ query: "SELECT 1" }, { name: "ProviderOrder" }],
            },
          ],
          raw: "",
        };
      if (p.includes("ProviderOrder")) return { rows: [{ Stack: "ordered" }], raw: "" };
      return { rows: [{ Provider: "default source row" }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntArtifactRows(
      "H.1",
      "DetectRaptor.Windows.Registry.NetworkProvider",
    );
    expect(res.rows).toEqual([{ Provider: "default source row" }, { Stack: "ordered" }]);
    expect(res.total).toBe(2);
  });

  it("de-duplicates rows a source repeats from the bare read", async () => {
    const row = { Provider: "same row from both reads" };
    const runner: VqlRunner = async (statements) => {
      if (statements[0].includes("FROM artifact_definitions("))
        return { rows: [{ name: "A.B", type: "CLIENT", sources: [{ name: "Upload" }] }], raw: "" };
      return { rows: [row], raw: "" }; // bare AND named read answer with the same row
    };
    const res = await new VelociraptorClient(cfg, runner).huntArtifactRows("H.1", "A.B");
    expect(res.rows).toEqual([row]); // counted once, not twice
    expect(res.total).toBe(1);
  });

  it("issues exactly one read for an artifact with no named sources", async () => {
    const programs: string[] = [];
    const runner: VqlRunner = async (statements) => {
      programs.push(statements[0]);
      if (statements[0].includes("FROM artifact_definitions("))
        return { rows: [{ name: "Windows.Sys.StartupItems", type: "CLIENT", sources: [{}] }], raw: "" };
      return { rows: [{ a: 1 }], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntArtifactRows("H.1", "Windows.Sys.StartupItems");
    expect(res.rows).toHaveLength(1);
    const reads = programs.filter((p) => p.includes("hunt_results("));
    expect(reads).toHaveLength(1); // the catalog is cached; the artifact itself is read once
    expect(reads[0]).toContain("artifact='Windows.Sys.StartupItems'");
  });

  it("returns the empty result when an empty artifact has no named sources", async () => {
    const programs: string[] = [];
    const runner: VqlRunner = async (statements) => {
      programs.push(statements[0]);
      if (statements[0].includes("FROM artifact_definitions("))
        return { rows: [{ name: "Windows.Sys.StartupItems", type: "CLIENT", sources: [{}] }], raw: "" };
      return { rows: [], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntArtifactRows("H.1", "Windows.Sys.StartupItems");
    expect(res.rows).toEqual([]);
    expect(programs.filter((p) => p.includes("hunt_results("))).toHaveLength(1); // no pointless re-read
  });

  it("degrades to the empty result when the catalog lookup fails", async () => {
    const runner: VqlRunner = async (statements) => {
      if (statements[0].includes("FROM artifact_definitions(")) throw new Error("server down");
      return { rows: [], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntArtifactRows("H.1", "Generic.Scanner.ThorZIP");
    expect(res.rows).toEqual([]); // a catalog failure must not fail the collect
    expect(res.sourcesUnknown).toBe(true); // #1635 — but the empty is "not read", never "empty"
  });

  // #1635 — TaskScheduler keeps its rows only under /Analysis. With the catalog down, its bare read is
  // empty whether or not the host has tasks; the collect must be told the named sources went unread.
  it("says the named sources went unread when the catalog fails, whatever the bare read returned", async () => {
    const runner =
      (bare: unknown[]): VqlRunner =>
      async (statements) => {
        if (statements[0].includes("FROM artifact_definitions(")) throw new Error("server down");
        return { rows: bare, raw: "" };
      };
    for (const bare of [[], [{ a: 1 }]]) {
      const res = await new VelociraptorClient(cfg, runner(bare)).huntArtifactRows(
        "H.1",
        "Windows.System.TaskScheduler",
      );
      expect(res.rows).toEqual(bare);
      expect(res.sourcesUnknown).toBe(true);
    }
  });

  it("treats an artifact missing from a successful catalog as sources unknown", async () => {
    const runner: VqlRunner = async (statements) => {
      if (statements[0].includes("FROM artifact_definitions("))
        return { rows: [{ name: "Other.Artifact", type: "CLIENT", sources: [{}] }], raw: "" };
      return { rows: [], raw: "" };
    };
    const res = await new VelociraptorClient(cfg, runner).huntArtifactRows(
      "H.1",
      "Windows.System.TaskScheduler",
    );
    expect(res.sourcesUnknown).toBe(true);
  });

  it("does not flag a complete read: catalog entry found, or an explicit source list", async () => {
    const runner: VqlRunner = async (statements) => {
      if (statements[0].includes("FROM artifact_definitions("))
        return { rows: [{ name: "Windows.Sys.StartupItems", type: "CLIENT", sources: [{}] }], raw: "" };
      return { rows: [], raw: "" };
    };
    const client = new VelociraptorClient(cfg, runner);
    expect((await client.huntArtifactRows("H.1", "Windows.Sys.StartupItems")).sourcesUnknown).toBeUndefined();
    expect((await client.huntArtifactRows("H.1", "Custom.Hunt", ["Pivot0"])).sourcesUnknown).toBeUndefined();
  });

  it("does not second-guess an explicit source list or an already-qualified ref", async () => {
    const programs: string[] = [];
    const runner: VqlRunner = async (statements) => {
      programs.push(statements[0]);
      return { rows: [], raw: "" };
    };
    const c = new VelociraptorClient(cfg, runner);
    await c.huntArtifactRows("H.1", "Custom.X", ["Pivot0"]);
    await c.huntArtifactRows("H.1", "Generic.Scanner.ThorZIP/ThorExec");
    expect(programs.some((p) => p.includes("FROM artifact_definitions("))).toBe(false);
  });
});

// The gap this closes: `artifactToolProblem` only catches a tool whose URL is not a URL. A tool with a
// perfectly valid GitHub URL that the SERVER cannot reach (an air-gapped lab) looks fine to every check
// we had — and still aborts the whole hunt when Velociraptor tries to fetch it at compile time. We
// cannot know whether the server has egress, but we CAN see which tools it has not downloaded yet, and
// say so instead of leaving "no hunt id" as the only clue.
describe("toolsNotHeldByServer / unheldToolsHint", () => {
  const YARA_FILE = {
    name: "DetectRaptor.Generic.Detection.YaraFile",
    tools: parseArtifactTools([
      { name: "FileYaraWindows", url: "https://github.com/x/DetectRaptor/raw/master/full_windows.yar.gz" },
      { name: "FileYaraLinux", url: "https://github.com/x/DetectRaptor/raw/master/full_linux.yar.gz" },
    ]),
  };
  const YARA_PROC = {
    name: "DetectRaptor.Windows.Detection.YaraProcessWin",
    tools: parseArtifactTools([
      { name: "FileYaraWindows", url: "https://github.com/x/DetectRaptor/raw/master/full_windows.yar.gz" },
    ]),
  };
  const THOR = {
    name: "Generic.Scanner.ThorZIP",
    tools: parseArtifactTools([{ name: "ThorZIP", url: "todo.thor-lite.zip.download.url" }]),
  };
  const LOL_RMM = {
    name: "DetectRaptor.Windows.Detection.LolRMM",
    tools: parseArtifactTools([{ name: "DetectRaptorLolRMM", url: "https://github.com/x/lolrmm.csv" }]),
  };

  it("reports the tools with no stored file, and stays quiet about the ones the server holds", () => {
    // Measured shapes from a live server: an uploaded tool keeps its original url but gains a hash.
    const inventory = parseToolInventory([
      { name: "FileYaraWindows", url: "https://github.com/x/DetectRaptor/raw/master/full_windows.yar.gz" },
      { name: "FileYaraLinux", url: "https://github.com/x/DetectRaptor/raw/master/full_linux.yar.gz" },
      { name: "ThorZIP", url: "todo.thor-lite.zip.download.url", hash: "ca5a50a52690" },
      { name: "DetectRaptorLolRMM", url: "", hash: "3e49ba0ccdb8" },
    ]);
    const unheld = toolsNotHeldByServer(
      [YARA_FILE.name, YARA_PROC.name, THOR.name, LOL_RMM.name],
      [YARA_FILE, YARA_PROC, THOR, LOL_RMM],
      inventory,
    );
    expect(unheld.map((u) => u.tool)).toEqual(["FileYaraWindows", "FileYaraLinux"]);
    // One tool, every artifact that needs it — so the analyst knows the blast radius of one upload.
    expect(unheld[0].artifacts).toEqual([YARA_FILE.name, YARA_PROC.name]);
    expect(unheld[0].url).toContain("full_windows.yar.gz");
  });

  // A tool with no URL AND no file is the worst case of all — the server can neither fetch nor serve
  // it. artifactToolProblem deliberately waves an empty URL through (too destructive to drop on), so
  // this is where it gets said.
  it("reports a tool that has no download URL at all", () => {
    const noUrl = { name: "Linux.Collector.Uac", tools: parseArtifactTools([{ name: "uac", url: "" }]) };
    const unheld = toolsNotHeldByServer(
      [noUrl.name],
      [noUrl],
      parseToolInventory([{ name: "uac", url: "" }]),
    );
    expect(unheld).toEqual([{ tool: "uac", url: "", artifacts: ["Linux.Collector.Uac"] }]);
  });

  it("ignores artifacts with no tools and artifacts absent from the catalog", () => {
    const plain = { name: "Windows.NTFS.MFT" };
    expect(toolsNotHeldByServer(["Windows.NTFS.MFT", "Windows.Bogus.Typo"], [plain], new Map())).toEqual([]);
  });

  it("names the tools, the artifacts and the fix in the hint — and is empty when nothing is missing", () => {
    expect(unheldToolsHint([])).toBe("");
    const hint = unheldToolsHint([
      {
        tool: "FileYaraWindows",
        url: "https://github.com/x/full_windows.yar.gz",
        artifacts: [YARA_FILE.name],
      },
      { tool: "extsentry", url: "", artifacts: ["DetectRaptor.Generic.Detection.BrowserExtensions"] },
    ]);
    expect(hint).toContain("FileYaraWindows");
    expect(hint).toContain("extsentry");
    expect(hint).toContain(YARA_FILE.name);
    expect(hint).toContain("Server Artifacts");
  });
});

// The wrapper the run-bundle route launches through. Velociraptor answers a request it could not
// compile with a bare NULL and no reason, so this is the only place the pre-flight's findings can
// reach the analyst. It must stay narrow: a failure that is NOT the no-launch-id one, or a run with
// every tool already on the server, has to come back untouched rather than carry a wrong diagnosis.
describe("launchWithUnheldToolHint", () => {
  const UNHELD = [{ tool: "FileYaraWindows", url: "https://github.com/x/y.gz", artifacts: ["A.one"] }];

  it("returns the launch result untouched when it succeeds", async () => {
    const result = await launchWithUnheldToolHint(UNHELD, async () => ({ huntId: "H.1" }));
    expect(result).toEqual({ huntId: "H.1" });
  });

  it("appends the unheld tools to a launch that produced no hunt id", async () => {
    const boom = async () => {
      throw new Error(noLaunchIdMessage("hunt", "START_HUNT"));
    };
    await expect(launchWithUnheldToolHint(UNHELD, boom)).rejects.toThrow("FileYaraWindows");
  });

  it("rethrows a failure that is not the no-launch-id one, unchanged", async () => {
    const original = new Error("connection refused");
    await expect(
      launchWithUnheldToolHint(UNHELD, async () => {
        throw original;
      }),
    ).rejects.toBe(original);
  });

  it("rethrows unchanged when the server holds every tool the run needs", async () => {
    const original = new Error(noLaunchIdMessage("hunt", "START_HUNT"));
    await expect(
      launchWithUnheldToolHint([], async () => {
        throw original;
      }),
    ).rejects.toBe(original);
  });
});
