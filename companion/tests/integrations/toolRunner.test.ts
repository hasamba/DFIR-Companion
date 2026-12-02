import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, extname, join } from "node:path";
import {
  tokenizeArgs,
  substituteArgs,
  toolSpawnErrorMessage,
  stripAnsi,
  cleanToolOutput,
  spawnToolRunner,
  type ToolRunner,
} from "../../src/integrations/tools/toolRunner.js";
import { SPLIT_UTF8_TEXT, splitUtf8Script, writeOnceScript } from "../helpers/splitUtf8.js";
import {
  loadToolConfig,
  loadAllToolConfigs,
  toolForExtension,
  toolPreferenceForExtension,
  suggestedToolForExtension,
  uploadExtensionAccepted,
  uploadExtensionOf,
  TOOL_DEFS,
  type ToolId,
} from "../../src/integrations/tools/toolConfig.js";
import {
  resolveContainedPath,
  runToolAgainstFile,
  updateToolRules,
} from "../../src/integrations/tools/runToolImport.js";

describe("tokenizeArgs", () => {
  it("splits on unquoted whitespace", () => {
    expect(tokenizeArgs("-r a.pcap -l out")).toEqual(["-r", "a.pcap", "-l", "out"]);
  });
  it("keeps a double-quoted token with spaces as one element", () => {
    expect(tokenizeArgs('-f "C:\\Program Files\\a.evtx" -o out')).toEqual([
      "-f",
      "C:\\Program Files\\a.evtx",
      "-o",
      "out",
    ]);
  });
  it("keeps a single-quoted token with spaces as one element", () => {
    expect(tokenizeArgs("-c 'my rules.rules'")).toEqual(["-c", "my rules.rules"]);
  });
  it("returns [] for empty/blank", () => {
    expect(tokenizeArgs("")).toEqual([]);
    expect(tokenizeArgs("   ")).toEqual([]);
  });
  // #3177 — a backslash-escaped quote inside a quoted value used to split silently into mangled argv.
  it("rejects an escaped double quote inside a double-quoted value with a clear error", () => {
    expect(() => tokenizeArgs('--payload "{\\"msg\\":\\"hi\\"}"')).toThrow(
      /escaped quotes inside a quoted value are not supported.*other quote kind/i,
    );
    expect(() => tokenizeArgs('"a \\" b"')).toThrow(/escaped quotes/i);
    expect(() => tokenizeArgs('--q "Name = \\"x\\""')).toThrow(/escaped quotes/i);
    // the escaped value itself holds a space, so the token right after the split has no quote
    expect(() => tokenizeArgs('--q "WHERE Name = \\"John Smith\\""')).toThrow(/escaped quotes/i);
    expect(() => tokenizeArgs('"say \\"hello world\\""')).toThrow(/escaped quotes/i);
  });
  it("rejects an escaped single quote inside a single-quoted value", () => {
    expect(() => tokenizeArgs("'it\\'s'")).toThrow(/escaped quotes/i);
  });
  it("keeps a Windows folder path that ends in a backslash inside quotes (#3177)", () => {
    expect(tokenizeArgs('-o "C:\\out dir\\"')).toEqual(["-o", "C:\\out dir\\"]);
    expect(tokenizeArgs('-o "C:\\out dir\\" -f <target>')).toEqual(["-o", "C:\\out dir\\", "-f", "<target>"]);
    expect(tokenizeArgs('"C:\\a b\\" "x y"')).toEqual(["C:\\a b\\", "x y"]);
  });
  it("keeps backslash-quotes literally inside a single-quoted value (one token)", () => {
    expect(tokenizeArgs(`--payload '{"msg":"say \\"hi\\"}'`)).toEqual(["--payload", '{"msg":"say \\"hi\\"}']);
  });
});

describe("substituteArgs", () => {
  it("replaces a whole-token placeholder with a path containing spaces as ONE element", () => {
    const argv = tokenizeArgs("-f <target> -o <output>");
    expect(substituteArgs(argv, { target: "C:\\Program Files\\a.evtx", output: "/tmp/o.csv" })).toEqual([
      "-f",
      "C:\\Program Files\\a.evtx",
      "-o",
      "/tmp/o.csv",
    ]);
  });
  it("substitutes a placeholder embedded in a token, keeping one element", () => {
    const argv = tokenizeArgs("collect --args EvtxGlob=<target>");
    expect(substituteArgs(argv, { target: "C:\\ev tx\\a.evtx" })).toEqual([
      "collect",
      "--args",
      "EvtxGlob=C:\\ev tx\\a.evtx",
    ]);
  });
  it("leaves an unset placeholder verbatim", () => {
    expect(substituteArgs(["-c", "<rules>"], {})).toEqual(["-c", "<rules>"]);
  });
  it("substitutes <targetdir> and <definitions> without <target> shadowing <targetdir>", () => {
    const argv = tokenizeArgs("--definitions <definitions> --ROOT <targetdir>");
    expect(substituteArgs(argv, { targetdir: "/work/in", definitions: "/defs/a.zip" })).toEqual([
      "--definitions",
      "/defs/a.zip",
      "--ROOT",
      "/work/in",
    ]);
  });
});

describe("stripAnsi / cleanToolOutput", () => {
  const ESC = String.fromCharCode(0x1b);
  it("removes SGR colour codes (Hayabusa forces colour on a non-TTY)", () => {
    // e.g. `hayabusa: <ESC>[0m<ESC>[38;2;0;255;0m Rules updated`
    const raw = `hayabusa: ${ESC}[0m${ESC}[38;2;0;255;0m Rules updated: 4200${ESC}[0m`;
    expect(stripAnsi(raw)).toBe("hayabusa:  Rules updated: 4200");
  });
  it("leaves plain brackets and text untouched", () => {
    expect(stripAnsi("no codes [here] (at all)")).toBe("no codes [here] (at all)");
  });
  it("cleanToolOutput collapses CR progress redraws + keeps the tail summary", () => {
    const raw = `cloning...${ESC}[32m\rProgress 10%\rProgress 100%\n${ESC}[0mDone: 4200 rules\n\n`;
    const out = cleanToolOutput(raw);
    expect(out).not.toContain(ESC);
    expect(out).toContain("Done: 4200 rules");
  });
});

describe("toolSpawnErrorMessage", () => {
  it("gives ENOENT a not-found hint", () => {
    expect(toolSpawnErrorMessage("hayabusa", { code: "ENOENT", message: "spawn ENOENT" })).toMatch(
      /not found/i,
    );
  });
  it("gives EPERM an AV/EDR hint", () => {
    expect(toolSpawnErrorMessage("yara", { code: "EPERM", message: "spawn EPERM" })).toMatch(
      /antivirus|EDR/i,
    );
  });
});

describe("loadToolConfig / loadAllToolConfigs", () => {
  it("returns null when the binary is unset", () => {
    expect(loadToolConfig("hayabusa", {})).toBeNull();
  });
  it("populates from defaults + overrides when the binary is set", () => {
    const cfg = loadToolConfig("hayabusa", {
      DFIR_TOOL_HAYABUSA_BINARY: "C:\\tools\\hayabusa.exe",
      DFIR_TOOL_HAYABUSA_TIMEOUT_MS: "12345",
    })!;
    expect(cfg.binary).toBe("C:\\tools\\hayabusa.exe");
    expect(cfg.importKind).toBe("hayabusa");
    expect(cfg.runArgs).toBe(TOOL_DEFS.hayabusa.defaultRunArgs);
    expect(cfg.timeoutMs).toBe(12345);
    expect(cfg.autoRun).toBe(false); // opt-in: default off so imports/drops ask first
    // default update command reuses the binary (no spaces → unquoted) + subcommand
    expect(cfg.updateCommand).toBe("C:\\tools\\hayabusa.exe update-rules");
  });
  it("auto-run is opt-in (on only when explicitly set) and gated by the master switch", () => {
    expect(
      loadToolConfig("snort", { DFIR_TOOL_SNORT_BINARY: "snort", DFIR_TOOL_SNORT_AUTO_RUN: "on" })!.autoRun,
    ).toBe(true);
    expect(loadToolConfig("snort", { DFIR_TOOL_SNORT_BINARY: "snort" })!.autoRun).toBe(false);
    // master kill-switch overrides an explicit per-tool on
    expect(
      loadToolConfig("snort", {
        DFIR_TOOL_SNORT_BINARY: "snort",
        DFIR_TOOL_SNORT_AUTO_RUN: "on",
        DFIR_TOOL_AUTO_RUN: "false",
      })!.autoRun,
    ).toBe(false);
  });
  it("has no default update command for suricata (suricata-update is Linux-only)", () => {
    expect(
      loadToolConfig("suricata", { DFIR_TOOL_SURICATA_BINARY: "suricata" })!.updateCommand,
    ).toBeUndefined();
    // ...but an explicit standalone command is honored verbatim (first token = its own binary).
    expect(
      loadToolConfig("suricata", {
        DFIR_TOOL_SURICATA_BINARY: "suricata",
        DFIR_TOOL_SURICATA_UPDATE_CMD: "suricata-update",
      })!.updateCommand,
    ).toBe("suricata-update");
  });
  it("loadAllToolConfigs returns only configured tools", () => {
    const all = loadAllToolConfigs({ DFIR_TOOL_YARA_BINARY: "yara", DFIR_TOOL_SNORT_BINARY: "snort" });
    expect([...all.keys()].sort()).toEqual(["snort", "yara"]);
  });
});

describe("extension → tool routing", () => {
  it("prefers hayabusa for evtx, suricata for pcap when configured", () => {
    const all = loadAllToolConfigs({
      DFIR_TOOL_HAYABUSA_BINARY: "h",
      DFIR_TOOL_VELOCIRAPTOR_CLI_BINARY: "v",
      DFIR_TOOL_SURICATA_BINARY: "s",
      DFIR_TOOL_SNORT_BINARY: "sn",
    });
    expect(toolForExtension(".evtx", all)).toBe("hayabusa");
    expect(toolForExtension(".pcap", all)).toBe("suricata");
  });
  it("falls back to the next configured tool", () => {
    const all = loadAllToolConfigs({ DFIR_TOOL_VELOCIRAPTOR_CLI_BINARY: "v", DFIR_TOOL_SNORT_BINARY: "sn" });
    expect(toolForExtension(".evtx", all)).toBe("velociraptor_cli");
    expect(toolForExtension(".pcap", all)).toBe("snort");
  });
  it("suggests a tool even when none configured", () => {
    expect(suggestedToolForExtension(".evtx")).toBe("hayabusa");
    expect(suggestedToolForExtension(".pcapng")).toBe("suricata");
    expect(suggestedToolForExtension(".txt")).toBeNull();
  });
});

describe("resolveContainedPath", () => {
  it("resolves a case-relative path inside the case dir", () => {
    const p = resolveContainedPath("/cases/abc", "drop/a.evtx");
    expect(p.replace(/\\/g, "/")).toMatch(/\/cases\/abc\/drop\/a\.evtx$/);
  });
  it("rejects traversal outside the case dir", () => {
    expect(() => resolveContainedPath("/cases/abc", "../def/x")).toThrow(/outside the case/);
  });
  it("rejects the case dir itself", () => {
    expect(() => resolveContainedPath("/cases/abc", ".")).toThrow(/outside the case/);
  });
});

describe("runToolAgainstFile", () => {
  it("runs a stdout tool and returns its output + importKind", async () => {
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "a.bin"), "sample");
    const cfg = loadToolConfig("yara", {
      DFIR_TOOL_YARA_BINARY: "yara",
      DFIR_TOOL_YARA_RULES: "/rules/r.yar",
    })!;
    let seenBinary = "";
    let seenArgs: string[] = [];
    const runner: ToolRunner = async (binary, args) => {
      seenBinary = binary;
      seenArgs = args;
      return { stdout: "EvilRule /x/a.bin", stderr: "", code: 0 };
    };
    const res = await runToolAgainstFile({
      cfg,
      runner,
      targetPath: join(caseDir, "a.bin"),
      workDir: join(caseDir, ".toolwork"),
      scope: { casesRoot: dirname(caseDir), caseDir },
      teamMode: false,
    });
    expect(res.importKind).toBe("yara");
    expect(res.outputText).toBe("EvilRule /x/a.bin");
    expect(seenBinary).toBe("yara");
    expect(seenArgs).toContain("/rules/r.yar");
    expect(seenArgs).toContain(join(caseDir, "a.bin"));
  });

  it("stages the target into a folder under its ORIGINAL name for a <targetdir> tool + requires definitions", async () => {
    const { readdir } = await import("node:fs/promises");
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "Security.evtx"), "evtx-bytes");
    // Default velociraptor_cli command uses <definitions> + <targetdir> → definitions is required.
    const cfg = loadToolConfig("velociraptor_cli", { DFIR_TOOL_VELOCIRAPTOR_CLI_BINARY: "velociraptor" })!;
    expect(cfg.runArgs).toContain("--ROOT <targetdir>");
    expect(cfg.outputMode).toBe("stdout");
    const runner: ToolRunner = async () => ({ stdout: "x", stderr: "", code: 0 });
    await expect(
      runToolAgainstFile({
        cfg,
        runner,
        targetPath: join(caseDir, "Security.evtx"),
        workDir: join(caseDir, ".toolwork"),
        scope: { casesRoot: dirname(caseDir), caseDir },
        teamMode: false,
      }),
    ).rejects.toThrow(/definitions path is required/i);

    // With definitions set, <targetdir> resolves to a folder holding the file under its original name.
    const cfg2 = loadToolConfig("velociraptor_cli", {
      DFIR_TOOL_VELOCIRAPTOR_CLI_BINARY: "velociraptor",
      DFIR_TOOL_VELOCIRAPTOR_CLI_DEFINITIONS: "/defs/Velociraptor.Sigma.Artifacts.zip",
    })!;
    let rootDir = "";
    const runner2: ToolRunner = async (_binary, args, opts) => {
      rootDir = args[args.indexOf("--ROOT") + 1];
      const files = await readdir(rootDir);
      // the folder must contain the ORIGINAL evtx filename (Velociraptor detects the channel from it)
      expect(files).toContain("Security.evtx");
      expect(args).toContain("/defs/Velociraptor.Sigma.Artifacts.zip");
      // the `>` redirect + its <output> target are stripped from argv and handled via stdoutFile
      expect(args).not.toContain(">");
      expect(args).not.toContain("<output>");
      expect(opts.stdoutFile).toBeTruthy();
      await writeFile(opts.stdoutFile as string, '[{"a":1}]'); // the tool "writes" its stdout to the file
      return { stdout: "", stderr: "", code: 0 };
    };
    const res = await runToolAgainstFile({
      cfg: cfg2,
      runner: runner2,
      targetPath: join(caseDir, "Security.evtx"),
      workDir: join(caseDir, ".toolwork"),
      scope: { casesRoot: dirname(caseDir), caseDir },
      teamMode: false,
    });
    expect(res.importKind).toBe("velociraptor");
    expect(res.outputText).toBe('[{"a":1}]');
  });

  it("reads back a file-mode tool's output written by the runner", async () => {
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "a.evtx"), "binary-evtx");
    const cfg = loadToolConfig("hayabusa", { DFIR_TOOL_HAYABUSA_BINARY: "hayabusa" })!;
    const runner: ToolRunner = async (_binary, args) => {
      // Every run also asks the binary its version for the custody record (#688), and that call
      // carries no -o. Answer it first: without this the stub would index past the end of argv and
      // write the "output" to a file named after the flag.
      if (args.includes("--version")) return { stdout: "hayabusa 3.2.0", stderr: "", code: 0 };
      // The runner writes the tool's output to the server-owned <output> path (the arg after -o).
      const oi = args.indexOf("-o");
      const outPath = args[oi + 1];
      await writeFile(outPath, "Timestamp,RuleTitle\n2026-01-01,Evil");
      return { stdout: "", stderr: "", code: 0 };
    };
    const res = await runToolAgainstFile({
      cfg,
      runner,
      targetPath: join(caseDir, "a.evtx"),
      workDir: join(caseDir, ".toolwork"),
      scope: { casesRoot: dirname(caseDir), caseDir },
      teamMode: false,
    });
    expect(res.importKind).toBe("hayabusa");
    expect(res.outputText).toMatch(/RuleTitle/);
  });

  it("fails fast when a rules-requiring tool has no rules path", async () => {
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "a.bin"), "x");
    const cfg = loadToolConfig("yara", { DFIR_TOOL_YARA_BINARY: "yara" })!;
    const runner: ToolRunner = async () => ({ stdout: "x", stderr: "", code: 0 });
    await expect(
      runToolAgainstFile({
        cfg,
        runner,
        targetPath: join(caseDir, "a.bin"),
        workDir: join(caseDir, ".toolwork"),
        scope: { casesRoot: dirname(caseDir), caseDir },
        teamMode: false,
      }),
    ).rejects.toThrow(/rules file is required/i);
  });

  // #719. failOnNonZeroExit is unset for YARA and Snort because a non-zero EXIT CODE means "matches
  // found" for them. The signal half of the check rode on the same flag, so a YARA scan killed by the
  // OOM killer imported its half-written stdout as a completed scan — the exact "silently partial
  // view of the evidence" the fail-closed design refuses. No tool signals "matches found".
  it("refuses a signal-killed run even for a tool whose exit code is not fail-closed", async () => {
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "a.bin"), "sample");
    const cfg = loadToolConfig("yara", { DFIR_TOOL_YARA_BINARY: "yara", DFIR_TOOL_YARA_RULES: "/r.yar" })!;
    expect(cfg.failOnNonZeroExit).toBeFalsy();
    const runner: ToolRunner = async (_binary, args) => {
      if (args.includes("--version")) return { stdout: "YARA 4.5.0", stderr: "", code: 0 };
      // The OOM killer takes the scan out partway through; plausible-looking partial stdout remains.
      return { stdout: "EvilRule /x/a.bin", stderr: "", code: -1, signal: "SIGKILL" };
    };
    await expect(
      runToolAgainstFile({
        cfg,
        runner,
        targetPath: join(caseDir, "a.bin"),
        workDir: join(caseDir, ".toolwork"),
        scope: { casesRoot: dirname(caseDir), caseDir },
        teamMode: false,
      }),
    ).rejects.toThrow(/killed by SIGKILL.*refusing to import a partial parse/i);
  });

  // The other half of the flag's purpose must survive: a non-zero exit with output is a NORMAL YARA
  // run, and splitting the condition must not start rejecting it.
  it("still imports a non-zero exit from a tool that uses it to mean 'matches found'", async () => {
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "a.bin"), "sample");
    const cfg = loadToolConfig("yara", { DFIR_TOOL_YARA_BINARY: "yara", DFIR_TOOL_YARA_RULES: "/r.yar" })!;
    const runner: ToolRunner = async (_binary, args) =>
      args.includes("--version")
        ? { stdout: "YARA 4.5.0", stderr: "", code: 0 }
        : { stdout: "EvilRule /x/a.bin", stderr: "", code: 1, signal: null };
    const res = await runToolAgainstFile({
      cfg,
      runner,
      targetPath: join(caseDir, "a.bin"),
      workDir: join(caseDir, ".toolwork"),
      scope: { casesRoot: dirname(caseDir), caseDir },
      teamMode: false,
    });
    expect(res.outputText).toBe("EvilRule /x/a.bin");
    expect(res.provenance.exitCode).toBe(1);
  });

  it("still refuses a signal-killed run for a fail-closed tool", async () => {
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "a.evtx"), "binary-evtx");
    const cfg = loadToolConfig("hayabusa", { DFIR_TOOL_HAYABUSA_BINARY: "hayabusa" })!;
    expect(cfg.failOnNonZeroExit).toBe(true);
    const runner: ToolRunner = async (_binary, args) =>
      args.includes("--version")
        ? { stdout: "hayabusa 3.2.0", stderr: "", code: 0 }
        : { stdout: "", stderr: "", code: -1, signal: "SIGSEGV" };
    await expect(
      runToolAgainstFile({
        cfg,
        runner,
        targetPath: join(caseDir, "a.evtx"),
        workDir: join(caseDir, ".toolwork"),
        scope: { casesRoot: dirname(caseDir), caseDir },
        teamMode: false,
      }),
    ).rejects.toThrow(/killed by SIGSEGV/i);
  });

  it("throws with stderr detail when the tool produces no output", async () => {
    const caseDir = await mkdtemp(join(tmpdir(), "case-"));
    await writeFile(join(caseDir, "a.bin"), "x");
    const cfg = loadToolConfig("yara", { DFIR_TOOL_YARA_BINARY: "yara", DFIR_TOOL_YARA_RULES: "/r.yar" })!;
    const runner: ToolRunner = async () => ({ stdout: "   ", stderr: "bad rule syntax", code: 1 });
    await expect(
      runToolAgainstFile({
        cfg,
        runner,
        targetPath: join(caseDir, "a.bin"),
        workDir: join(caseDir, ".toolwork"),
        scope: { casesRoot: dirname(caseDir), caseDir },
        teamMode: false,
      }),
    ).rejects.toThrow(/no output.*bad rule syntax/i);
  });
});

describe("updateToolRules", () => {
  it("runs the standalone update command (own binary) and returns output", async () => {
    const cfg = loadToolConfig("suricata", {
      DFIR_TOOL_SURICATA_BINARY: "suricata",
      DFIR_TOOL_SURICATA_UPDATE_CMD: "suricata-update",
    })!;
    let seenBinary = "";
    const runner: ToolRunner = async (binary) => {
      seenBinary = binary;
      return { stdout: "Rules updated: 42000", stderr: "", code: 0 };
    };
    const out = await updateToolRules(cfg, runner);
    expect(seenBinary).toBe("suricata-update");
    expect(out).toMatch(/Rules updated/);
  });
  it("runs the binary+subcommand update for hayabusa", async () => {
    const cfg = loadToolConfig("hayabusa", { DFIR_TOOL_HAYABUSA_BINARY: "hayabusa" })!;
    let seenBinary = "";
    let seenArgs: string[] = [];
    const runner: ToolRunner = async (binary, args) => {
      seenBinary = binary;
      seenArgs = args;
      return { stdout: "rules updated", stderr: "", code: 0 };
    };
    await updateToolRules(cfg, runner);
    expect(seenBinary).toBe("hayabusa");
    expect(seenArgs).toEqual(["update-rules"]);
  });
  it("throws when no update command is configured", async () => {
    const cfg = loadToolConfig("snort", { DFIR_TOOL_SNORT_BINARY: "snort" })!;
    const runner: ToolRunner = async () => ({ stdout: "", stderr: "", code: 0 });
    await expect(updateToolRules(cfg, runner)).rejects.toThrow(/no update command/i);
  });
});

describe("SO-CRATES as an http-transport tool", () => {
  it("is off until DFIR_TOOL_SOCRATES_URL is set", () => {
    expect(loadToolConfig("socrates", {})).toBeNull();
  });

  it("loads from a URL rather than a binary path", () => {
    const cfg = loadToolConfig("socrates", { DFIR_TOOL_SOCRATES_URL: "http://localhost:8000/" });
    expect(cfg).not.toBeNull();
    expect(cfg!.transport).toBe("http");
    expect(cfg!.baseUrl).toBe("http://localhost:8000"); // trailing slash trimmed
    expect(cfg!.importKind).toBe("socrates");
  });

  it("marks every built-in binary tool as spawn transport", () => {
    for (const id of Object.keys(TOOL_DEFS) as ToolId[]) {
      if (id === "socrates") continue;
      expect(TOOL_DEFS[id].transport).toBe("spawn");
    }
  });

  it("claims pcap, evtx, binary, and zip extensions", () => {
    const claimed = TOOL_DEFS.socrates.extensions;
    for (const ext of [".pcap", ".pcapng", ".evtx", ".exe", ".dll", ".zip"]) {
      expect(claimed).toContain(ext);
    }
    // Text formats the Companion parses natively must NOT be claimed, or ordinary log imports
    // would be diverted away from the native importers.
    for (const ext of [".csv", ".json", ".log", ".xml"]) {
      expect(claimed).not.toContain(ext);
    }
  });

  it("ranks behind the configured binary tools for a shared extension", () => {
    // Drop-folder auto-run takes the first configured claimant; a tuned local Suricata should win.
    const order = toolPreferenceForExtension(".pcap");
    expect(order.indexOf("socrates")).toBeGreaterThan(order.indexOf("suricata"));
  });

  it("is the suggested tool for a binary nothing else claims", () => {
    expect(suggestedToolForExtension(".exe")).toBe("socrates");
  });
});

// Real spawns against `node -e`, so these exercise the actual pipe/collect/cap path rather than an
// injected runner. Hayabusa and YARA print attacker-controlled filenames and rule names, which are
// routinely non-ASCII in a real case.
describe("spawnToolRunner output decoding", () => {
  const opts = { timeoutMs: 10_000, maxOutputBytes: 1024 * 1024 };

  it("reassembles a character split across two stdout chunks", async () => {
    const r = await spawnToolRunner()(process.execPath, ["-e", splitUtf8Script()], opts);
    expect(r.stdout).toBe(SPLIT_UTF8_TEXT);
  });

  // A child the OS kills leaves `code` null and `signal` set. Reporting that null as 0 told the
  // fail-closed check in runToolImport that an OOM-killed parser had exited cleanly (#688).
  it("never reports a signal-killed child as a clean exit", async () => {
    const r = await spawnToolRunner()(
      process.execPath,
      ["-e", "process.stdout.write('partial'); process.kill(process.pid, 'SIGKILL');"],
      opts,
    );
    expect(r.code).not.toBe(0);
    // POSIX reports the signal; Windows has no real signals and surfaces a non-zero code instead.
    if (r.signal) expect(r.signal).toBe("SIGKILL");
  });

  it("reassembles a character split across two stderr chunks", async () => {
    const r = await spawnToolRunner()(process.execPath, ["-e", splitUtf8Script({ stream: "stderr" })], opts);
    expect(r.stderr).toBe(SPLIT_UTF8_TEXT);
  });

  // The budget is named maxOutputBytes and its error says "bytes", but the guard used to compare
  // the accumulated string's UTF-16 length — so non-ASCII output could buffer up to 3-4x the
  // configured memory before the child was killed.
  it("counts the cap in bytes, not UTF-16 code units", async () => {
    const text = "日".repeat(40); // 40 code units, 120 bytes
    await expect(
      spawnToolRunner()(process.execPath, ["-e", writeOnceScript(text)], {
        timeoutMs: 10_000,
        maxOutputBytes: 60,
      }),
    ).rejects.toThrow(/exceeded 60 bytes/);
  });

  it("lets output through when its byte length is within the cap", async () => {
    const text = "日".repeat(40); // 120 bytes
    const r = await spawnToolRunner()(process.execPath, ["-e", writeOnceScript(text)], {
      timeoutMs: 10_000,
      maxOutputBytes: 200,
    });
    expect(r.stdout).toBe(text);
  });
});

describe("uploadExtensionAccepted (#673)", () => {
  it("accepts a claimed extension, case-insensitively", () => {
    expect(uploadExtensionAccepted([".evtx", ".evt"], "Security.evtx")).toBe(true);
    expect(uploadExtensionAccepted([".evtx", ".evt"], "Security.EVTX")).toBe(true);
    expect(uploadExtensionAccepted([".pcap", ".pcapng"], "capture.PcapNg")).toBe(true);
  });

  it("refuses an unclaimed extension and a bare name", () => {
    expect(uploadExtensionAccepted([".evtx", ".evt"], "notes.txt")).toBe(false);
    expect(uploadExtensionAccepted([".evtx", ".evt"], "a3f9c2e1")).toBe(false);
    expect(uploadExtensionAccepted([".evtx"], "Security.evtx.bak")).toBe(false); // last suffix wins
  });

  // A name with no suffix has no extension, and that is BOTH a bare `evtx` and a stemless `.evtx`.
  // Reading either as ".evtx" is the mismatch #673's first cut shipped: the Import dialog did read
  // them that way, offered Hayabusa, and the server then answered 400 on the upload it had invited.
  it("treats a suffix-less name as having no extension, both shapes", () => {
    expect(uploadExtensionOf("evtx")).toBe("");
    expect(uploadExtensionOf(".evtx")).toBe("");
    expect(uploadExtensionAccepted([".evtx"], "evtx")).toBe(false);
    expect(uploadExtensionAccepted([".evtx"], ".evtx")).toBe(false);
  });

  // extname is what analysis/dropScan.ts already reads the drop folder with, so the upload route and
  // the drop route cannot disagree about what a file is.
  it("reads an extension exactly as node:path extname does", () => {
    for (const name of ["evtx", ".evtx", "Security.evtx", "a.", "x.tar.gz", "a3f9c2e1"]) {
      expect(uploadExtensionOf(name)).toBe(extname(name).toLowerCase());
    }
  });

  // YARA declares no extensions ("scans files/dirs on demand"), and so may a custom tool. An empty
  // list is "claims nothing in particular", not "claims nothing" — gating on it would make those
  // tools unreachable through the upload route entirely.
  it("accepts anything when the tool declares no extensions", () => {
    expect(TOOL_DEFS.yara.extensions).toEqual([]);
    expect(uploadExtensionAccepted([], "a3f9c2e1")).toBe(true);
    expect(uploadExtensionAccepted([], "notes.txt")).toBe(true);
  });
});
