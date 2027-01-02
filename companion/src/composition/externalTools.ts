/**
 * External forensic tools (#211) and the SO-CRATES analysis hand-off. Lifted out of createApp by #416.
 *
 * Two transports, one ingest chain. A SPAWN tool (Hayabusa, the Velociraptor CLI, Suricata, YARA)
 * runs a local binary against a file on disk and its output goes straight through `ingestStreamed`.
 * An HTTP tool (SO-CRATES) is handed the bytes and answers LATER, so the call returns immediately
 * and a poller lands the verdicts. Callers that need to know which happened get a boolean back —
 * a sweep must log SUBMITTED rather than claim an import that has not happened yet.
 *
 * CONFIG IS READ LIVE, never captured. `liveToolConfigs()` re-reads DFIR_TOOL_* from env on every
 * call so POST /tools/reconnect applies a just-saved binary path without the #1-gotcha restart; the
 * runner itself is stateless. Custom tools are merged in from the in-memory store, which is why
 * that store is mirrored here (`reloadCustomTools`) rather than read async at each use.
 *
 * THE toolRunner GATE IS NARROW ON PURPOSE. It is the PROCESS SPAWNER, so only spawn-transport
 * tools need it. Gating HTTP tools on it too would make SO-CRATES unreachable on a machine with no
 * local forensic binaries — which is exactly the machine most likely to want a remote analyzer.
 *
 * ZIP HANDLING LIVES HERE, not in SO-CRATES: its upload handler builds the password list
 * server-side from the filename (an analyst-supplied password cannot reach it), and it extracts
 * through Python's zipfile, which cannot open AES archives at all.
 */
import type { StreamedDoorway } from "../routes/context.js";
import { siemFallbackWarning } from "../routes/importNotes.js";
import { logSiemFallback } from "../routes/importDebugEmit.js";
import { basename, join, resolve } from "node:path";
import { openNoFollow } from "../storage/noFollowRead.js";
import { EXPORT_STAGING_DIRNAME } from "../storage/exportStaging.js";
import { resolveInsideDropDir } from "../storage/dropRelpath.js";
import { FileTooLargeError, grewDuringRead, readHandleBounded } from "../storage/boundedRead.js";
import { createHash, randomUUID } from "node:crypto";
import { SENT_PATH_PREFIX } from "../analysis/custody.js";
import type { Buffer } from "node:buffer";
import type { ArtifactProvenance, CaseStore } from "../storage/caseStore.js";
import type { AppOptions } from "./appOptions.js";
import { dropDirOf } from "./dropFolder.js";
import { assetHostFromDropRelpath } from "../analysis/assetHost.js";
import { kapeFolderHostCandidate } from "../analysis/kapeHost.js";
import {
  loadAllToolConfigs,
  toolForExtension,
  SOCRATES_EXTS,
  type ToolConfig,
} from "../integrations/tools/toolConfig.js";
import {
  runToolAgainstFile,
  resolveContainedPath,
  ToolNoOutputError,
} from "../integrations/tools/runToolImport.js";
import { recordToolRun } from "./toolRunRecord.js";
import type { ToolRunCache } from "../integrations/tools/toolProvenance.js";
import { describeToolRun } from "../integrations/tools/toolProvenance.js";
import { customToolToConfig, type CustomTool } from "../integrations/tools/customToolStore.js";
import { RAW_TOOL_EXTS, dropMaxBytesFromEnv } from "../analysis/dropScan.js";
import { extractZipEntries } from "../analysis/zipExtract.js";
import { md5Buffer, probeAnalysis, uploadBuffer } from "../integrations/socrates/socratesApi.js";
import type { SocratesJob, SocratesJobStore } from "../integrations/socrates/socratesJobStore.js";
import { createSocratesJobRunner } from "./socratesJobRunner.js";
import { createCaseNotifier } from "./caseNotifier.js";
import type { Severity } from "../analysis/stateTypes.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import type {
  DropToolRun,
  ImportHostInput,
  OnEvidenceStored,
  ReusedEvidence,
  StreamedIngestResult,
} from "../routes/context.js";
import { resumeDropCopy, sha256OfText, type DropResumed, type DropRetry } from "./dropRetryCopy.js";

export interface ExternalToolsDeps {
  store: CaseStore;
  options: AppOptions;
  resolveImportKind: (filename: string, text: string, debug?: ImportDebugRecorder) => string;
  ingestStreamed: (
    caseId: string,
    kind: string,
    text: string,
    originalName: string,
    minSeverity?: Severity,
    provenance?: ArtifactProvenance,
    assetHost?: ImportHostInput, // declared (#1496), or with a KAPE folder candidate (#3610)
    modelCall?: undefined,
    debug?: ImportDebugRecorder, // this attempt's import-debug recorder (#1736)
    undoLabel?: string, // set → the ingest pushes the undo checkpoint inside its own section (#3340)
    onEvidenceStored?: OnEvidenceStored, // #3901: a drop auto-run records the output's stored copy
    reuse?: ReusedEvidence, // #3901: a drop retry re-imports that copy instead of storing a new one
    doorway?: StreamedDoorway,
  ) => Promise<StreamedIngestResult>;
  /** Persist a binary original verbatim as evidence (see ImportIngest.persistRawEvidence). */
  persistRawEvidence: (
    caseId: string,
    originalName: string,
    bytes: Buffer,
    provenance?: ArtifactProvenance,
  ) => Promise<{ storedName: string; importedAt: string; seq: number }>;
}

export interface ExternalTools {
  /** Per-case record of asynchronous SO-CRATES analyses (the dashboard polls it). */
  readonly socratesJobStore: SocratesJobStore;
  /** Built-in (env) + custom tool configs, resolved fresh on every call. */
  liveToolConfigs(): Map<string, ToolConfig>;
  /** The in-memory custom-tool mirror the dashboard lists. */
  customTools(): CustomTool[];
  reloadCustomTools(): Promise<void>;
  /** Which CONFIGURED tool handles this file extension, built-ins first. */
  resolveToolForExt(ext: string, configured: Map<string, ToolConfig>): string | null;
  /** Is this extension claimed by a raw type, SO-CRATES, or a defined custom tool. */
  rawExtClaimed(ext: string): boolean;
  /** Run whichever transport this tool uses. Resolves true when the work is ASYNCHRONOUS. */
  runDropToolAndIngest(
    caseId: string,
    toolId: string,
    fullPath: string,
    opts: { name: string; dropRelpath?: string; cache?: ToolRunCache; debug?: ImportDebugRecorder },
  ): Promise<DropToolRun>;
  runToolAndIngest(
    caseId: string,
    toolId: string,
    targetPath: string,
    opts?: {
      undoLabel?: string;
      preserveOriginal?: { bytes: Buffer; originalName: string };
      cache?: ToolRunCache;
      debug?: ImportDebugRecorder; // the caller's attempt recorder, so its failure ring gets the detail (#1736)
    },
  ): Promise<StreamedIngestResult>;
  startSocratesAnalysis(
    caseId: string,
    input: { data: Buffer; filename: string; zipPassword?: string; dropRelpath?: string },
  ): Promise<{ jobIds: string[]; skippedNested: string[]; truncated: boolean }>;
  /** Startup recovery of SO-CRATES jobs a restart left unfinished (#2408). */
  resumeSocratesJobs(): Promise<void>;
  /** The case was reopened: resume its SO-CRATES jobs held while it was closed (#3816). */
  resumeSocratesJobsForCase(caseId: string): Promise<void>;
}

export function createExternalTools(deps: ExternalToolsDeps): ExternalTools {
  const { store, options, resolveImportKind, ingestStreamed, persistRawEvidence } = deps;

  // #2408: the background poller, its per-case ingest chain, and startup recovery live together.
  const socrates = createSocratesJobRunner({
    store,
    ingestStreamed,
    socratesConfig: () => liveToolConfigs().get("socrates") ?? null,
    dispatchNotify: createCaseNotifier(options), // #3008: one message per submission
  });
  const socratesJobs = socrates.jobs;

  // User-defined custom tools (#211) held in memory + refreshed on CRUD (mirrors importerRegistry), so
  // liveToolConfigs stays synchronous.
  let customTools: CustomTool[] = [];
  if (options.customToolStore)
    options.customToolStore
      .load()
      .then((t) => {
        customTools = t;
      })
      .catch(() => {
        /* keep empty */
      });
  async function reloadCustomTools(): Promise<void> {
    if (options.customToolStore) customTools = await options.customToolStore.load();
  }

  const liveToolConfigs = (): Map<string, ToolConfig> => {
    const out = new Map<string, ToolConfig>(
      (options.loadToolConfigs ?? (() => loadAllToolConfigs(process.env)))(),
    );
    for (const t of customTools) out.set(t.id, customToolToConfig(t));
    return out;
  };

  // Resolve which CONFIGURED tool handles a file extension: built-in preference first (via TOOL_DEFS),
  // then a custom tool that claims the extension.
  const resolveToolForExt = (ext: string, configured: Map<string, ToolConfig>): string | null => {
    const builtin = toolForExtension(ext, configured);
    if (builtin) return builtin;
    const e = ext.toLowerCase();
    const custom = customTools.find(
      (t) => configured.has(t.id) && t.extensions.some((x) => x.toLowerCase() === e),
    );
    return custom ? custom.id : null;
  };

  // Every file extension claimed by a built-in raw type, SO-CRATES, OR a defined custom tool (for drop
  // routing). SOCRATES_EXTS is included unconditionally — even when SO-CRATES is not configured — so a
  // dropped .exe is recognized as RAW and surfaces as pending ("configure a tool") instead of falling
  // through to the text path, which would read the binary as UTF-8 and ingest garbage.
  const rawExtClaimed = (ext: string): boolean =>
    RAW_TOOL_EXTS.has(ext.toLowerCase()) ||
    SOCRATES_EXTS.includes(ext.toLowerCase()) ||
    customTools.some((t) => t.extensions.some((x) => x.toLowerCase() === ext.toLowerCase()));

  // Run a raw on-disk file through whichever transport its tool uses, and ingest the result. Spawn
  // tools go through runToolAndIngest (synchronous); HTTP tools hand off to startSocratesAnalysis and
  // return immediately, with the poller landing the verdicts later. Shared by the drop-folder auto-run
  // and the "Run pending" batch so both behave identically.
  // `submitted` is true when the work is ASYNCHRONOUS (handed off, not finished) so the caller can log
  // SUBMITTED rather than claiming an import that has not happened yet; a finished run carries its
  // settled counts for the drop sweep's message (#2982).
  async function runDropToolAndIngest(
    caseId: string,
    toolId: string,
    fullPath: string,
    opts: { name: string; dropRelpath?: string; cache?: ToolRunCache; debug?: ImportDebugRecorder } & {
      retry?: DropRetry; // #3901: a drop retry after a restart (spawn tools only)
    },
  ): Promise<DropToolRun> {
    const { name, dropRelpath, cache, debug, retry } = opts;
    // FIRST, before either transport touches the file: run-pending feeds this relpath from
    // state/drop-status.json, which an imported archive restores verbatim (#919). The schema drops
    // an escaping entry at load and moveDropFile refuses one before the rename — but the READ half
    // had only the schema, so a future writer of that file that bypassed it would have had an
    // arbitrary path opened and uploaded to SO-CRATES with nothing else in the way (#980). The
    // spawn branch's case-dir containment is wider than drop/, so this guard covers both.
    //
    // The guard is bound to the file that is opened, not to a label beside it: the path is
    // re-derived from the case's own drop folder (with the real parent directory checked, so a
    // symlinked subdirectory cannot carry a safe-looking relpath outside), and a caller whose
    // fullPath names something else is a bug, refused rather than trusted.
    let target = fullPath;
    if (dropRelpath !== undefined) {
      const dropDir = dropDirOf(store, caseId);
      if (resolve(fullPath) !== resolve(join(dropDir, dropRelpath))) {
        throw new Error(
          `refused to read a path outside the drop folder (security): "${fullPath}" is not drop/${dropRelpath}`,
        );
      }
      target = await resolveInsideDropDir(dropDir, dropRelpath);
    }
    const cfg = liveToolConfigs().get(toolId);
    if (!cfg) throw new Error(`tool "${toolId}" is not configured`);
    if (cfg.transport === "http") {
      // The sweep dispatches a raw tool input BEFORE its oversize check, because a spawned tool is
      // handed a path and is size-independent. This transport is not: the upload below buffers the
      // whole file, so a 4 GB PCAP was read in full and the cap never ran (#921). run-pending reaches
      // this function from the banner too, so the check lives here rather than at either caller.
      //
      // Size and bytes come from ONE descriptor, opened O_NOFOLLOW like every other drop read: a
      // stat of the path followed by a readFile of the path checks one inode and reads whatever
      // occupies the path afterwards, so a swap in a synced folder defeated the cap.
      const maxBytes = dropMaxBytesFromEnv();
      const handle = await openNoFollow(target);
      let data: Buffer;
      try {
        data = await readHandleBounded(handle, maxBytes);
      } catch (err) {
        // Grown mid-read and still under the cap: not a size refusal, and no limit to raise (#2834).
        if (err instanceof FileTooLargeError && grewDuringRead(err)) {
          throw new Error(
            `"${name}" changed while it was being read — not uploaded to ${cfg.id}; drop it again when it is complete`,
          );
        }
        if (err instanceof FileTooLargeError) {
          throw new Error(
            `"${name}" is too large to upload to ${cfg.id} (${Math.ceil(err.size / 1048576)} MB > ` +
              `${Math.round(maxBytes / 1048576)} MB) — raise DFIR_DROP_MAX_BYTES and restart, or split the capture`,
          );
        }
        throw err;
      } finally {
        await handle.close();
      }
      await startSocratesAnalysis(caseId, { data, filename: name, dropRelpath });
      return { submitted: true };
    }
    // A raw file under drop/asset=<HOST>/ carries the analyst's declared host through the tool run
    // (#1496); derived from the validated relpath, never stored beside it, so "Run pending" agrees.
    const assetHost = dropRelpath !== undefined ? assetHostFromDropRelpath(dropRelpath) : "";
    // No declaration: the raw file's KAPE folder (`<HOST>\C\$Extend\$J`) for its output to match (#3610).
    const kapeFolderHost =
      !assetHost && dropRelpath !== undefined ? kapeFolderHostCandidate(dropRelpath) : "";
    const r = await runToolAndIngest(caseId, toolId, target, {
      cache,
      ...(dropRelpath !== undefined ? { dropRelpath } : {}),
      ...(assetHost ? { assetHost } : {}),
      ...(kapeFolderHost ? { kapeFolderHost } : {}),
      ...(debug ? { debug } : {}),
      ...(retry ? { retry } : {}),
    });
    if (!r.analyzed)
      throw new Error(`${toolId} ran but AI is off — output saved as evidence but not analyzed`);
    const resumed = r.resumed ? { resumed: r.resumed } : {};
    return {
      submitted: false,
      storedName: r.storedName,
      ...(r.counts ? { counts: r.counts } : {}),
      ...resumed,
    };
  }

  // Run a configured external tool against a raw on-disk file (contained in the case dir) and ingest its
  // output through the SAME chain as the Import button (ingestStreamed). Shared by the drop-folder
  // auto-run and the manual POST /cases/:id/tools/:toolId/run route. A custom tool's output kind is
  // "auto" → detected from the output. Throws when not configured / the run fails; the output work dir
  // is server-owned + auto-cleaned inside runToolAgainstFile.
  async function runToolAndIngest(
    caseId: string,
    toolId: string,
    targetPath: string,
    opts: {
      undoLabel?: string;
      preserveOriginal?: { bytes: Buffer; originalName: string };
      cache?: ToolRunCache;
      assetHost?: string; // the analyst-declared host for the tool's output (#1496)
      kapeFolderHost?: string; // the raw file's KAPE folder candidate, when it declares no host (#3610)
      debug?: ImportDebugRecorder; // the caller's attempt recorder (#1736)
      dropRelpath?: string; // the drop path it came from, for the tool-run ledger (#3175)
      retry?: DropRetry; // a drop retry: the output reuses the interrupted attempt's copy when unchanged (#3901)
    } = {},
  ): Promise<StreamedIngestResult & { resumed?: DropResumed }> {
    const cfg = liveToolConfigs().get(toolId);
    if (!cfg) throw new Error(`tool "${toolId}" is not configured`);
    // The toolRunner is the PROCESS SPAWNER. Only spawn-transport tools need it — gating http tools
    // on it would make SO-CRATES unreachable on a machine with no local forensic binaries, which is
    // exactly the machine most likely to want it.
    if (cfg.transport === "http")
      throw new Error(`tool "${toolId}" is an HTTP tool — use startSocratesAnalysis`);
    if (!options.toolRunner) throw new Error("external tools not configured");
    const caseDir = store.caseDir(caseId);
    const contained = resolveContainedPath(caseDir, targetPath);

    // Keep the ORIGINAL, byte for byte, BEFORE the parser runs (#688). The Companion used to keep
    // only the tool's output, so an uploaded .evtx existed just long enough to be parsed and was
    // then deleted — leaving the case holding one tool's opinion of evidence nobody could re-examine
    // or re-parse with a second tool. Preserving first also means a parser that fails still leaves
    // the analyst their evidence. Only the upload path asks for this; the drop folder already keeps
    // the original in _processed/, and a case-relative target is already inside the case.
    let preservedName = "";
    if (opts.preserveOriginal) {
      const kept = await persistRawEvidence(
        caseId,
        opts.preserveOriginal.originalName,
        opts.preserveOriginal.bytes,
        {
          collectedBy: "companion",
          source: `original evidence preserved for ${toolId}`,
          trigger: "raw-evidence",
        },
      );
      preservedName = kept.storedName;
    }

    // What the tool-run ledger needs to offer this file for a rule-update re-scan later (#3175).
    const facts = {
      toolId,
      scannedPath: contained,
      ...(preservedName ? { keptPath: join(store.importsDir(caseId), preservedName) } : {}),
      ...(opts.preserveOriginal
        ? { bytes: opts.preserveOriginal.bytes, originalName: basename(opts.preserveOriginal.originalName) }
        : {}),
      ...(opts.dropRelpath !== undefined ? { dropRelpath: opts.dropRelpath } : {}),
      ...(opts.assetHost ? { assetHost: opts.assetHost } : {}),
    };
    const { outputText, importKind, provenance } = await runToolAgainstFile({
      cfg,
      runner: options.toolRunner,
      targetPath: contained,
      // The run folder (staged input + output) lives OUTSIDE the case folder, where a case writer
      // cannot swap the copy the tool reads or the output that is read back (#1857).
      workDir: join(store.casesRoot, EXPORT_STAGING_DIRNAME),
      scope: { casesRoot: store.casesRoot, caseDir },
      // Team mode: a <target> tool reads a private snapshot; single-user stays zero-copy (#1857).
      teamMode: Boolean(options.teamAuth),
      cache: opts.cache,
    }).catch(async (err: unknown) => {
      // A clean scan is still a scan: the ledger keeps it as a zero-hit baseline (#3175).
      if (err instanceof ToolNoOutputError && err.cleanScan) await recordToolRun(store, caseId, facts);
      throw err;
    });
    const outName = `${basename(contained)}.${toolId}.out`;
    // Custom tools declare no fixed importer — detect the kind from the tool's output.
    const kind = importKind === "auto" ? resolveImportKind(outName, outputText, opts.debug) : importKind;
    if (kind === "unknown")
      throw new Error(`${toolId}: could not detect the tool output's format (not a recognized import)`);
    // A guessed format is said on the answer and in the case log, as for an upload (#1824).
    const warning = opts.debug ? siemFallbackWarning(kind, opts.debug) : {};
    logSiemFallback(caseId, outName, kind, opts.debug);
    // A MANUAL tool run (Import dialog / Run button) passes an undo label, and the ingest then pushes
    // the checkpoint from its own baseline while its import section is held — so another import that
    // commits while this run waits, or writes after it, is never swept into this run's Undo (#3340).
    // The drop auto-run passes no label and stays non-undoable. Never wrap this call in the import
    // lock: the lock is not reentrant and the ingest takes it itself.
    // The stored output's custody record now states HOW it was produced — parser version, argv,
    // rule-set hash, exit code, stderr tail, output hash — rather than a bare "companion" (#688).
    // A drop retry hashes the output: the same output reuses the interrupted attempt's copy, a
    // different one (a nondeterministic tool) is different evidence and is stored anew (#3901).
    const resume = await resumeDropCopy(
      { store, stateStore: options.stateStore },
      caseId,
      outName,
      opts.retry,
      () => sha256OfText(outputText),
    );
    const r = await ingestStreamed(
      caseId,
      kind,
      outputText,
      outName,
      undefined,
      {
        collectedBy: "companion",
        trigger: `tool:${toolId}`,
        source: describeToolRun(provenance) + (preservedName ? ` | original ${preservedName}` : ""),
      },
      opts.kapeFolderHost
        ? { declared: opts.assetHost, kapeFolderHost: opts.kapeFolderHost }
        : opts.assetHost,
      undefined,
      opts.debug,
      opts.undoLabel,
      resume.record,
      resume.reuse,
      opts.dropRelpath === undefined ? "tool" : "drop",
    );
    if (r.analyzed) await recordToolRun(store, caseId, { ...facts, output: r.storedName });
    return { ...r, ...warning, ...(resume.resumed ? { resumed: resume.resumed } : {}) };
  }

  // Submit one file (or every entry of a zip) to SO-CRATES and poll for results in the background.
  async function startSocratesAnalysis(
    caseId: string,
    input: { data: Buffer; filename: string; zipPassword?: string; dropRelpath?: string },
  ): Promise<{ jobIds: string[]; skippedNested: string[]; truncated: boolean }> {
    const cfg = liveToolConfigs().get("socrates");
    if (!cfg?.baseUrl)
      throw new Error("SO-CRATES is not configured — set DFIR_TOOL_SOCRATES_URL in Settings → Tools");
    const baseUrl = cfg.baseUrl;
    const target: ToolConfig & { baseUrl: string } = { ...cfg, baseUrl };

    // Decide what to submit: the file itself, or each entry of an archive.
    let submissions: { data: Buffer; name: string; zipEntry?: string }[];
    let skippedNested: string[] = [];
    let truncated = false;
    if (input.data.subarray(0, 2).toString("latin1") === "PK") {
      const extracted = extractZipEntries(input.data, input.filename, input.zipPassword);
      skippedNested = extracted.skippedNested;
      truncated = extracted.truncated;
      submissions = extracted.entries.map((e) => ({
        data: e.data,
        name: basename(e.path),
        zipEntry: `${input.filename}!${e.path}`,
      }));
      if (submissions.length === 0) throw new Error(`"${input.filename}" contained no analyzable files`);
    } else {
      submissions = [{ data: input.data, name: input.filename }];
    }

    const jobIds: string[] = [];
    // #3008: every entry of this submission shares one id, so the channel gets one message for it.
    const submissionId = randomUUID();
    socrates.openSubmission(caseId, submissionId, input.filename);
    let stopped: { name: string; reason: string } | undefined;
    try {
      for (const sub of submissions) await submitEntry(sub);
    } catch (err) {
      stopped = { name: "entries not submitted", reason: (err as Error).message };
      throw err;
    } finally {
      socrates.sealSubmission(caseId, submissionId, jobIds.length ? stopped : undefined);
    }
    return { jobIds, skippedNested, truncated };

    async function submitEntry(sub: { data: Buffer; name: string; zipEntry?: string }): Promise<void> {
      // Already analyzed? Skip the upload — SO-CRATES keys everything by MD5, so an unchanged file
      // costs one request instead of a re-analysis.
      const localMd5 = md5Buffer(sub.data);
      const probe = await probeAnalysis(baseUrl, localMd5).catch(() => ({ status: "processing" as const }));
      // Poll under the md5 the SERVER reports, not the one we computed. They usually agree, but
      // SO-CRATES keys an archive on the hash of the file it extracts rather than the bytes it was
      // sent — so trusting our own hash would poll a key that never becomes ready.
      const md5 =
        probe.status === "ready"
          ? localMd5
          : (await uploadBuffer(baseUrl, sub.data, sub.name)).md5 || localMd5;

      const job: SocratesJob = {
        jobId: randomUUID(),
        md5,
        sourceName: input.filename,
        zipEntry: sub.zipEntry,
        status: "processing",
        startedAt: new Date().toISOString(),
        dropRelpath: input.dropRelpath,
        submissionId,
      };
      socrates.reserve(job.jobId); // #2408: before the row exists, so recovery cannot claim it
      await socratesJobs.upsert(caseId, job);
      jobIds.push(job.jobId);

      // Uploading evidence leaves a copy on the SO-CRATES host, keyed by MD5 and retained until
      // deleted. That belongs in the case record: ONE `transferred` entry for the bytes actually
      // sent, hashed from those bytes (#3242). They were never stored in the case, so the entry
      // carries a virtual `sent:` path — a label, never opened — that verification skips. It used
      // to record an `exported` entry for every artifact in the case instead. Best-effort — never
      // block the analysis.
      const sentSha256 = createHash("sha256").update(sub.data).digest("hex");
      const sentPath = `${SENT_PATH_PREFIX}socrates/${sub.zipEntry ?? sub.name}@${sentSha256.slice(0, 12)}`;
      await options.custodyStore
        ?.recordTransfer(caseId, {
          artifactPaths: [sentPath],
          knownSha256: { [sentPath]: sentSha256 },
          transferredBy: "companion",
          destination: `SO-CRATES analysis at ${baseUrl} (md5 ${md5})`,
          trigger: "socrates-upload",
        })
        .catch(() => {
          /* custody is best-effort */
        });

      // Fire and forget: the poller updates the job record, which the dashboard polls.
      socrates.launch(caseId, job, target);
    }
  }

  return {
    socratesJobStore: socratesJobs,
    resumeSocratesJobs: socrates.resumeAll,
    resumeSocratesJobsForCase: socrates.resumeForCase,
    liveToolConfigs,
    customTools: () => customTools,
    reloadCustomTools,
    resolveToolForExt,
    rawExtClaimed,
    runDropToolAndIngest,
    runToolAndIngest,
    startSocratesAnalysis,
  };
}
