import { readFile, readdir, mkdir, unlink } from "node:fs/promises";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { atomicWrite } from "../storage/atomicWrite.js";
import { storeFilePath } from "../storage/safeStoreId.js";
import { containedWhereOrThrow } from "./vqlInput.js";

// A "triage bundle" (a.k.a. blueprint / triage pack) is a named, reusable selection of Velociraptor
// CLIENT artifacts. The analyst picks one, runs it as a hunt, and the collected results auto-import +
// synthesize. Bundles are GLOBAL (shared across cases, like case templates), not per-case: built-ins
// ship with the app and custom ones are saved as JSON in a global bundles dir. Mirrors TemplateStore.

export interface ArtifactBundle {
  id: string;
  name: string; // e.g. "Fast Triage"
  description: string;
  builtIn: boolean;
  artifacts: string[]; // Velociraptor CLIENT artifact names
  defaultWaitMinutes?: number; // optional per-bundle default collect delay
  timeoutSeconds?: number; // optional per-collection timeout override (Velociraptor default 600s) — some artifacts run longer
  expirySeconds?: number; // optional per-bundle hunt expiry (relative, seconds); unset → the one-hour default
  // Per-artifact parameter overrides passed to the hunt's `spec`, so a heavy artifact emits less at the
  // source (e.g. {"Windows.Hayabusa.Rules": {"RuleLevel": "Critical, High, and Medium"}} narrows Hayabusa).
  // Only the params you set are sent; everything else uses the artifact's own defaults.
  params?: Record<string, Record<string, string>>;
  // Per-artifact VQL WHERE filter applied to that artifact's hunt_results BEFORE the row cap, so noisy
  // rows are dropped at the source (e.g. {"DetectRaptor.Generic.Detection.YaraFile": "NOT OSPath =~ 'pagefile'"}).
  // Analyst-authored VQL boolean expression (no "WHERE" keyword).
  filters?: Record<string, string>;
  // Analyst corrections for the run-time TIME SCOPE: which parameter NAME of each artifact takes the
  // lower and upper bound, when auto-detection from the server got it wrong (e.g.
  // {"Windows.EventLogs.Evtx": {"start": "EarliestTime", "end": "LatestTime"}}). Unlike `params` above,
  // this holds only NAMES, never values — the window itself is chosen per run, never stored here.
  timeScopeParamNames?: Record<string, { start?: string; end?: string }>;
  customized?: boolean; // a built-in that has a saved override on disk (so the UI can offer "reset to default"); derived, not persisted
  // When true, this bundle's collected results go to the SUPER-TIMELINE ONLY (never the forensic
  // timeline) — for raw host-triage artifacts (MFT/USN/Prefetch) that would otherwise flood the
  // forensic timeline + IOC list. The analyst promotes individual events up when they matter.
  superTimelineOnly?: boolean;
}

// Per-artifact VQL WHERE filters: keep string values, strip newlines/trailing ';', cap length, and
// refuse one that is not a single contained boolean expression — the Velociraptor client inlines it
// as `WHERE (${filter})`, so a filter able to close that parenthesis or carry a `;` would smuggle a
// second statement into the read (#843). Refused at save time so the analyst sees which filter,
// rather than at hunt-read time where the whole bundle would fail.
// Null-prototype accumulator: the keys are untrusted artifact names, and on a plain `{}` an
// `out["__proto__"] = …` assignment goes through the inherited Object.prototype setter instead of
// creating an own property — silently dropping the entry. Same reason in the two loops below.
function sanitizeBundleFilters(raw: unknown): Record<string, string> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Record<string, string> = Object.create(null);
  for (const [artifact, where] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof where !== "string") continue;
    const w = containedWhereOrThrow(where, `invalid WHERE filter for ${artifact}`);
    if (w) out[artifact] = w;
  }
  return Object.keys(out).length ? out : undefined;
}

// Keep only object-of-string-ish params; drop nested objects/null. Returns undefined when empty.
function sanitizeBundleParams(raw: unknown): Record<string, Record<string, string>> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Record<string, Record<string, string>> = Object.create(null);
  for (const [artifact, params] of Object.entries(raw as Record<string, unknown>)) {
    if (!params || typeof params !== "object") continue;
    const inner: Record<string, string> = Object.create(null);
    for (const [k, v] of Object.entries(params as Record<string, unknown>)) {
      if (v == null || typeof v === "object") continue;
      inner[String(k)] = String(v);
    }
    if (Object.keys(inner).length) out[artifact] = inner;
  }
  return Object.keys(out).length ? out : undefined;
}

// Per-artifact time-scope parameter NAMES (not values — see the doc comment on the field). Keeps only
// string start/end names; an entry with neither is dropped. Returns undefined when empty, so a bundle
// without corrections stays clean on disk. Null-prototype accumulator for the same reason as above
// (`entry` needs none — its keys are the fixed literals start/end, not untrusted input).
function sanitizeTimeScopeParamNames(
  raw: unknown,
): Record<string, { start?: string; end?: string }> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Record<string, { start?: string; end?: string }> = Object.create(null);
  for (const [artifact, pair] of Object.entries(raw as Record<string, unknown>)) {
    if (!pair || typeof pair !== "object") continue;
    const p = pair as { start?: unknown; end?: unknown };
    const entry: { start?: string; end?: string } = {};
    if (typeof p.start === "string" && p.start.trim()) entry.start = p.start.trim().slice(0, 100);
    if (typeof p.end === "string" && p.end.trim()) entry.end = p.end.trim().slice(0, 100);
    if (entry.start || entry.end) out[artifact] = entry;
  }
  return Object.keys(out).length ? out : undefined;
}

// The single shipped default. A cross-platform "quick wins" detection sweep (DetectRaptor + Velociraptor
// detection/triage artifacts, plus collectors like ThorZIP / Hayabusa whose JSON upload is ingested).
// Editable in place (an edit saves an override; Reset to default restores this). Analysts add their own
// bundles via the dashboard's artifact picker.
export const BUILT_IN_BUNDLES: readonly ArtifactBundle[] = [
  {
    id: "best-practice",
    name: "Best Practice",
    description: "Quick Wins",
    builtIn: true,
    artifacts: [
      "Windows.Detection.Yara.Process",
      "Windows.Detection.Malfind",
      "Windows.Hayabusa.Rules",
      "Windows.EventLogs.Chainsaw",
      "DetectRaptor.Generic.Detection.BrowserExtensions",
      "DetectRaptor.Linux.Detection.YaraProcessLinux",
      "DetectRaptor.Macos.Detection.YaraProcessMacos",
      "DetectRaptor.Windows.Detection.Amcache",
      "DetectRaptor.Windows.Detection.Applications",
      "DetectRaptor.Windows.Detection.BinaryRename",
      "DetectRaptor.Windows.Detection.Bootloaders",
      "DetectRaptor.Windows.Detection.Evtx",
      "DetectRaptor.Windows.Detection.HijackLibsEnv",
      "DetectRaptor.Windows.Detection.HijackLibsMFT",
      "DetectRaptor.Windows.Detection.LolDrivers",
      "DetectRaptor.Windows.Detection.LolDriversMalicious",
      "DetectRaptor.Windows.Detection.LolDriversVulnerable",
      "DetectRaptor.Windows.Detection.LolRMM",
      "DetectRaptor.Windows.Detection.NamedPipes",
      "DetectRaptor.Windows.Detection.Powershell.ISEAutoSave",
      "DetectRaptor.Windows.Detection.Powershell.PSReadline",
      "DetectRaptor.Windows.Detection.Webhistory",
      "DetectRaptor.Windows.Detection.Yara.LolDrivers",
      "DetectRaptor.Windows.Detection.ZoneIdentifier",
      "DetectRaptor.Windows.Detection.YaraProcessWin",
      "DetectRaptor.Windows.Registry.NetworkProvider",
      "Windows.Mounted.Mass.Storage",
      "Windows.Analysis.EvidenceOfDownload",
      "Windows.Sys.StartupItems",
      "Windows.Sysinternals.Autoruns.Filtered",
      "Windows.System.TaskScheduler",
      "Windows.Persistence.PermanentWMIEvents",
      "Windows.Forensics.PersistenceSniper",
      "Windows.Analysis.SuspiciousWMIConsumers",
      "Linux.Sigma.Triage",
      "Custom.Windows.System.Powershell.PSReadline.QuickWins",
      "Windows.System.DNSCache",
      "Generic.System.Pstree",
      "Linux.Network.NetstatEnriched",
      "MacOS.Network.Netstat",
      "Windows.Network.NetstatEnriched",
      "Windows.System.UntrustedBinaries",
      "Windows.Attack.UnexpectedImagePath",
      "Custom.DFIR.RDPLateralMovementDetection",
      "Custom.DFIR.TunnelingTools",
    ],
    defaultWaitMinutes: 10,
    timeoutSeconds: 6000, // the sweep includes slow artifacts (THOR/Hayabusa) — well past the 600s default
    // Hayabusa emits 10k+ rows at its defaults; constrain it at the source (Critical/High/Medium rules,
    // Stable+Experimental status) so the import stays signal-rich. Tune via Advanced → parameters.
    params: {
      "Windows.Hayabusa.Rules": {
        RuleLevel: "Critical, High, and Medium",
        RuleStatus: "Stable and Experimental",
      },
    },
    // Drop known-noisy rows at the source: an in-development Evtx rule.
    // (The Evtx column name is inferred — adjust in the editor if your results use a different one.)
    filters: {
      "DetectRaptor.Windows.Detection.Evtx": "NOT Detection =~ 'Powershell large Base64 blob'",
    },
  },
  {
    id: "best-practice-big-hogs",
    name: "Best Practice - Big Hogs",
    description:
      "Slow full-disk/file scans split out of Best Practice (YaraFile, YaraWebshell, MFT, THOR ZIP)",
    builtIn: true,
    artifacts: [
      "DetectRaptor.Generic.Detection.YaraFile",
      "DetectRaptor.Generic.Detection.YaraWebshell",
      "DetectRaptor.Windows.Detection.MFT",
      "Generic.Scanner.ThorZIP",
    ],
    defaultWaitMinutes: 60, // these scan the whole disk — the 10-min Best Practice default collects too early
    timeoutSeconds: 7200, // longer than the other bundles' 6000s — these four walk the whole disk
    // YaraFile defaults to `**/*` — every file on the disk, read end to end through the full
    // Yara-Forge set. Measured on one host: 53% of all hit rows came from C:\pagefile.sys alone, and
    // the Windows + Program Files trees produced ~98% noise for zero true positives.
    //
    // This glob keeps the whole disk EXCEPT C:\Windows and C:\Program Files*, then adds back the
    // subtrees attackers actually use. Velociraptor's glob cannot negate a NAME (no `!(Windows)`) —
    // only a character class (`[!W]`) — so "not Windows" is spelled out as prefix divergence: one
    // branch per position where a folder name can differ. `W[!i]*` keeps C:\worker, `Windows?*`
    // keeps C:\Windows.old, `Program[! ]*` keeps C:\ProgramData, and only the exact names fall
    // through. Root-level FILES need a directory component to match, so pagefile.sys drops out free.
    //
    // Keep the branches in sync with the trailing add-backs: Windows/{Temp,Tasks,debug,Panther},
    // System32/{Tasks,spool,wbem,drivers} (DLL sideload + BYOVD targets) and a depth-limited
    // `Program Files/*/*` (an RMM or archiver planted in an app's own folder) — without recursing
    // into WinSxS or Edge, where a single msedge.dll is 326 MB.
    params: {
      "DetectRaptor.Generic.Detection.YaraFile": {
        PathGlob:
          "C:/{[!WP]*/**,W[!i]*/**,Wi[!n]*/**,Win[!d]*/**,Wind[!o]*/**,Windo[!w]*/**,Window[!s]*/**,Windows?*/**,P[!r]*/**,Pr[!o]*/**,Pro[!g]*/**,Prog[!r]*/**,Progr[!a]*/**,Progra[!m]*/**,Program[! ]*/**,Windows/Temp/**,Windows/Tasks/**,Windows/System32/Tasks/**,Windows/System32/spool/**,Windows/System32/wbem/**,Windows/System32/drivers/**,Windows/debug/**,Windows/Panther/**,Program?Files/*/*,Program?Files?(x86)/*/*}",
      },
    },
    // Drop known-noisy rows at the source: YaraFile pagefile hits. (Redundant with the glob above,
    // which cannot reach root-level files at all — kept as a belt-and-braces default for anyone who
    // widens PathGlob back out in the bundle editor.)
    filters: {
      "DetectRaptor.Generic.Detection.YaraFile": "NOT OSPath =~ 'pagefile'",
    },
  },
  {
    id: "hayabusa-full",
    name: "Hayabusa Full",
    description:
      "All Hayabusa rules from Low severity up, with no Sysmon exclusions. Run it once the attack timeframe is known, and scope the hunt to that timeframe",
    builtIn: true,
    artifacts: ["Windows.Hayabusa.Rules"],
    defaultWaitMinutes: 10,
    timeoutSeconds: 6000, // the full ruleset over every event log runs well past the 600s default
    // The opposite of Best Practice's narrowed Hayabusa. Level stops at Low: Informational rules
    // fire on routine activity and flood a full-log run. Status is set here so a server with
    // different defaults still runs every rule.
    // RuleExclusions REPLACES the artifact's default list, which also drops eight per-event
    // Sysmon/WMI rules (Proc Exec, File Created, DNS Query, …); only the noisy-tagged rules stay out.
    params: {
      "Windows.Hayabusa.Rules": {
        RuleLevel: "Critical, High, Medium, and Low",
        RuleStatus: "All Rules",
        RuleExclusions:
          "RuleTitleRegex,Reason\nnoisy,All rules marked noisy should be disabled by default.\n",
      },
    },
  },
  {
    id: "super-timeline-triage",
    name: "Super-Timeline Triage",
    description: "Raw host artifacts (MFT/USN/registry/execution) for the super-timeline",
    builtIn: true,
    superTimelineOnly: true,
    // A broad host-triage super-timeline sweep (file activity, registry, execution, user interaction,
    // event logs). Names the analyst can verify/trim against their server via the bundle editor — the
    // run-bundle route drops any artifact the server doesn't have (so a missing one won't fail the hunt).
    artifacts: [
      "Windows.NTFS.MFT",
      "Windows.Registry.UserAssist",
      "Windows.Registry.AppCompatCache",
      "Windows.Forensics.Shellbags",
      "Windows.Forensics.Prefetch",
      "Windows.Forensics.Amcache",
      "Windows.Forensics.Lnk",
      "Windows.Applications.Chrome.History",
      "Windows.Forensics.RecycleBin",
      "Windows.System.TaskScheduler",
      "Windows.Forensics.ActivitiesCache",
      "Windows.Forensics.Bam",
      "Windows.Forensics.CertUtil",
      "Windows.Forensics.Clipboard",
      "Windows.Forensics.JumpLists",
      "Windows.Forensics.NotepadParser",
      "Windows.Forensics.RecentApps",
      "Windows.Forensics.RecentFileCache",
      "Windows.Forensics.SAM",
      "Windows.Forensics.SRUM",
      "Windows.Forensics.Timeline",
      "Windows.Forensics.UserAccessLogs",
      "Windows.Forensics.Usn",
      "Windows.Timeline.Prefetch.Improved",
      "Windows.Office.MRU",
      "Windows.Registry.RDP",
      "Windows.Registry.ScheduledTasks",
      "Windows.Registry.Sysinternals.Eulacheck",
      "Windows.Registry.RecentDocs",
      "Windows.Registry.TaskCache.HiddenTasks",
      "Windows.Sys.AllUsers",
      "Windows.Sys.Programs",
      "Windows.Sys.Users",
      "Windows.Timeline.Registry.RunMRU",
      "Windows.Registry.Hunter",
      "Windows.EventLogs.Evtx",
      "Windows.EventLogs.ScheduledTasks",
      "Custom.Windows.EventLogs.Network.Share.Access",
      "Windows.System.AppCompatPCAExtend",
      "Generic.Forensic.SQLiteHunter",
    ],
    defaultWaitMinutes: 10,
    timeoutSeconds: 6000, // a broad forensic sweep (MFT/SRUM/SQLiteHunter) runs well past the 600s default
  },
  {
    // #2670: the starter sweep for a proactive THREAT HUNT. Every artifact here is one the other
    // built-ins already run, so nothing is invented; each row keeps its honest label (ShimCache and
    // Amcache = present, Prefetch and UserAssist = ran). NOT super-timeline-only: hunt grading reads
    // the import's own rows at the seam, before the gate moves the Info rows to the super-timeline.
    id: "threat-hunt-starter",
    name: "Threat Hunt Starter",
    description:
      "Proactive hunt: installed software, execution and presence evidence, downloads, autoruns / services / tasks, RMM tools, signature check",
    builtIn: true,
    artifacts: [
      "Windows.Sys.Programs",
      "Windows.Forensics.Amcache",
      "Windows.Forensics.Prefetch",
      "Windows.Registry.UserAssist",
      "Windows.Registry.AppCompatCache",
      "Windows.Forensics.Bam",
      "Windows.Analysis.EvidenceOfDownload",
      "DetectRaptor.Windows.Detection.ZoneIdentifier",
      "Windows.Sys.StartupItems",
      "Windows.Sysinternals.Autoruns",
      "Windows.System.TaskScheduler",
      "DetectRaptor.Windows.Detection.LolRMM",
      "Windows.System.UntrustedBinaries",
    ],
    defaultWaitMinutes: 15,
    timeoutSeconds: 3600,
  },
  {
    id: "linux-triage",
    name: "Linux Triage",
    description: "Linux host triage: users, persistence, network, packages, and detection artifacts",
    builtIn: true,
    artifacts: [
      "Generic.System.HostsFile",
      "Linux.Applications.Chrome.Extensions",
      "Linux.Applications.Docker.Info",
      "Linux.Carving.SSHLogs",
      "Linux.Collection.Autoruns",
      "Linux.Collection.BrowserExtensions",
      "Linux.Collection.BrowserHistory",
      "Linux.Collection.CatScale",
      "Linux.Collection.DBConfig",
      "Linux.Collection.History",
      "Linux.Collection.NetworkConfig",
      "Linux.Collection.SysConfig",
      "Linux.Collection.SysLogs",
      "Linux.Collection.UserConfig",
      "Linux.Debian.AptSources",
      "Linux.Detection.AnomalousFiles",
      "Linux.Detection.BruteForce",
      "Linux.Detection.IncorrectPermissions",
      "Linux.Detection.SSHKeyFileCmd",
      "Linux.Detection.Yara.Process",
      "Linux.Forensics.EnvironmentVariables",
      "Linux.Forensics.ImmutableFiles",
      "Linux.Forensics.Journal",
      "Linux.Forensics.ProcFD",
      "Linux.Forensics.RecentlyUsed",
      "Linux.Forensics.Targets",
      "Linux.LogAnalysis.ChopChopGo",
      "Linux.Mounts",
      "Linux.Network.Nethogs",
      "Linux.Network.Netstat",
      "Linux.Network.NetstatEnriched",
      "Linux.Proc.Arp",
      "Linux.Sigma.Triage",
      "Linux.Ssh.AuthorizedKeys",
      "Linux.Ssh.KnownHosts",
      "Linux.Ssh.PrivateKeys",
      "Linux.Sys.BashHistory",
      "Linux.Sys.BashShell",
      "Linux.Sys.Crontab",
      "Linux.Sys.Getcap",
      "Linux.Sys.Groups",
      "Linux.Sys.JournalCtl",
      "Linux.Sys.LastUserLogin",
      "Linux.Sys.Modinfo",
      "Linux.Sys.Pslist",
      "Linux.Sys.SUID",
      "Linux.Sys.Services",
      "Linux.Sys.Users",
      "Linux.Sysinternals.Autoruns",
      "Linux.Syslog.SSHLogin",
      "Linux.System.BashLogout",
      "Linux.Triage.UAC",
      "Linux.Users.RootUsers",
      "DetectRaptor.Generic.Detection.BrowserExtensions",
      "DetectRaptor.Generic.Detection.YaraFile",
      "DetectRaptor.Linux.Detection.YaraProcessLinux",
    ],
    defaultWaitMinutes: 10,
    // CatScale and UAC are broad host-triage collectors that can run well past the 600s default;
    // Yara/filesystem-walking artifacts (Yara.Glob/Process, ImmutableFiles, AnomalousFiles) add to that.
    timeoutSeconds: 6000,
  },
];

export class ArtifactBundleStore {
  constructor(private readonly root: string) {}

  // Validates the id and guarantees containment beneath root (#213).
  private path(id: string): string {
    return storeFilePath(this.root, id);
  }

  // True when an id belongs to a shipped built-in (vs. a purely custom bundle). Built-ins are
  // editable: an edit saves an override file under the same id; deleting it resets to the default.
  isBuiltIn(id: string): boolean {
    return BUILT_IN_BUNDLES.some((b) => b.id === id);
  }

  // Read one saved bundle file (an override for a built-in, or a custom bundle), or null.
  private async readSaved(id: string): Promise<ArtifactBundle | null> {
    try {
      return JSON.parse(await readFile(this.path(id), "utf8")) as ArtifactBundle;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
  }

  // All saved bundle files keyed by id (overrides + custom). Malformed files are skipped.
  private async loadSavedMap(): Promise<Map<string, ArtifactBundle>> {
    const map = new Map<string, ArtifactBundle>();
    let entries: string[];
    try {
      entries = await readdir(this.root);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return map;
      throw err;
    }
    for (const entry of entries) {
      if (!entry.endsWith(".json")) continue;
      try {
        const raw = JSON.parse(await readFile(join(this.root, entry), "utf8")) as ArtifactBundle;
        if (raw && typeof raw.id === "string" && raw.id) map.set(raw.id, raw);
      } catch {
        // skip malformed files
      }
    }
    return map;
  }

  // Built-ins first (a saved override replaces the shipped default, flagged `customized`), then
  // purely custom bundles.
  async list(): Promise<ArtifactBundle[]> {
    const saved = await this.loadSavedMap();
    const out: ArtifactBundle[] = [];
    for (const b of BUILT_IN_BUNDLES) {
      const override = saved.get(b.id);
      out.push(
        override ? { ...override, id: b.id, builtIn: true, customized: true } : { ...b, customized: false },
      );
    }
    for (const [id, b] of saved) {
      if (this.isBuiltIn(id)) continue; // already merged above as an override
      out.push({ ...b, builtIn: false, customized: false });
    }
    return out;
  }

  async get(id: string): Promise<ArtifactBundle | null> {
    const saved = await this.readSaved(id);
    if (this.isBuiltIn(id)) {
      const builtin = BUILT_IN_BUNDLES.find((b) => b.id === id)!;
      return saved ? { ...saved, id, builtIn: true, customized: true } : { ...builtin, customized: false };
    }
    return saved ? { ...saved, builtIn: false, customized: false } : null;
  }

  // Save a bundle. A built-in id writes an OVERRIDE (the built-in becomes editable in place);
  // any other id creates/updates a custom bundle. `customized`/`builtIn` are derived from the id,
  // not trusted from input.
  async save(
    input: Omit<ArtifactBundle, "id" | "builtIn" | "customized"> & { id?: string },
  ): Promise<ArtifactBundle> {
    const id = input.id && String(input.id).trim() ? String(input.id).trim() : randomUUID();
    const builtIn = this.isBuiltIn(id);
    const bundle: ArtifactBundle = {
      id,
      name: String(input.name ?? "").trim(),
      description: String(input.description ?? "").trim(),
      builtIn,
      artifacts: Array.isArray(input.artifacts)
        ? input.artifacts
            .map(String)
            .map((a) => a.trim())
            .filter(Boolean)
        : [],
      defaultWaitMinutes: typeof input.defaultWaitMinutes === "number" ? input.defaultWaitMinutes : undefined,
      // Per-collection timeout (seconds), clamped to the same 60s..24h band the run-time override uses
      // (POST /cases/:id/velociraptor/run-bundle) so a saved default and a run override can't disagree.
      // 0/negative/NaN drop the field rather than persisting a value that would disable or corrupt the timeout.
      timeoutSeconds:
        Number.isFinite(input.timeoutSeconds) && (input.timeoutSeconds as number) > 0
          ? Math.min(86_400, Math.max(60, Math.floor(input.timeoutSeconds as number)))
          : undefined,
      // Relative hunt expiry (seconds); the API layer clamps/defaults, so here we just persist a positive int.
      expirySeconds:
        typeof input.expirySeconds === "number" && input.expirySeconds > 0
          ? Math.floor(input.expirySeconds)
          : undefined,
      params: sanitizeBundleParams(input.params),
      filters: sanitizeBundleFilters(input.filters),
      timeScopeParamNames: sanitizeTimeScopeParamNames(input.timeScopeParamNames),
      // Carry the super-timeline routing flag through an edit/override; only `true` persists (a missing
      // field stays undefined, not `false` noise) — mirrors the other optionals above.
      superTimelineOnly: input.superTimelineOnly === true ? true : undefined,
    };
    await mkdir(this.root, { recursive: true });
    await atomicWrite(this.path(id), JSON.stringify(bundle, null, 2));
    return { ...bundle, customized: builtIn };
  }

  // Remove the saved file: a custom bundle is deleted; a built-in's override is reset to the shipped
  // default. Returns true when a file was removed, false when there was nothing on disk (ENOENT).
  async delete(id: string): Promise<boolean> {
    try {
      await unlink(this.path(id));
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw err;
    }
  }
}
