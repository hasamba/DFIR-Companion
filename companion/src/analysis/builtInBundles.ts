import type { ArtifactBundle } from "./artifactBundleStore.js";

// The shipped bundles (moved out of artifactBundleStore.ts, #3336). Each is for ONE operating system:
// its hunt targets that OS and an offline collector is built for it. Best Practice used to mix
// Windows, Linux and macOS artifacts; it is split three ways, and keeps its id for the Windows one
// because Watson refers to "the Best Practice bundle". The Linux and macOS copies carry the same
// OS-neutral artifacts. Custom.DFIR.* stays on Windows only: its RDP and tunnelling detections read
// Windows evidence even though the name does not say so.
// Editable in place (an edit saves an override; Reset to default restores this). Analysts add their own
// bundles via the dashboard's artifact picker.
export const BUILT_IN_BUNDLES: readonly ArtifactBundle[] = [
  {
    id: "best-practice",
    name: "Best Practice - Windows",
    description: "Quick Wins",
    builtIn: true,
    os: "windows",
    artifacts: [
      "Windows.Detection.Yara.Process",
      "Windows.Detection.Malfind",
      "Windows.Hayabusa.Rules",
      "Windows.EventLogs.Chainsaw",
      "DetectRaptor.Generic.Detection.BrowserExtensions",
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
      "Custom.Windows.System.Powershell.PSReadline.QuickWins",
      "Windows.System.DNSCache",
      "Generic.System.Pstree",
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
    id: "best-practice-linux",
    name: "Best Practice - Linux",
    description: "Quick Wins for Linux hosts",
    builtIn: true,
    os: "linux",
    artifacts: [
      "DetectRaptor.Generic.Detection.BrowserExtensions",
      "DetectRaptor.Linux.Detection.YaraProcessLinux",
      "Linux.Sigma.Triage",
      "Generic.System.Pstree",
      "Linux.Network.NetstatEnriched",
    ],
    defaultWaitMinutes: 10,
    timeoutSeconds: 6000,
  },
  {
    id: "best-practice-macos",
    name: "Best Practice - macOS",
    description: "Quick Wins for macOS hosts",
    builtIn: true,
    os: "macos",
    artifacts: [
      "DetectRaptor.Generic.Detection.BrowserExtensions",
      "DetectRaptor.Macos.Detection.YaraProcessMacos",
      "Generic.System.Pstree",
      "MacOS.Network.Netstat",
    ],
    defaultWaitMinutes: 10,
    timeoutSeconds: 6000,
  },
  {
    id: "best-practice-big-hogs",
    name: "Best Practice - Windows - Big Hogs",
    description:
      "Slow full-disk/file scans split out of Best Practice (YaraFile, YaraWebshell, MFT, THOR ZIP)",
    builtIn: true,
    os: "windows",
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
    os: "windows",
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
    os: "windows",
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
    os: "windows",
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
    os: "linux",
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
  {
    // Linux Threat Hunting with Velociraptor (AGPL-3.0):
    // https://github.com/mmrjb/linux-threat-hunting-with-velociraptor. Nothing is copied into this
    // repository. A run reads the repo's main branch, adds or replaces the server's LTH.* artifacts
    // where they differ, hunts the fourteen main artifacts (each runs its folder's sub-artifacts), and
    // builds the repo's notebooks for that hunt (integrations/velociraptor/lth/). This list is what an
    // unedited run falls back to; an unedited run hunts every main artifact the repo has.
    id: "lth-linux",
    name: "LTH Linux",
    description:
      "Linux Threat Hunting with Velociraptor (github.com/mmrjb/linux-threat-hunting-with-velociraptor): imports or updates the LTH artifacts, hunts the 14 main artifacts, and builds the LTH notebooks for the hunt",
    builtIn: true,
    os: "linux",
    upstream: "lth-linux",
    superTimelineOnly: true, // mostly inventory rows (processes, users, packages): the notebooks are the analysis
    artifacts: [
      "LTH.SystemBaseline",
      "LTH.UsersPrivileges",
      "LTH.AuthSSH",
      "LTH.ProcessServices",
      "LTH.NetworkConnections",
      "LTH.Persistence",
      "LTH.FileTimeline",
      "LTH.LogSecurityEvents",
      "LTH.PrivEsc",
      "LTH.RootkitKernel",
      "LTH.MalwareTools",
      "LTH.ContainerCloud",
      "LTH.DataExfil",
      "LTH.ConfigSecrets",
    ],
    defaultWaitMinutes: 15,
    timeoutSeconds: 3600, // the upstream hunt templates' own per-client timeout
  },
];
