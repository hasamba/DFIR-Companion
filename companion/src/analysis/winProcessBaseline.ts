// What a normal Windows host looks like — the baseline the SIEM/Sysmon grader measures against.
//
// Everything here answers "is this ordinary?", which is a different question from "is this attacker
// tradecraft?" (STRONG_CMD / SUSP_CMD / tradecraftRules.ts, which stay beside the grader). Keeping
// the two apart matters because they fail in opposite directions: a gap in the tradecraft lists
// costs a detection, a gap HERE costs signal-to-noise across every event the importer emits.

// LOLBins — the binaries attackers reach for because they are already on the box. Appearing as
// the image (Sysmon 1 / 4688) bumps a process-create, EXCEPT for the everyday ones listed in
// NOISY_LOLBINS below, which need a command-line or path signal to go with the name.
export const LOLBINS = new Set([
  "powershell.exe",
  "pwsh.exe",
  "cmd.exe",
  "wscript.exe",
  "cscript.exe",
  "mshta.exe",
  "rundll32.exe",
  "regsvr32.exe",
  "wmic.exe",
  "certutil.exe",
  "bitsadmin.exe",
  "msiexec.exe",
  "installutil.exe",
  "regasm.exe",
  "regsvcs.exe",
  "msbuild.exe",
  "cmstp.exe",
  "schtasks.exe",
  "at.exe",
  "sc.exe",
  "net.exe",
  "net1.exe",
  "psexec.exe",
  "psexesvc.exe",
  "vssadmin.exe",
  "bcdedit.exe",
  "wevtutil.exe",
  "reg.exe",
  "curl.exe",
  "ftp.exe",
  "hh.exe",
  "odbcconf.exe",
]);
// The LOLBins above that are ALSO ordinary. Each of these runs constantly on a stock managed
// endpoint — every installer shells out to cmd.exe, every logon script calls net.exe, Intune/SCCM
// live in powershell.exe, the shell itself is a rundll32.exe caller — so the image name alone
// carries no information. Grading them Medium on the name put thousands of benign process
// creations above the forensic gate's Low floor, which is how the genuinely rare malicious row
// (an encoded command out of \Temp\) ends up indistinguishable from a printer driver loading.
//
// They are NOT removed from LOLBINS: paired with a command-line or path signal they still grade,
// and they still carry their ATT&CK context. They simply stop being a verdict on their own.
// The rest of LOLBINS keeps the standalone bump, because mshta.exe / certutil.exe / bitsadmin.exe /
// installutil.exe appearing at all on an endpoint IS the anomaly.
export const NOISY_LOLBINS = new Set([
  "cmd.exe",
  "powershell.exe",
  "pwsh.exe",
  "msiexec.exe",
  "rundll32.exe",
  "net.exe",
  "net1.exe",
  "sc.exe",
  "reg.exe",
  "schtasks.exe",
  "wmic.exe",
  "curl.exe",
]);

// Core OS processes that legitimately CreateRemoteThread as routine session/service setup, PLUS
// Windows Defender / Defender-for-Endpoint, which inject monitoring threads into user processes as
// part of behavioral scanning — a benign EID 8 source, not injection tradecraft. Also the desktop/
// shell brokers that routinely inject as part of ordinary UI plumbing: Windows Search indexing its
// own protocol host, dllhost.exe (COM Surrogate) loading shell-extension/COM objects, and the UWP
// app-model brokers taskhostw/RuntimeBroker — all fire constantly on a stock, uncompromised desktop
// and otherwise drown real injection signal in noise (see the fairhaven-rdp-takeover benchmark,
// where this exact pairing on unrelated hosts got escalated into a fabricated finding).
export const BENIGN_THREAD_SOURCES = new Set([
  "csrss.exe",
  "wininit.exe",
  "services.exe",
  "smss.exe",
  "svchost.exe",
  "wmiprvse.exe",
  "lsm.exe",
  "winlogon.exe",
  "msmpeng.exe",
  "mpdefendercoreservice.exe",
  "mssense.exe",
  "sensendr.exe",
  "mpcmdrun.exe", // Defender / MDE
  "searchindexer.exe",
  "searchprotocolhost.exe",
  "dllhost.exe",
  "taskhostw.exe",
  "runtimebroker.exe", // shell/UI brokers
]); // Windows-native processes that access LSASS constantly as part of normal operation (#198). A
// Sysmon EID 10 ProcessAccess to lsass.exe from one of these is NOT credential dumping — Defender /
// Defender-for-Endpoint scan it on every boot, and core OS processes open it routinely. Keyed on the
// SourceImage basename; still graded High when the source runs from a SUSPICIOUS path (a masqueraded
// "svchost.exe" in \Temp\ is not benign), and a non-listed accessor (e.g. a renamed dumper) stays High.
export const BENIGN_LSASS_ACCESSORS = new Set([
  "msmpeng.exe",
  "mpdefendercoreservice.exe",
  "mssense.exe",
  "sensendr.exe",
  "mpcmdrun.exe", // Defender / MDE
  "svchost.exe",
  "services.exe",
  "csrss.exe",
  "wininit.exe",
  "lsass.exe",
  "wmiprvse.exe",
  "smss.exe",
  "lsm.exe",
]); // Execution from a user-writable / staging directory is itself a weak masquerade/tradecraft signal
// (#199) — a non-system binary launched from Temp / AppData / Downloads / Public / ProgramData, or
// /tmp,/dev/shm,/var/tmp on *nix. Tested against the IMAGE path (not the whole command) to avoid
// matching a path that merely appears as an argument. ProgramData recurs across the DFIR Report and
// Huntress corpora as ransomware/dropper staging ground (msidxsvc.exe, locker.exe, sc-created
// payloads, renamed PowerShell) — same Medium-bump tier as the other user-writable paths, not High.
// EXCEPTION: `\ProgramData\Microsoft\Windows Defender\` is Defender's own legitimate install path
// (MsMpEng.exe et al. really live there), so it's carved out — otherwise every benign Defender
// EID 8/10 event would trip the masquerade override in BENIGN_THREAD_SOURCES/BENIGN_LSASS_ACCESSORS.
export const SUSP_PATH =
  /\\(?:appdata|temp|downloads)\\|\\users\\public\\|\\programdata\\(?!microsoft\\windows defender\\)|(?:^|[\s"])\/(?:tmp|var\/tmp|dev\/shm)\//i;

// Third-party EDR / AV agents that legitimately read LSASS (Sysmon 10) and inject inspection
// threads (Sysmon 8) — the same behaviours Defender performs, from vendors Defender's own allowlist
// naturally omits. On a CrowdStrike or SentinelOne estate EVERY endpoint produces this telemetry
// continuously, so without them the highest-volume events in the case are graded credential access
// and process injection. Keyed to an install directory each: the name alone is not the evidence.
export const EDR_AGENTS: { name: string; dir: RegExp }[] = [
  { name: "csfalconservice.exe", dir: /\\crowdstrike\\/i },
  { name: "csfalconcontainer.exe", dir: /\\crowdstrike\\/i },
  { name: "csagent.exe", dir: /\\crowdstrike\\/i },
  { name: "sentinelagent.exe", dir: /\\sentinel\s?one\\/i },
  { name: "sentinelstaticengine.exe", dir: /\\sentinel\s?one\\/i },
  { name: "sentinelstaticenginescanner.exe", dir: /\\sentinel\s?one\\/i },
  { name: "sophosedr.exe", dir: /\\sophos\b/i },
  { name: "sophosfilescanner.exe", dir: /\\sophos\b/i },
  { name: "ssphealthcheck.exe", dir: /\\sophos\b/i },
  { name: "taniumclient.exe", dir: /\\tanium\b/i },
  { name: "taniumdetectengine.exe", dir: /\\tanium\b/i },
  { name: "cb.exe", dir: /\\(?:carbonblack|confer)\b/i },
  { name: "repmgr.exe", dir: /\\(?:carbonblack|confer)\b/i },
  { name: "repux.exe", dir: /\\(?:carbonblack|confer)\b/i },
  { name: "cyserver.exe", dir: /\\(?:palo\s?alto|cortex|traps)\b/i },
  { name: "cytray.exe", dir: /\\(?:palo\s?alto|cortex|traps)\b/i },
  { name: "mfeesp.exe", dir: /\\(?:mcafee|trellix)\b/i },
  { name: "mfemactl.exe", dir: /\\(?:mcafee|trellix)\b/i },
  { name: "masvc.exe", dir: /\\(?:mcafee|trellix)\b/i },
  { name: "elastic-agent.exe", dir: /\\elastic\b/i },
  { name: "elastic-endpoint.exe", dir: /\\elastic\b/i },
  { name: "qualysagent.exe", dir: /\\qualys\b/i },
  { name: "rtvscan.exe", dir: /\\symantec\b/i },
  { name: "ccsvchst.exe", dir: /\\symantec\b/i },
  { name: "wdatpagent.exe", dir: /\\windows defender advanced threat protection\\/i },
];

// Where a trusted Windows binary actually lives. The benign sets above are keyed on the image
// BASENAME, and a basename is the one thing an attacker controls for free: dropping a DLL-hijack
// payload named svchost.exe into a directory SUSP_PATH does not cover (C:\Windows\, a subdirectory
// of an installed product) inherited the full benign downgrade. Checking that the path is a system
// path turns that denylist into an allowlist — the name must match AND the binary must live where
// that name belongs.
// ROOT-ANCHORED (#932 item 9): a drive letter, a `\\?\C:` prefix, a `\Device\HarddiskVolumeN` or
// `\SystemRoot` prefix, then the protected directory at the top of the volume. A substring match
// let `C:\Staging\Windows\System32\svchost.exe` borrow the system path's trust.
const SYSTEM_IMAGE_PATH =
  /^(?:(?:[a-z]:|\\\\\?\\[a-z]:|\\device\\harddiskvolume\d+)?\\(?:windows\\(?:system32|syswow64|winsxs)|program files(?: \(x86\))?|programdata\\microsoft\\windows defender)\\|\\systemroot\\(?:system32|syswow64)\\)/i;

// True when `image` may be trusted on the strength of its name. A path that is present must be a
// system path; a path that is ABSENT keeps the old name-based trust, because plenty of SIEM
// normalizations forward only the basename and tightening that case would regrade every Defender
// LSASS access on those feeds as credential dumping (#198) — a much worse trade than the
// masquerade this closes.
export function isTrustedSystemImage(image: string): boolean {
  const p = image.trim();
  if (!p || !/[\\/]/.test(p)) return true; // nothing to judge / no path to check
  // Plenty of SIEMs normalize `C:\Windows\System32\svchost.exe` to `C:/Windows/System32/svchost.exe`.
  // Both path regexes are written with backslashes, so on those feeds every benign Defender and
  // core-OS event would have failed the allowlist and been regraded as credential dumping or
  // injection. Fold the separator before either test — that also closes the mirror-image hole,
  // where a masquerade at `C:/Users/Public/` slipped past SUSP_PATH for the very same reason.
  const win = p.replace(/\//g, "\\");
  return !SUSP_PATH.test(win) && SYSTEM_IMAGE_PATH.test(win);
}

// A third-party agent is trusted on name + system path + ITS OWN vendor directory. The vendor
// directory is the part that cannot be borrowed: an attacker can name a file CSFalconService.exe
// and can make a folder called CrowdStrike, but not inside Program Files or System32. Separator
// folded first, for the same SIEM normalizations isTrustedSystemImage folds it for.
function isBenignAgent(image: string): boolean {
  const agent = EDR_AGENTS.find((a) => a.name === baseName(image).toLowerCase());
  if (!agent) return false;
  if (!/[\\/]/.test(image.trim())) return true; // basename-only feed — same trade as above
  return isTrustedSystemImage(image) && agent.dir.test(image.replace(/\//g, "\\"));
}

function baseName(p: string): string {
  return (
    String(p ?? "")
      .split(/[\\/]/)
      .pop() ?? ""
  ).trim();
}

// The core Windows processes live in the Windows directory and nowhere else. A `svchost.exe` under
// Program Files is not the system's svchost (#932 item 9): a core NAME is trusted only from the
// Windows directory; the Defender/MDE names keep the wider system-path trust (they live in
// Program Files and ProgramData). Absent path → the same name-based trust as isTrustedSystemImage.
const CORE_WINDOWS_NAMES = new Set([
  "csrss.exe",
  "wininit.exe",
  "services.exe",
  "smss.exe",
  "svchost.exe",
  "wmiprvse.exe",
  "lsm.exe",
  "winlogon.exe",
  "lsass.exe",
  "searchindexer.exe",
  "searchprotocolhost.exe",
  "dllhost.exe",
  "taskhostw.exe",
  "runtimebroker.exe",
]);
const WINDOWS_DIR_PATH =
  /^(?:(?:[a-z]:|\\\\\?\\[a-z]:|\\device\\harddiskvolume\d+)?\\windows\\(?:system32|syswow64|winsxs)\\|\\systemroot\\(?:system32|syswow64)\\)/i;
function trustedForName(image: string): boolean {
  const name = baseName(image).toLowerCase();
  if (!CORE_WINDOWS_NAMES.has(name)) return isTrustedSystemImage(image);
  const p = image.trim();
  if (!p || !/[\\/]/.test(p)) return true;
  const win = p.replace(/\//g, "\\");
  return !SUSP_PATH.test(win) && WINDOWS_DIR_PATH.test(win);
}

// Cloud guest agents (#2026): the Azure VM agent and its extensions query every process on the box,
// lsass included, as routine health and antimalware telemetry. They do not live under Program Files,
// so the EDR table's system-path anchor cannot hold them; each is anchored instead to its own full
// install path at the volume root — the name, the directory AND the file must all line up. That
// anchor is weaker than Program Files (a root-level directory a standard user could pre-create on a
// host that is not an Azure VM), so these agents are trusted only as lsass ACCESSORS and as .NET
// hosts, never as remote-thread sources, and never for write, thread or duplication rights.
const VOLUME = String.raw`^(?:[a-z]:|\\\\\?\\[a-z]:|\\device\\harddiskvolume\d+)?`;
const AZURE_AGENT_DIR = String.raw`\\windowsazure\\(?:packages|guestagent_[^\\]+)\\`;
export const CLOUD_AGENTS: { name: string; path: RegExp }[] = [
  { name: "waappagent.exe", path: new RegExp(String.raw`${VOLUME}${AZURE_AGENT_DIR}waappagent\.exe$`, "i") },
  {
    name: "windowsazureguestagent.exe",
    path: new RegExp(
      String.raw`${VOLUME}${AZURE_AGENT_DIR}(?:guestagent\\)?windowsazureguestagent\.exe$`,
      "i",
    ),
  },
  {
    name: "windowsazuretelemetryservice.exe",
    path: new RegExp(
      String.raw`${VOLUME}${AZURE_AGENT_DIR}(?:telemetry\\)?windowsazuretelemetryservice\.exe$`,
      "i",
    ),
  },
  {
    name: "antimalwareconfig.exe",
    path: new RegExp(
      String.raw`${VOLUME}\\packages\\plugins\\microsoft\.azure\.security\.iaasantimalware\\[0-9.]+\\antimalwareconfig\.exe$`,
      "i",
    ),
  },
];

/** A cloud guest agent at its own install path (basename-only feeds: the same name trade as above). */
export function isCloudAgent(image: string): boolean {
  const agent = CLOUD_AGENTS.find((a) => a.name === baseName(image).toLowerCase());
  if (!agent) return false;
  const p = image.trim();
  if (!/[\\/]/.test(p)) return true;
  return agent.path.test(p.replace(/\//g, "\\"));
}

// The .NET hosts (#2026). Managed code is JIT-compiled into memory no module backs, so EVERY call
// stack these processes produce carries `UNKNOWN(…)` frames — in them an unbacked frame is the
// runtime, not evidence of injected code. Each is anchored to the path its name belongs at. Explorer
// is deliberately absent: it is not a CLR host, so an unbacked user-mode frame there still means code
// no module backs (its routine kernel-callback frames are filtered by address in readCallTrace).
const CLR_HOSTS: { name: string; path: RegExp }[] = [
  {
    name: "powershell.exe",
    path: new RegExp(
      String.raw`${VOLUME}\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\powershell\.exe$`,
      "i",
    ),
  },
  {
    name: "powershell_ise.exe",
    path: new RegExp(
      String.raw`${VOLUME}\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\powershell_ise\.exe$`,
      "i",
    ),
  },
  {
    name: "pwsh.exe",
    path: new RegExp(String.raw`${VOLUME}\\program files(?: \(x86\))?\\powershell\\[^\\]+\\pwsh\.exe$`, "i"),
  },
  {
    name: "wsmprovhost.exe",
    path: new RegExp(String.raw`${VOLUME}\\windows\\(?:system32|syswow64)\\wsmprovhost\.exe$`, "i"),
  },
];

/** Unbacked call-trace frames from this source are JIT code, not by themselves injection. */
export function isDotNetHost(image: string): boolean {
  const host = CLR_HOSTS.find((h) => h.name === baseName(image).toLowerCase());
  if (!host) return isCloudAgent(image);
  const p = image.trim();
  if (!/[\\/]/.test(p)) return true;
  return host.path.test(p.replace(/\//g, "\\"));
}

/** A Sysmon 10 ProcessAccess to lsass.exe from this source is routine, not credential dumping. */
export function isBenignLsassAccessor(image: string): boolean {
  return BENIGN_LSASS_ACCESSORS.has(baseName(image).toLowerCase())
    ? trustedForName(image)
    : isBenignAgent(image) || isCloudAgent(image);
}

/** A Sysmon 8 CreateRemoteThread from this source is routine, not injection. */
export function isBenignThreadSource(image: string): boolean {
  return BENIGN_THREAD_SOURCES.has(baseName(image).toLowerCase())
    ? trustedForName(image)
    : isBenignAgent(image);
}

// Defender for Endpoint's own collection starts (#4165). Its response process (SenseIR.exe) runs
// PowerShell scripts from its data folder all day, and `-NoProfile` or the ProgramData folder alone
// made each start Medium. The caller drops only that weak command grade; every other grade stays.
// Every part must fit in full: the program, the whole command line, the parent's full path and the
// SYSTEM account. A missing or bare parent name does not fit. `AllSigned` is typed text, not proof
// that a script is signed, and SYSTEM can write to these folders, so the row goes to Low, never Info.
const MDE_DATA = String.raw`[a-z]:\\programdata\\microsoft\\windows defender advanced threat protection`;
const MDE_HOME = String.raw`(?:[a-z]:\\program files\\windows defender advanced threat protection|${MDE_DATA}\\platform\\versions\\[\d.]+-\d+)`;
const MDE_COLLECTION = String.raw`${MDE_DATA}\\datacollection\\[\d.]+-[0-9a-f]{40}`;
const SYSTEM_POWERSHELL = String.raw`[a-z]:\\windows\\system32\\windowspowershell\\v1\.0\\powershell\.exe`;
const GUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}";
const whole = (source: string): RegExp => new RegExp(`^${source}$`, "i");
const SCRIPT_START = whole(
  String.raw`(?:powershell\.exe|${SYSTEM_POWERSHELL}) -ExecutionPolicy AllSigned -NoProfile -NonInteractive -Command "& \{if \(\$ExecutionContext\.SessionState\.LanguageMode -eq 'FullLanguage'\) \{\$OutputEncoding = \[Console\]::OutputEncoding =\[System\.Text\.Encoding\]::UTF8\}else \{chcp 65001\}; & {1,2}'${MDE_COLLECTION}\\${GUID}\.ps1' \}"`,
);

export interface ProcessStart {
  image: string;
  commandLine: string;
  parentImage: string;
  parentCommandLine: string;
  /** The SID of the account the new process runs as. */
  accountSid: string;
}

const DEFENDER_STARTS: readonly { image: RegExp; command: RegExp; parent: RegExp; parentCommand?: RegExp }[] =
  [
    {
      image: whole(SYSTEM_POWERSHELL),
      command: SCRIPT_START,
      parent: whole(String.raw`${MDE_HOME}\\senseir\.exe`),
    },
    {
      image: whole(String.raw`${MDE_HOME}\\senseir\.exe`),
      command: whole(String.raw`"(?:${MDE_HOME}\\)?senseir\.exe" "OfflineSenseIR" "\d+" "[a-z0-9+/]+={0,2}"`),
      parent: whole(String.raw`${MDE_HOME}\\mssense\.exe`),
    },
    {
      // Any PowerShell can start a program from this folder, so the parent must be the script start itself.
      image: whole(String.raw`${MDE_COLLECTION}\\openhandlecollector\.exe`),
      command: whole(String.raw`"openhandlecollector\.exe"`),
      parent: whole(SYSTEM_POWERSHELL),
      parentCommand: SCRIPT_START,
    },
  ];

const SYSTEM_SID = "S-1-5-18";

export function isDefenderCollectionStart(p: ProcessStart): boolean {
  if (p.accountSid.trim().toUpperCase() !== SYSTEM_SID) return false;
  return DEFENDER_STARTS.some(
    (s) =>
      s.image.test(p.image.trim()) &&
      s.command.test(p.commandLine.trim()) &&
      s.parent.test(p.parentImage.trim()) &&
      (!s.parentCommand || s.parentCommand.test(p.parentCommandLine.trim())),
  );
}

/** The same question of a Sysmon 1 / Security 4688 record. A 4688 that names another target account is refused. */
export function isDefenderCollectionRecord(field: (name: string) => string): boolean {
  const target = field("TargetUserSid").trim();
  if (target && target !== "-" && target !== "S-1-0-0" && target !== SYSTEM_SID) return false;
  return isDefenderCollectionStart({
    image: field("Image") || field("NewProcessName"),
    commandLine: field("CommandLine"),
    parentImage: field("ParentImage") || field("ParentProcessName"),
    parentCommandLine: field("ParentCommandLine"),
    accountSid: /^NT AUTHORITY\\SYSTEM$/i.test(field("User").trim()) ? SYSTEM_SID : field("SubjectUserSid"),
  });
}
