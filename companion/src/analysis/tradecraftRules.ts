// Deterministic "attacker tradecraft" grading for Windows process command lines, harvested from a
// corpus of real intrusions (The DFIR Report public reports 2020–2026, and Huntress "Rapid
// Response" reports). This COMPLEMENTS `isSuspiciousCmd` (siemImport, over the STRONG_CMD/SUSP_CMD
// tables below) — which grades the classic credential-dump / log-clear patterns and
// hardcodes a T1003 tag on a strong hit — by covering the OTHER high-confidence behaviours seen
// across dozens of intrusions (Defender/AV tampering, recovery inhibition, reverse-tunnel C2,
// Impacket-style lateral movement, cloud exfil, RMM/C2 tooling) AND carrying the CORRECT ATT&CK
// technique per match, so a Defender-disable is tagged T1562.001 rather than mislabelled credential
// access.
//
// Tiering mirrors this project's signal-to-noise discipline (the benign-LSASS / benign-Defender
// fixes): only behaviour that is almost never benign on a server earns "strong" (→ High); dual-use
// tooling that is suspicious in an incident context is "weak" (→ Medium). PURE host *discovery* /
// enumeration (nltest, AdFind queries, BloodHound, port scanners) is deliberately NOT here — it is
// tag-only in `reconTechniques.ts` so it never manufactures a false High/Medium. The one deliberate
// exception is robocopy/xcopy (see the Collection section below): graded "strong" UNCONDITIONALLY
// even though both are common in routine admin/backup use, because no argument pattern reliably
// separates that from insider bulk-copy staging — the false-positive-marking workflow (backed by
// "mark similar" on process name) is the intended way to suppress an org's routine usage in bulk.
//
// Pure + table-driven + unit-tested; reused by the Windows/Sysmon/EVTX/Chainsaw/Velociraptor path
// (siemImport), the ECAR EDR feed and the memory-forensics importer. No AI.

import { privateKeySignal } from "./privateKeyText.js";
import { secretSpillSignal } from "./secretSpillRules.js";
import { commandCandidates, commandReadings, startedCommands } from "./commandNormalize.js";
import { onePassRegex, type TextMatcher } from "./onePassRegex.js";
import { OneCommandRegExp } from "./oneCommand.js";
import { reconTechniques, webUploadPattern } from "./reconTechniques.js";
import { scriptCommandTechniques } from "./scriptBlockCommands.js";
import { scriptPayloadSignal } from "./scriptPayloadRules.js";

export interface TradecraftRule {
  re: RegExp;
  weight: "strong" | "weak";
  ids: string[];
  /** Matches the NAME of a security setting. In a logged script it needs a write too (#4163). */
  setting?: boolean;
}

// What may stand between a program name and its action word: a space, or the rest of a `Start-Process`
// command up to its argument list (#4213). It stops at a line end, `;`, `|` and `&`, so the action
// belongs to the same command. The option name stays long: `-a` alone would take `wevtutil gl X -a 'cl'`.
const TO_ACTION = String.raw`["']?(?:\s+["']?|[^\n;|&]{0,80}?\s-Arg(?:s|umentList)?\s+@?\(?\s*["'])`;
// Between two action words: a space, or the quotes and comma of an argument list ('delete','backup').
const NEXT_WORD = String.raw`[\s"',]+`;

// Adding a Microsoft Defender exclusion.
const DEFENDER_EXCLUSION_RULES: readonly TradecraftRule[] = [
  {
    re: /\badd-mppreference\b[^\n]*-exclusion(?:path|process|extension)/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
  {
    re: /\bset-mppreference\b[^\n]*-exclusion(?:path|process|extension)/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
];

// Deleting shadow copies.
const SHADOW_COPY_DELETE_RULES: readonly TradecraftRule[] = [
  // `vssadmin delete shadows` — matched here (not only STRONG_CMD's `vssadmin\s+delete`, which misses
  // the `.exe` form `vssadmin.exe delete`) so it grades High with the CORRECT technique (T1490, not the
  // T1003 STRONG_CMD hardcodes). The shadow-copy wipe is the ransomware-imminent tell.
  {
    re: new RegExp(String.raw`\bvssadmin(?:\.exe)?\b[^\n]*\bdelete${NEXT_WORD}shadows`, "i"),
    weight: "strong",
    ids: ["T1490"],
  },
  {
    re: /\bwmic(?:\.exe)?\b[^\n]*shadowcopy\s+delete|win32_shadowcopy[^\n]*(?:remove-wmiobject|remove-ciminstance|delete)/i,
    weight: "strong",
    ids: ["T1490"],
  },
];

// The rules a command a Defender PowerShellCommand record holds is graded by (#4161). That record is
// written for every statement PowerShell runs, so only these two acts are graded there.
export const RECORDED_COMMAND_RULES: readonly TradecraftRule[] = [
  ...DEFENDER_EXCLUSION_RULES,
  ...SHADOW_COPY_DELETE_RULES,
];

// nc -e <shell>, read inside nc's own command (#4283).
const NC_SHELL = /\bnc(?:\.exe)?\b[^\n]*\s-e\b[^\n]*(?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?)/i;

// Worst-first is irrelevant — a command may match several rules; their techniques are unioned and
// the strongest weight wins. Every `re` is anchored on literal tokens. A `program[^\n]*action` pattern is
// slow as written on a line that repeats the program name, so `matchingRules` tests the `onePassRegex`
// form of each rule (#4227). Write a new rule the plain way; only runs outside a group are converted.
export const TRADECRAFT_RULES: TradecraftRule[] = [
  // ───────────── Defense Evasion: impair Microsoft Defender / AV (T1562.001) ─────────────
  // Recurs in nearly every ransomware intrusion in the corpus.
  {
    re: /\bset-mppreference\b[^\n]*-disable(?:realtimemonitoring|behaviormonitoring|scriptscanning|ioavprotection|blockatfirstseen|archivescanning)/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
  {
    re: /\bset-mppreference\b[^\n]*(?:-mapsreporting\s+0|-submitsamplesconsent\s+[2-4]|-severethreatdefaultaction)/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
  ...DEFENDER_EXCLUSION_RULES,
  { re: /\buninstall-windowsfeature\b[^\n]*windows-defender/i, weight: "strong", ids: ["T1562.001"] },
  {
    re: /\b(?:net|net1|sc)(?:\.exe)?\b[^\n]*\b(?:stop|config|delete|disabled)\b[^\n]*\b(?:windefend|wdnissvc|wdfilter|wdboot|sense|securityhealthservice|wscsvc|mpssvc)\b/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
  {
    re: /\bdisableantispyware\b|\bdisableantivirus\b|\bdisablerealtimemonitoring\b|\btamperprotection\b[^\n]*\b0\b/i,
    weight: "strong",
    ids: ["T1562.001"],
    setting: true,
  },
  {
    re: /\bdefender\s*control\b|\bdefendercontrol\b|\bdis_defender\b|\bdefendermalwar/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
  { re: /\bsystemsettingsadminflows(?:\.exe)?\b[^\n]*defender/i, weight: "strong", ids: ["T1562.001"] },
  // Registry-based service disable (Start=4) — a stealthier alternative to `sc stop` that evades a
  // detection keyed only on the stop/config verb (seen disabling the Windows Firewall service
  // `mpssvc` this way). Anchored on the same security-relevant service names as the net/sc rule above.
  {
    re: /\\services\\(?:windefend|wdnissvc|wdfilter|wdboot|sense|securityhealthservice|wscsvc|mpssvc)\b[^\n]*\bstart\b[^\n]*\b(?:0x4|4)\b/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
  // BYOVD: known vulnerable / AV-killer drivers dropped and loaded.
  {
    re: /\b(?:rwdrv|hlpdrv|winring0x?64|aswarpot|truesight|kArtos|gdrv|dbutil_?2_?3|msio64|procexp1?[56]?\d?)\.sys\b/i,
    weight: "strong",
    ids: ["T1562.001"],
  },
  // AV/EDR-killer GUI tools (PowerTool/GMER/IObit Unlocker); ProcessHacker is dual-use → weak.
  { re: /\b(?:powertool64?|gmer(?:64)?|iobit\s*unlocker)\b/i, weight: "strong", ids: ["T1562.001"] },
  { re: /\bprocess\s*hacker\b|\bprocesshacker\b/i, weight: "weak", ids: ["T1562.001"] },

  // ───────────── Defense Evasion: weaken auth / UAC policy via registry ─────────────
  { re: /\brunasppl\b[^\n]*\b0\b/i, weight: "strong", ids: ["T1562.001"], setting: true }, // disable LSA Protection (PPL)
  { re: /\buselogoncredential\b[^\n]*\b1\b/i, weight: "strong", ids: ["T1003.001"], setting: true }, // WDigest plaintext creds
  { re: /\bdisablerestrictedadmin\b[^\n]*\b0\b/i, weight: "strong", ids: ["T1112"], setting: true }, // enable RDP pass-the-hash
  {
    re: /\benablelua\b[^\n]*\b0\b|\bconsentpromptbehavioradmin\b[^\n]*\b0\b/i,
    weight: "strong",
    ids: ["T1548.002"],
    setting: true,
  },
  { re: /ms-settings\\shell\\open\\command/i, weight: "strong", ids: ["T1548.002"] }, // fodhelper/computerdefaults hijack
  { re: /\b(?:fodhelper|computerdefaults|wsreset|slui)\.exe\b/i, weight: "weak", ids: ["T1548.002"] },
  // COM object instantiated for signed-binary-proxy execution / IPC (e.g. InternetExplorer.Application
  // used to bypass proxy restrictions) — dual-use, some legacy VBA/VBScript automation does this too.
  { re: /internetexplorer\.application/i, weight: "weak", ids: ["T1559.001"] },

  // ───────────── Execution / Ingress Tool Transfer ─────────────
  // Silent remote MSI install — fetches and installs a payload in one shot, distinct from bare
  // msiexec LOLBin presence (a local/interactive install).
  {
    re: /\bmsiexec(?:\.exe)?\b[^\n]*\/q(?:uiet|n)?\b[^\n]*\/i\b[^\n]*https?:\/\//i,
    weight: "strong",
    ids: ["T1105", "T1218.007"],
  },
  // Squiblydoo (T1218.010): regsvr32 is told to register a COM scriptlet, and the scriptlet is
  // fetched from a REMOTE source. The signed Microsoft binary does the downloading and the
  // executing, so nothing unsigned touches disk and application allow-listing sees only regsvr32.
  //
  // Three things are required together, and the issue is explicit that the executable name alone is
  // not one of them: regsvr32, the /i: scriptlet switch, and a remote source. Registering an
  // ordinary local DLL is what regsvr32 is FOR, and grading that would flag every installer.
  //
  // A local .sct is deliberately not matched either. It is unusual, but it is not the
  // remote-execution shape this technique names, and this rule is the precise one.
  {
    // BOTH argument orderings, because both are documented and used: the DLL is normally last
    // (`/i:URL scrobj.dll`) but `scrobj.dll /n /i:URL` is equally valid and was being missed. The
    // source may also be quoted. Quantifiers are bounded rather than open `[^\n]*` so a command line
    // repeating the anchor cannot make matching quadratic.
    re: /\bregsvr32(?:\.exe)?\b(?:[^\n]{0,400}\/i:\s*["']?(?:https?:\/\/|\\\\[^\s\\]+\\)[^\n]{0,400}\bscrobj(?:\.dll)?\b|[^\n]{0,400}\bscrobj(?:\.dll)?\b[^\n]{0,400}\/i:\s*["']?(?:https?:\/\/|\\\\[^\s\\]+\\))/i,
    weight: "strong",
    ids: ["T1218.010", "T1105"],
  },
  // curl/wget piping a fetched script directly into a shell interpreter (fetch-and-execute) — rarely
  // benign; a legitimate install script is normally saved to disk and reviewed/run separately.
  {
    re: /\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
    weight: "strong",
    ids: ["T1105", "T1059.004"],
  },

  // ───────────── Credential Access not covered by isSuspiciousCmd ─────────────
  { re: /lsadump::(?:dcsync|sam|lsa|secrets)/i, weight: "strong", ids: ["T1003.006"] },
  { re: /\bdcsync\b|\bsecretsdump(?:\.py|\.exe)?\b/i, weight: "strong", ids: ["T1003.006"] },
  { re: /\blsassy\b/i, weight: "strong", ids: ["T1003.001"] },
  {
    re: /\b(?:nxc|netexec|crackmapexec|cme)\b[^\n]*(?:--ntds|-m\s+lsassy|--sam|--lsa|--dpapi)/i,
    weight: "strong",
    ids: ["T1003"],
  },
  {
    re: /\besentutl(?:\.exe)?\b[^\n]*(?:\/vss|\/y)[^\n]*ntds|\bntdsutil\b[^\n]*\bac\s+i(?:n)?\s+ntds\b/i,
    weight: "strong",
    ids: ["T1003.003"],
  },
  // isSuspiciousCmd covers only `reg save …\SAM`, not `reg.exe save` or a quoted path (#4161).
  {
    re: /\breg(?:\.exe)?\b[^\n]*\bsave\b[^\n]*hk(?:lm|ey_local_machine)\\?(?:sam|security|system)\b/i,
    weight: "strong",
    ids: ["T1003.002"],
  },
  {
    re: /\b(?:lazagne|donpapi|invoke-powerdump|invoke-sessiongopher|credentialsfileview|webbrowserpassview|chromepass|vncpassview|mailpv|netpass|wirelesskeyview|passrecenc|ntdsaudit)\b/i,
    weight: "strong",
    ids: ["T1555"],
  },
  {
    re: /\b(?:rubeus|orpheus)\b|\bget-?userspns(?:\.py)?\b|\binvoke-kerberoast\b/i,
    weight: "strong",
    ids: ["T1558.003"],
  },
  { re: /\bnew-mailboxexportrequest\b/i, weight: "strong", ids: ["T1114.002"] },
  { re: /\bpsql(?:\.exe)?\b[^\n]*from\s+credentials|\bveeam-get-creds/i, weight: "strong", ids: ["T1555"] },
  { re: /\bcmdkey(?:\.exe)?["']?\s+\/list\b/i, weight: "weak", ids: ["T1555"] },
  { re: /\bsetspn(?:\.exe)?["']?\s+-/i, weight: "weak", ids: ["T1558.003"] },
  // NTDS.dit exfiltrated via a legitimate backup tool rather than ntdsutil/esentutl — `wbadmin start
  // backup` targeting the AD database is a stealthier copy mechanism seen used for credential theft.
  {
    re: /\bwbadmin(?:\.exe)?\b[^\n]*\bstart\s+backup\b[^\n]*ntds\.dit/i,
    weight: "strong",
    ids: ["T1003.003"],
  },
  // Manual copy of a browser's credential/cookie store (not a tool-based dumper like ChromePass/
  // WebBrowserPassView above) — xcopy/robocopy/copy targeting the Login Data / Cookies / Web Data files.
  {
    re: /\b(?:copy|xcopy|robocopy)\b[^\n]*\\(?:login data|cookies|web data)\b/i,
    weight: "strong",
    ids: ["T1555.003"],
  },

  // ───────────── Persistence / Account Manipulation ─────────────
  // A service created pointing at a payload dropped in a user-writable staging directory — distinct
  // from `sc create`'s bare LOLBin presence (which only bumps weak via the LOLBINS set below).
  {
    re: /\bsc(?:\.exe)?\b[^\n]*\bcreate\b[^\n]*binpath=[^\n]*\\(?:programdata|public|temp|appdata)\\[^\n]*\.(?:exe|dll|dat|bat)/i,
    weight: "strong",
    ids: ["T1543.003"],
  },
  // Hidden local account (excluded from the logon screen) — near-zero legitimate use.
  { re: /specialaccounts\\userlist/i, weight: "strong", ids: ["T1564.002"] },
  // Adding an account to a privileged AD group — a distinct, high-confidence escalation signal not
  // covered by the bare `/add` (account creation) or `net group ... /domain` (enumeration) rules.
  // Matches the forms Sysmon records: quoted "net", net.exe, net1, and a full-path prefix. A rule that
  // puts its action word right after the program name accepts `.exe` and either quote there (#4203).
  {
    re: /(?<![\w.-])net1?(?:\.exe)?["']?\s+(?:group|localgroup)\b[^\n]*"?(?:domain admins|enterprise admins|schema admins|administrators)"?[^\n]*\/add\b/i,
    weight: "strong",
    ids: ["T1098.007"],
  },
  // Linux: mark a (usually attacker-planted) binary immutable to resist removal/cleanup — admins
  // essentially never do this to an arbitrary file.
  { re: /\bchattr\s+\+i\b/i, weight: "strong", ids: ["T1222.002"] },
  // Bulk Windows Event Log wipe via the .NET EventLogSession API — broader than the literal
  // `wevtutil cl` below / the `Clear-EventLog` cmdlet, and evades detections keyed on those.
  { re: /\beventlogsession\b/i, weight: "strong", ids: ["T1070.001"] },
  // The three programs of #4193 (this one, `wbadmin delete backup` and `fsutil usn deletejournal`
  // below): STRONG_CMD knows them only without `.exe` and stamps T1003. The action word stays next to
  // the program name, or first in its argument list, so a script line that only TALKS about the act
  // does not match.
  {
    re: new RegExp(String.raw`\bwevtutil(?:\.exe)?${TO_ACTION}(?:cl|clear-log)\b`, "i"),
    weight: "strong",
    ids: ["T1070.001"],
  },
  // A QEMU instance launched purely to open a loopback SSH backdoor via port-forwarding — a
  // persistence + tunnel primitive distinct from a plain SSH/plink reverse tunnel.
  { re: /\bqemu-system-\w+(?:\.exe)?\b[^\n]*hostfwd=tcp/i, weight: "strong", ids: ["T1572"] },

  // Taking ownership or rewriting an ACL across a tree. Ransomware does this to reach files its
  // account cannot otherwise write; administrators do it too, which is why it is WEAK on its own and
  // only means something as one of several precursor behaviours (#908 item 3).
  //
  // Anchored on the RECURSIVE forms. A single `takeown /f file` is routine desktop support; `/r` or
  // `icacls ... /t /grant everyone:F` across a directory is the shape that precedes encryption.
  {
    re: /\btakeown(?:\.exe)?\b[^\n]{0,200}\/r\b|\bicacls(?:\.exe)?\b[^\n]{0,200}\/t\b[^\n]{0,200}\/grant[^\n]{0,80}(?::[rf]|everyone|users)/i,
    weight: "weak",
    ids: ["T1222.001"],
  },
  // The POSIX equivalents, for the Linux and ESXi side of the same behaviour.
  {
    re: /\bchown\b[^\n]{0,120}\s-R\b|\bchmod\b[^\n]{0,120}\s-R\b[^\n]{0,60}\b777\b/i,
    weight: "weak",
    ids: ["T1222.002"],
  },
  // ───────────── Impact: inhibit system recovery (T1490) ─────────────
  ...SHADOW_COPY_DELETE_RULES,
  {
    re: new RegExp(
      String.raw`\bbcdedit(?:\.exe)?\b[^\n]*(?:recoveryenabled${NEXT_WORD}no|bootstatuspolicy\s+ignoreallfailures)`,
      "i",
    ),
    weight: "strong",
    ids: ["T1490"],
  },
  {
    re: /\bwbadmin(?:\.exe)?\b[^\n]*delete\s+(?:catalog|systemstatebackup)|\bvssadmin\b[^\n]*resize\s+shadowstorage/i,
    weight: "strong",
    ids: ["T1490"],
  },
  {
    re: new RegExp(String.raw`\bwbadmin(?:\.exe)?${TO_ACTION}delete${NEXT_WORD}backup\b`, "i"),
    weight: "strong",
    ids: ["T1490"],
  },
  // Deleting the NTFS change journal removes the record of which files were touched.
  {
    re: new RegExp(String.raw`\bfsutil(?:\.exe)?${TO_ACTION}usn${NEXT_WORD}deletejournal\b`, "i"),
    weight: "strong",
    ids: ["T1070"],
  },
  { re: /\bget-vm\b[^\n]*stop-vm|\bdisable-computerrestore\b/i, weight: "strong", ids: ["T1490"] },
  // Forced reboot to Safe Mode so EDR/AV is offline during encryption (REvil/Snatch et al.).
  {
    re: /\bbcdedit(?:\.exe)?\b[^\n]*safeboot|\bbootcfg\b[^\n]*safeboot|\s-smode\b/i,
    weight: "strong",
    ids: ["T1490"],
  },

  // ───────────── Impact: file encryption for ransom (T1486) ─────────────
  // An executable invoked with ransomware-style encryption flags. Conservative — keyed on the
  // distinctive double-dash `--enc`/`--encrypt` + `--path` combo (the `msidxsvc.exe --enc --path`
  // pattern) and the Akira/LockBit-style `-p=<path> -n=<percent>` / `-n=<percent> netonly` argument
  // shapes. NOTE: `--enc` (double dash), never the single-dash `-enc` (that is PowerShell's
  // EncodedCommand flag, already covered by SUSP_CMD) — so this does not collide with encoded PS.
  {
    re: /--enc(?:rypt)?\b[^\n]*\s--?path\b|--?path\b[^\n]*\s--enc(?:rypt)?\b|\s-p=\S+\s+-n=\d|\s-n=\d+\s+netonly\b|\s-dellog\b/i,
    weight: "strong",
    ids: ["T1486"],
  },

  // ───────────── Impact: stop backup/DB services before encryption (T1489) — dual-use → weak ──────
  {
    re: /\b(?:net|net1)(?:\.exe)?["']?\s+stop\b[^\n]*\b(?:veeam|sqlserveragent|mssql|msexchange|backupexec|acronis|sophos)/i,
    weight: "weak",
    ids: ["T1489"],
  },
  {
    re: /\btaskkill\b[^\n]*\/im\b[^\n]*\b(?:veeam|sqlservr|sqlagent|sqlwriter|msexchange)/i,
    weight: "weak",
    ids: ["T1489"],
  },

  // ───────────── Lateral Movement / remote exec (T1047 / T1021.002) ─────────────
  { re: /\b(?:wmiexec|smbexec|atexec|dcomexec|psexec)\.py\b/i, weight: "strong", ids: ["T1021.002"] },
  { re: /\\\\127\.0\.0\.1\\admin\$\\__/i, weight: "strong", ids: ["T1047"] }, // Impacket exec output redirect
  { re: /\bwmic(?:\.exe)?\b[^\n]*\/node:[^\n]*process\s+call\s+create/i, weight: "strong", ids: ["T1047"] },
  { re: /\binvoke-(?:smbexec|wmiexec|psexec|dcom)\b/i, weight: "strong", ids: ["T1021.002"] },
  { re: /\bpsexec(?:\.exe)?\b[^\n]*@\S+\.(?:txt|list)\b/i, weight: "weak", ids: ["T1021.002"] }, // mass push via host-list

  // ───────────── Command & Control: tunneling / proxy (T1572 / T1090) ─────────────
  {
    re: /\bssh(?:\.exe)?\b[^\n]*\s-R\b|\bplink(?:\.exe)?\b[^\n]*(?:\s-R\b|-no-antispoof)|\bportfwd\b[^\n]*\s-R\b/i,
    weight: "strong",
    ids: ["T1572"],
  },
  { re: /\bssh(?:\.exe)?\b[^\n]*\s-D\b/i, weight: "strong", ids: ["T1090"] }, // SSH SOCKS proxy
  {
    re: new OneCommandRegExp(String.raw`\bnc(?:\.exe)?\b`, onePassRegex(NC_SHELL), NC_SHELL.source),
    weight: "strong",
    ids: ["T1059.004"],
  }, // netcat reverse shell
  {
    re: /\bngrok\b|\bcloudflared\b|\bfrpc?\b(?:\.exe|\.ini)?|\bpowercat\b|\bproxychains\b|\bgost(?:\.exe)?\b/i,
    weight: "weak",
    ids: ["T1572"],
  },
  // Cloudflare Workers used as a C2 relay/failover (the *.workers.dev free-tier subdomain).
  { re: /\bworkers\.dev\b/i, weight: "weak", ids: ["T1572", "T1090"] },
  // Out-of-band / blind-RCE callback infrastructure (Burp Collaborator, interactsh, webhook.site) —
  // near-zero legitimate reason for these domains to appear in production host telemetry.
  {
    re: /\bwebhook\.site\b|\boastify\.com\b|\bburpcollaborator\.net\b|\boast\.(?:fun|live|online|pro|site)\b|\binteract\.sh\b/i,
    weight: "weak",
    ids: ["T1071.001"],
  },
  // BitTorrent DHT bootstrap nodes abused as a decentralized C2 fallback channel — legitimate torrent
  // clients don't belong on a managed server/workstation fleet.
  {
    re: /\brouter\.bittorrent\.com\b|\brouter\.utorrent\.com\b|\bdht\.transmissionbt\.com\b/i,
    weight: "weak",
    ids: ["T1090"],
  },

  // ───────────── Exfiltration tooling (T1567.002 / T1560.001) ─────────────
  {
    re: /\brclone(?:\.exe)?\b[^\n]*\b(?:mega|wasabi|dropbox|gdrive|drive|s3|b2|backblaze|onedrive|pcloud|ftp|sftp|swift|box|azureblob):/i,
    weight: "strong",
    ids: ["T1567.002"],
  },
  { re: /\brclone(?:\.exe)?\b[^\n]*\b(?:copy|sync|move|lsd)\b/i, weight: "weak", ids: ["T1567.002"] },
  { re: /\brestic(?:\.exe)?\b[^\n]*(?:\bbackup\b|rest:http)/i, weight: "strong", ids: ["T1567.002"] },
  { re: /\b(?:megacmd|megasync)\b|\bmega\.nz\b/i, weight: "weak", ids: ["T1567.002"] },
  {
    re: /\b(?:winrar|rar)(?:\.exe)?\b[^\n]*\s-(?:ep1|scul|iext|imon1)\b/i,
    weight: "weak",
    ids: ["T1560.001"],
  }, // WinRAR staging fingerprint
  // Web-client file UPLOAD to a remote host (data exfil over HTTP/S). Keyed on the upload verb — a
  // PowerShell `Invoke-RestMethod`/`Invoke-WebRequest` (or `irm`/`iwr`) with `-InFile`, or a
  // `-Method Post|Put` carrying a `-Body`/`-InFile`, and curl/wget upload flags — so a plain
  // (download) request is NOT flagged. Dual-use (also legit API posts) → Medium. (Bare curl/wget
  // uploads are also tag-only T1041 in reconTechniques; here they additionally earn a severity bump.)
  {
    re: /\b(?:invoke-restmethod|invoke-webrequest|iwr|irm)\b[^\n]*(?:\s-infile\b|\s-method\s+(?:post|put)\b[^\n]*\s-(?:in)?(?:file|body)\b|\s-(?:in)?(?:file|body)\b[^\n]*\s-method\s+(?:post|put)\b)/i,
    weight: "weak",
    ids: ["T1041"],
  },
  {
    re: webUploadPattern(),
    weight: "weak",
    ids: ["T1041"],
  },
  // Scripted FTP upload (`ftp -s:<script>`) and a BITS upload job — dual-use → Medium. Interactive
  // ftp and a BITS download are not flagged. Paired with archive staging, exfilCorrelate raises it
  // to High (#2090).
  {
    re: /\bftp(?:\.exe)?\b[^\n]*\s-s:\S+|\bbitsadmin(?:\.exe)?\b[^\n]*\s\/upload\b/i,
    weight: "weak",
    ids: ["T1041"],
  },
  // Discovery/collection output shipped to an attacker-controlled Elasticsearch/Elastic Cloud ingest
  // endpoint (a free-trial SIEM abused as exfil/triage infrastructure) — flagged regardless of the
  // upload-verb specifics above, since sending host data to an external log-ingest service is exfil.
  {
    re: /\b(?:invoke-restmethod|invoke-webrequest|iwr|irm|curl|wget)\b[^\n]*(?:elastic-cloud\.com|\/_bulk\b|\/_doc\b)/i,
    weight: "weak",
    ids: ["T1041"],
  },

  // ───────────── Remote-access (RMM) tooling abused for access / persistence (T1219) ─────────────
  // Unattended-install flags are the attacker fingerprint → strong; bare presence is dual-use → weak.
  {
    re: /\b(?:anydesk|rustdesk)\b[^\n]*(?:--set-password|--start-with-win|--tray|--silent)/i,
    weight: "strong",
    ids: ["T1219"],
  },
  {
    re: /\b(?:anydesk|rustdesk|screenconnect|connectwise|atera|splashtop|meshagent|tacticalrmm|gotoresolve|goto\s*resolve|netsupport|client32\.ini|dwagent|remoteutilities|pulseway|action1|level\.io|supremo)/i,
    weight: "weak",
    ids: ["T1219"],
  },

  // ───────────── Collection: bulk-copy staging tools (T1074.001) ─────────────
  // Deliberately UNCONDITIONAL — any robocopy/xcopy invocation, regardless of arguments. These are
  // the #1 bulk-copy primitive behind insider data theft (mirror a share to a local staging dir,
  // archive it, move it to removable media/USB) and no argument pattern reliably separates that from
  // routine admin/backup use — see the halcyon-insider-usb benchmark, where the real exfil staging
  // (`Robocopy.exe \\FS-01\Engineering\...`, `xcopy.exe ...\q2_rollup.7z E:\`) graded Low and never
  // surfaced. Per product decision: always grade High and rely on false-positive marking + "mark
  // similar" (falsePositiveSimilarity.ts scores by process name) to bulk-suppress an org's routine use
  // in one pass, rather than trying to regex-distinguish theft from backup up front.
  { re: /\brobocopy(?:\.exe)?\b/i, weight: "strong", ids: ["T1074.001"] },
  { re: /\bxcopy(?:\.exe)?\b/i, weight: "strong", ids: ["T1074.001"] },

  // ───────────── Named offensive C2 / exploitation tooling (dual-use → weak) ─────────────
  {
    re: /\bcobalt\s*strike\b|\bbrute\s*ratel\b|\bbruteratel\b|\bposh\s*c2\b|\bkoadic\b|\badaptixc2\b|\bmeterpreter\b|\bmetasploit\b|\bsliver\b|\bpeerblight\b|\bzinfoq\b|\bcowtunnel\b/i,
    weight: "weak",
    ids: ["T1071"],
  },
  {
    re: /\bcertipy\b|\bnopac\b|\bpachine\b|\bzerologon\b|\bzer0dump\b|\bsharpprintnightmare\b|\bpetitpotam\b|\bcoercer\b|\bnoPac\b/i,
    weight: "weak",
    ids: ["T1068"],
  },

  // ───────────── Privilege Escalation: access-token manipulation (T1134) ─────────────
  // WinPwn's privilege helper: a P/Invoke signature for AdjustTokenPrivileges compiled in memory
  // with `Add-Type -MemberDefinition $signature -Name AdjPriv`, then called to switch on
  // SeDebugPrivilege / SeImpersonatePrivilege before an LSASS read or a token theft. Compiling the
  // token API at runtime is the tell; no administrative script has a reason to do it.
  {
    re: /\badd-type\b[^\n]*\b(?:adjpriv|adjusttokenprivileges|token_adjust_privileges)\b/i,
    weight: "strong",
    ids: ["T1134.001"],
  },
  { re: /\bwinpwn\b|@?\blast0x00\b/i, weight: "strong", ids: ["T1134.001", "T1059.001"] },
  // The escalation privileges themselves, named in a command line or script block. Weak, not strong:
  // a backup or debugging tool legitimately enables these, and the four listed are only the ones that
  // ARE escalation primitives — SeBackupPrivilege / SeRestorePrivilege are deliberately absent
  // because ordinary backup software turns them on. Never matched against an event MESSAGE: Security
  // 4672 lists these same names on every administrator logon.
  {
    re: /\b(?:sedebugprivilege|seimpersonateprivilege|seassignprimarytokenprivilege|setcbprivilege)\b/i,
    weight: "weak",
    ids: ["T1134.001"],
  },
  // Service account → SYSTEM via an authentication-coercion trick. RogueWinRM binds the WinRM port
  // (5985) and coerces the BITS service into authenticating to it; the Potato family and PrintSpoofer
  // coerce DCOM and the print spooler the same way. Named tools with no legitimate use → strong.
  {
    re: /\b(?:roguewinrm|rogue_winrm|juicypotato|juicy_potato|sweetpotato|godpotato|badpotato|rottenpotato|hotpotato|localpotato|efspotato|printspoofer)\b/i,
    weight: "strong",
    ids: ["T1068", "T1134.002"],
  },

  // ───────────── Linux / Unix tradecraft ─────────────
  // These rules existed only in bashHistoryImport's own CMD_RULES, so the SAME attacker command
  // graded Medium when it arrived via shell history and Info when the EDR (ECAR) reported it —
  // and Info is demoted to the analyst-only super-timeline, which AI synthesis never reads. On the
  // veridia-breach benchmark that hid the entire DB-01 half of the intrusion (read .env →
  // mysqldump → gzip staging → curl exfil → truncate bash_history). Grading belongs here, in the
  // shared table every importer consults, not in one importer.

  // Collection: bulk database dump. Legitimate backups use these too, hence weak (Medium) — a lead
  // to triage, not a verdict, same call bashHistoryImport already made.
  { re: /\b(?:mysqldump|pg_dump|pg_dumpall|mongodump)\b/i, weight: "weak", ids: ["T1005"] },

  // Indicator removal: destroying shell history. There is no benign reason to zero your own history
  // mid-session, so this is strong — matching the Windows wevtutil/Clear-EventLog rules above.
  {
    re: /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|HISTFILE=\/dev\/null|\bHISTSIZE=0\b/i,
    weight: "strong",
    ids: ["T1070.003"],
  },
  // The verb branches carry no `[^\n]*` of their own: two adjacent `[^\n]*` match the same strings
  // as one, but backtrack cubically on a long rm/truncate chain with no history target (#3861).
  // `>(?:\s*\n)?` keeps the old `>\s*` reach across a newline without overlapping on one line.
  {
    re: /(?:\btruncate\b|\brm\b|\bshred\b|>(?:\s*\n)?|\bln\s+-s\s+\/dev\/null\s+)[^\n]*(?:\.bash_history|\.zsh_history|\.sh_history)\b/i,
    weight: "strong",
    ids: ["T1070.003"],
  },

  // Unsecured credentials: reading a credential-bearing file. Developers read .env files routinely,
  // so weak (Medium) — the point is that it becomes VISIBLE to synthesis, not that it is a verdict.
  {
    re: /\b(?:cat|less|more|head|tail|strings|nl|xxd|od)\b[^\n]*(?:\/\.env\b|[\w.-]+\.env\b|\/\.ssh\/id_(?:rsa|dsa|ecdsa|ed25519)\b|\.my\.cnf\b|\.pgpass\b|\.aws\/credentials\b|credentials\.json\b)/i,
    weight: "weak",
    ids: ["T1552.001"],
  },

  // Archive collected data: compressing a database dump or a /tmp staging path. Scoped to .sql or
  // /tmp so ordinary log rotation (`gzip /var/log/...`) and backup jobs (`tar czf /backups/...`)
  // do not fire — see the "ordinary Linux administration" test.
  { re: /\b(?:gzip|bzip2|xz|zip|tar|7za?)\b[^\n]*(?:\.sql\b|\/tmp\/)/i, weight: "weak", ids: ["T1560.001"] },

  // Archive collected data, second shape: the archive is written INTO a user home directory. This is
  // the Linux counterpart of the robocopy/xcopy staging rule above — on the northpeak-insider-codetheft
  // benchmark the insider's `tar czf /home/<user>/bk-0514.tgz -C /home/<user>/src .` matched nothing
  // (no .sql, no /tmp), graded Info, and the archive step of a no-malware theft never reached synthesis.
  // Anchored on the DESTINATION — the first path argument after the tool and its flags — so a backup
  // job that READS a home directory but writes elsewhere (`tar czf /backups/home-nightly.tgz /home/dana`)
  // stays quiet. Weak: a developer tarring their own work tree looks identical, so this is a lead to
  // triage (and thus VISIBLE to synthesis), not a verdict.
  {
    re: /\b(?:gzip|bzip2|xz|zip|tar|7za?)\b\s+(?:-{0,2}[A-Za-z0-9]+\s+)*(?:\/home\/[^\s/]+\/|\/Users\/[^\s/]+\/|~\/)/i,
    weight: "weak",
    ids: ["T1560.001"],
  },

  // Indicator removal: deleting an archive or dump artifact — the closing move of stage → exfil →
  // clean up (northpeak: `rm -rf .../src .../bk-0514.tgz /tmp/repos.txt`). The T1070.003 rule above
  // only covers shell-history targets. Scoped to archive/dump extensions so ordinary `rm -rf
  // node_modules` and log rotation (`rm -f /var/log/syslog.1.gz`) do not fire; bare .gz/.bz2/.xz are
  // deliberately excluded for that reason, while .tar.gz is matched explicitly.
  { re: /\brm\b[^\n]*\.(?:tgz|tar\.gz|tar|zip|7z|rar|sql|dump)\b/i, weight: "weak", ids: ["T1070.004"] },
];

// Built once, at load. RECORDED_COMMAND_RULES holds the same rule objects, so it is covered too.
const ONE_PASS: ReadonlyMap<TradecraftRule, TextMatcher> = new Map(
  TRADECRAFT_RULES.map((rule) => [rule, onePassRegex(rule.re)]),
);

// ───────────────────────────── Command-line pattern tables ─────────────────────────────
// The two command-line markers, beside the rule table they belong with. They grade the same thing
// TRADECRAFT_RULES grades — an executable payload — and living in the Windows-event importer put
// them out of reach of every non-importer caller, `scriptBlockSignal` below included, which cannot
// import siemImport without a cycle. The ORDINARY-vs-tradecraft split still holds: what a normal
// host looks like (LOLBINS, NOISY_LOLBINS, SUSP_PATH, the benign actors) lives in
// winProcessBaseline.ts. siemImport imports both.

// Command-line markers strongly associated with attacker tradecraft → stronger bump. The patterns as
// written; callers use STRONG_CMD and SUSP_CMD below. SUSP_CMD also matches a web client upload.
export const STRONG_CMD_WRITTEN =
  /mimikatz|sekurlsa|lsadump|invoke-mimikatz|-dumpcr|comsvcs\.dll.*minidump|vssadmin\s+delete|wbadmin\s+delete|wevtutil\s+cl\b|fsutil\s+usn\s+deletejournal|lsass[^\n]{0,40}\.dmp|\.dmp[^\n]{0,40}lsass|(?:-p|--pid|--process)\s+lsass|nanodump|dumpert|handlekatz|procdump[^\n]*lsass|reg\s+save\s+[^\n]*\\sam\b|ntds\.dit|ntdsutil[^\n]*ifm/i;
export const SUSP_CMD_WRITTEN =
  /-enc\b|-e\s+[A-Za-z0-9+/]{20,}|encodedcommand|frombase64string|-nop\b|-noni\b|-noprofile|-w\s*hidden|-windowstyle\s+hidden|iex\b|invoke-expression|downloadstring|downloadfile|net\.webclient|-bypass|certutil.*-urlcache|bitsadmin.*\/transfer|\/add\b|reg(?:\.exe)?["']?\s+add.*\\run|mysqldump|pg_dump|mongodump/i;

export const STRONG_CMD: TextMatcher = onePassRegex(STRONG_CMD_WRITTEN);
// The upload forms are a second pattern: they read flag case, and the list above does not.
const SUSP_WORDS = onePassRegex(SUSP_CMD_WRITTEN);
const SUSP_UPLOAD = onePassRegex(webUploadPattern());
export const SUSP_CMD: TextMatcher = { test: (text) => SUSP_WORDS.test(text) || SUSP_UPLOAD.test(text) };

// The weight + ATT&CK techniques a process command line indicates, or null. Strong wins over weak;
// techniques across all matching rules are unioned. `image` and `cmd` are concatenated so a rule can
// anchor on either the binary or its arguments. `rules` narrows the table for a caller that grades
// only some of these acts.
export function tradecraftSignal(
  image: string,
  cmd: string,
  rules: readonly TradecraftRule[] = TRADECRAFT_RULES,
): { weight: "strong" | "weak"; mitre: string[] } | null {
  // The original text and its de-escaped reading, as SEPARATE strings (#908 item 1). Each rule is
  // tested against each in turn, so a match must exist wholly inside one reading — joining them
  // let `vssadmin\s+delete` match across the join. See commandNormalize.ts.
  return signalOf(matchingRules(commandCandidates(image, cmd), rules));
}

function matchingRules(blobs: readonly string[], rules: readonly TradecraftRule[]): TradecraftRule[] {
  return rules.filter((rule) => {
    const matcher = ONE_PASS.get(rule) ?? rule.re;
    return blobs.some((b) => matcher.test(b));
  });
}

function signalOf(matched: readonly TradecraftRule[]): { weight: "strong" | "weak"; mitre: string[] } | null {
  if (!matched.length) return null;
  return {
    weight: matched.some((rule) => rule.weight === "strong") ? "strong" : "weak",
    mitre: [...new Set(matched.flatMap((rule) => rule.ids))],
  };
}

export interface ScriptSignal {
  weight: "strong" | "weak" | null;
  mitre: string[];
}

// Grade a logged PowerShell SCRIPT BLOCK (Windows PowerShell/Operational EID 4104) the way the
// tables above grade a command line. A script block arrives at Info because script-block logging is
// telemetry, not a verdict — and Info sits below the forensic floor, so the AI never reads it. That
// is right for the bulk of them and wrong for the ones carrying the intrusion: an IEX download
// cradle or an in-memory `Invoke-Mimikatz` was the one executable payload in a case that NOTHING
// adjudicated, while the command line beside it went through three tables. Runs the same three here.
//
// `weight` is null when only recon matched — discovery is tagged, never promoted on its own, exactly
// as the process branch treats it. T1059.001 is stamped only on a block that EARNED a promotion:
// every 4104 is PowerShell execution, so tagging them all would say nothing.
//
// Deliberately NOT given the LOLBIN or SUSP_PATH check: both test an IMAGE path, and a script block
// has no image. Pure — no I/O, no mutation.
export function scriptBlockSignal(text: string): ScriptSignal | null {
  return scriptBlockGrades(text).signal;
}

/**
 * The same signal twice from one pass: with every rule, and without the rules that match the name of a
 * security setting. Both are the SAME object when none of those matched. scriptSettingParts.ts decides
 * which one a logged record gets (#4163).
 */
export function scriptBlockGrades(text: string): {
  signal: ScriptSignal | null;
  withoutSettings: ScriptSignal | null;
} {
  const script = String(text ?? "").trim();
  if (!script) return { signal: null, withoutSettings: null };
  // reconTechniques plus the discovery/credential families it does not cover (#1531): the AD group
  // and GPO cmdlets, process enumeration, PowerShell remoting with an explicit target, the IFM dump,
  // and a named pipe or shadow copy WITH its corroborating context. Techniques only — a discovery
  // command is tagged, never promoted, exactly as the recon branch treats one.
  const discovery = [...reconTechniques("", script), ...scriptCommandTechniques(script)];
  const readings = commandReadings("", script);
  const started = startedCommands(readings);
  const suspicious = [script, ...started].some((text) => SUSP_CMD.test(text));
  const marker = STRONG_CMD.test(script) ? "strong" : suspicious ? "weak" : null;
  const payload = scriptPayloadSignal(script); // in-script-only tradecraft (#2025)
  const spill = secretSpillSignal(script);
  const privateKey = privateKeySignal(script); // a key written in the script (#4276)
  const signalWith = (rules: readonly TradecraftRule[]): ScriptSignal | null => {
    const tc = signalOf(rules);
    const weights = [marker, tc?.weight, payload?.weight, spill || privateKey ? "weak" : null];
    const weight = weights.includes("strong") ? "strong" : weights.includes("weak") ? "weak" : null;
    const mitre = new Set<string>([
      ...discovery,
      ...(marker === "strong" ? ["T1003"] : []),
      ...(tc?.mitre ?? []),
      ...(payload?.mitre ?? []),
      ...(spill?.mitre ?? []),
      ...(privateKey?.mitre ?? []),
      ...(weight ? ["T1059.001"] : []),
    ]);
    return weight === null && mitre.size === 0 ? null : { weight, mitre: [...mitre] };
  };
  const matched = matchingRules([...readings, ...started], TRADECRAFT_RULES);
  const others = matched.filter((rule) => !rule.setting);
  const signal = signalWith(matched);
  return { signal, withoutSettings: others.length === matched.length ? signal : signalWith(others) };
}
