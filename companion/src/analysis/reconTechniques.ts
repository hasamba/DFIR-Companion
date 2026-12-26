import { techniqueName, unionEventTechniques } from "./attackTechniqueNames.js";
import { commandCandidates } from "./commandNormalize.js";
import { AD_RECON_TOOLS } from "./attackToolNames.js";
import { OneCommandRegExp } from "./oneCommand.js";
import { onePassRegex } from "./onePassRegex.js";
// Re-exported so existing importers keep one entry point for technique naming.
export { techniqueName, unionEventTechniques };

// curl or wget sending a file. The short flags are read by their CASE (`-F` form, `-T` upload file),
// because `-f` (fail on error) and `-t` (tries) are not uploads (#4282). So the pattern has no `i` flag,
// and the words that may be written in either case are spelled out.
const eitherCase = (words: string): string => words.replace(/[a-z]/g, (c) => `[${c}${c.toUpperCase()}]`);
// Short flags that take no value, so they may stand before F or T in one group: `-fsSF`.
const NO_VALUE_FLAGS = "[#012346aBfgGiIjJklLMnNOpqRsSv]*";
// A form field (`name=`, or a variable that holds it) must follow, so `| grep -F ok` is not one.
const FORM_UPLOAD = String.raw`\s-${NO_VALUE_FLAGS}F(?=\s*[\\^]*["']?(?:\$|[^\s"'=:\/]*=)|\s*["'][^"'\n]*=[@<])`;
// `-T` takes a file in curl, which may be named with a number. In wget `-T <number>` is the timeout.
const FILE_UPLOAD = String.raw`\s-${NO_VALUE_FLAGS}T(?=[\s"'$.\/~{\\]|$)`;
const NOT_A_TIMEOUT = String.raw`(?!\s*\d+(?:\.\d+)?(?:\s|$|["';|&)]))`;

/** The upload pattern every command grader reads. `dataOptions` adds a caller's own `<option> @file` forms. */
export function webUploadPattern(dataOptions: readonly string[] = []): RegExp {
  const forms = [
    eitherCase("--data-binary"),
    eitherCase("--upload-file"),
    eitherCase("--form"),
    String.raw`-[dD]\s+@`,
    FORM_UPLOAD,
    ...dataOptions.map((option) => String.raw`${eitherCase(option)}\s+@`),
  ];
  const written = (name: string, fileUpload: string): RegExp =>
    new RegExp(String.raw`\b${eitherCase(name)}\b[^\n]*(?:${[...forms, fileUpload].join("|")})`);
  const curl = written("curl", FILE_UPLOAD);
  const wget = written("wget", FILE_UPLOAD + NOT_A_TIMEOUT);
  const program = String.raw`\b(?:${eitherCase("curl")}|${eitherCase("wget")})\b`;
  const [byCurl, byWget] = [onePassRegex(curl), onePassRegex(wget)];
  // The text read starts at the program word of one command, so that word says which rule applies.
  const whole = { test: (text: string) => (/^wget/i.test(text) ? byWget : byCurl).test(text) };
  // The option must be curl's or wget's own, not one of the next program on the line (#4283).
  return new OneCommandRegExp(program, whole, `${curl.source}|${wget.source}`, "");
}

// Discovery / credential-access technique tagging for process command lines (recon-burst tagging).
// Individually-benign recon commands (whoami, ipconfig, net group, dir /s, findstr password, cat .env)
// rarely earn a finding on their own, but they ARE the attacker's host/domain/credential enumeration,
// and tagging each with its ATT&CK technique lets the case identify the discovery phase instead of
// leaving it as untyped Info noise. Pure + table-driven; shared by the Windows/Sysmon, ECAR and bash
// importers so the same command grades the same regardless of source. No AI.

export interface ReconRule {
  re: RegExp;
  ids: string[];
}

// Worst-first is irrelevant here — every matching rule's techniques are unioned. Patterns cover both
// Windows (whoami/ipconfig/net/systeminfo/arp/dir/findstr) and *nix (id/uname/find/grep/cat .env).
// A rule that reads the word right after the program name accepts `.exe` and either quote there, and
// `net1` for `net`, so a command keeps its label however the program is written (#4213).
const RECON_RULES: ReconRule[] = [
  // T1033 System Owner/User Discovery
  {
    re: /\bwhoami\b|\bquser\b|\bquery(?:\.exe)?["']?\s+user\b|(?:^|[\\/\s"'])id(?:\s|$|\.exe)|\bwho\s|\bgetent\s+passwd\b/i,
    ids: ["T1033"],
  },
  // T1016 System Network Configuration Discovery
  {
    re: /\bipconfig\b|\bifconfig\b|\bip\s+(?:addr|a|route|link)\b|\broute(?:\.exe)?["']?\s+print\b|\bnetsh\b|\bnetstat\b|\bip\s+neigh\b/i,
    ids: ["T1016"],
  },
  // T1082 System Information Discovery
  {
    re: /\bsysteminfo\b|\buname\b|\bhostnamectl\b|get-computerinfo|\blscpu\b|\/etc\/os-release|\bsysctl\b\s+-a/i,
    ids: ["T1082"],
  },
  // T1069.002 Permission Groups Discovery: Domain Groups
  {
    re: /\bnet1?(?:\.exe)?["']?\s+group\b[^\n]*\/domain|\bnet1?(?:\.exe)?["']?\s+group\s+"?domain admins"?|\bget-adgroup\b|\bnet1?(?:\.exe)?["']?\s+localgroup\b[^\n]*\/domain/i,
    ids: ["T1069.002"],
  },
  // T1087.002 Account Discovery: Domain Account
  {
    re: /\bnet1?(?:\.exe)?["']?\s+user\b[^\n]*\/domain|\bnet1?(?:\.exe)?["']?\s+accounts\b[^\n]*\/domain|\bget-aduser\b|\bdsquery\b|\bnet1?(?:\.exe)?["']?\s+group\b[^\n]*\/domain/i,
    ids: ["T1087.002"],
  },
  // T1018 Remote System Discovery
  {
    re: /\barp(?:\.exe)?["']?\s+-a\b|\bnet1?(?:\.exe)?["']?\s+view\b|\bnltest\b[^\n]*(?:dclist|dsgetdc)|\bping\b[^\n]*-n\s|for\s+\/l[^\n]*ping/i,
    ids: ["T1018"],
  },
  // T1482 Domain Trust Discovery (nltest trust enum, AdFind trust dump — incl. renamed AdFind)
  {
    re: /\bnltest\b[^\n]*(?:domain_trusts|trusted_domains)|-sc\s+trustdmp\b|\bnltest(?:\.exe)?["']?\s+\/finduser/i,
    ids: ["T1482"],
  },
  // T1087.002 Account Discovery via AD-recon tooling (AdFind / BloodHound / PingCastle / ADRecon)
  {
    re: new RegExp(
      String.raw`\b(?:${AD_RECON_TOOLS.join("|")})\b|-sc\s+trustdmp\b|\bping\s*castle\b|\b\[adsisearcher\]`,
      "i",
    ),
    ids: ["T1087.002"],
  },
  // T1046 Network Service Discovery (port/host scanners — Advanced IP Scanner, SoftPerfect, masscan…)
  {
    re: /\badvanced\s*(?:ip|port)\s*scanner\b|\bsoftperfect\b|\bnetscan(?:\.exe)?\b|\bmasscan\b|\brustscan\b|\bkportscan\b|\bangryip\b|\bnmap\b/i,
    ids: ["T1046"],
  },
  // T1518.001 Security Software Discovery (AV-product enumeration)
  {
    re: /securitycenter2[^\n]*antivirusproduct|antivirusproduct[^\n]*get|get-mpcomputerstatus|get-mpthreat|\bsc\b[^\n]*query[^\n]*windefend/i,
    ids: ["T1518.001"],
  },
  // T1135 Network Share Discovery (share enumeration tooling)
  {
    re: /\binvoke-sharefinder\b|\bsharpshares\b|\bfinduncommonshares\b|\bnet1?(?:\.exe)?["']?\s+share\b|find-domainshare|get-netshare/i,
    ids: ["T1135"],
  },
  // T1083 File and Directory Discovery
  {
    re: /\bdir\b\s+[^\n]*\/s\b|\bwhere(?:\.exe)?["']?\s+\/r\b|\bfind\b\s+[\\/][^\n]*-name|\bfind\b\s+\/[a-z]\b|get-childitem[^\n]*-recurse|\bls\s+-r\b|\btree\b|\blocate\b/i,
    ids: ["T1083"],
  },
  // T1552.004 Unsecured Credentials: Private Keys
  {
    re: /\.ssh(?:\b|[\\/])|\bid_rsa\b|\bid_dsa\b|\bid_ecdsa\b|\bid_ed25519\b|\.pem\b|\.ppk\b|authorized_keys\b/i,
    ids: ["T1552.004"],
  },
  // T1552.001 Unsecured Credentials: Credentials In Files
  {
    re: /\bfindstr\b[^\n]*password|\bselect-string\b[^\n]*password|\bgrep\b[^\n]*password|(?:cat|type)\b[^\n]*\.env\b|\.env\b|stripe_secret|aws_secret|database_url|\bfindstr\b[^\n]*secret/i,
    ids: ["T1552.001"],
  },
  // ── Action techniques (collection / exfil / anti-forensics / transfer / lateral) — these survive
  // in EDR/Sysmon process telemetry even when the shell history that would carry them is cleared. ──
  // T1105 Ingress Tool Transfer (download-to-disk tooling — specific patterns, not a bare curl)
  {
    re: /downloadfile|invoke-webrequest[^\n]*-outfile|\bcertutil\b[^\n]*-urlcache|\bbitsadmin\b[^\n]*\/transfer|\bwget\b[^\n]*\s-O\b|\bcurl\b[^\n]*\s-o\b/i,
    ids: ["T1105"],
  },
  // T1005 Data from Local System (bulk DB dump)
  { re: /\bmysqldump\b|\bpg_dump(?:all)?\b|\bmongodump\b/i, ids: ["T1005"] },
  // T1560.001 Archive Collected Data: Archive via Utility. The last alternative is the 7-Zip `a`
  // (add) command with a `-t<format>` switch, keyed on the switches rather than the binary name so a
  // renamed 7-Zip (`svch.exe a -t7z out.7z …`) still tags (#2090). Extraction (`x`) does not match.
  {
    re: /\btar\b[^\n]*\s-[a-z]*c[a-z]*f|\bzip(?:\.exe["']?)?\s+-r\b|\bgzip\b\s+\S|\b7z(?:\.exe["']?)?\s+a\b|compress-archive|\brar(?:\.exe["']?)?\s+a\b|\sa\s+(?:-\S+\s+)*-t(?:7z|zip|tar|gzip|bzip2|xz)\b/i,
    ids: ["T1560.001"],
  },
  // T1041 Exfiltration Over C2 Channel (file upload via web client)
  { re: webUploadPattern(), ids: ["T1041"] },
  // T1041 — scripted FTP (`ftp -s:<script>`, the unattended upload form) and a BITS upload job.
  // Interactive `ftp <host>` and a BITS download are not tagged (#2090).
  { re: /\bftp(?:\.exe)?\b[^\n]*\s-s:\S+|\bbitsadmin(?:\.exe)?\b[^\n]*\s\/upload\b/i, ids: ["T1041"] },
  // T1070.003 Indicator Removal: Clear Command History
  {
    re: /\bhistory\s+-c\b|unset\s+histfile|histfile=\/dev\/null|histsize=0\b|histignore=\*|(?:rm|truncate|>\s*)\s*[^\n]*\.bash_history|clear-history/i,
    ids: ["T1070.003"],
  },
  // T1070.001 Indicator Removal: Clear Windows Event Logs
  { re: /\bwevtutil\b\s+cl\b|clear-eventlog|remove-eventlog|wevtutil\b[^\n]*clear-log/i, ids: ["T1070.001"] },
  // T1021.004 Remote Services: SSH. As for the archive tools, a quote counts only after `.exe`: a folder
  // such as "C:\Users\bob\.ssh" is not the program (#4226).
  { re: /\bssh(?:\.exe["']?)?\s+[^\n]*@|\bscp(?:\.exe["']?)?\s+[^\n]*@[^\n]*:/i, ids: ["T1021.004"] },
];

// The ATT&CK technique ids a process command line indicates (deduped) — discovery / credential
// access plus the action techniques (collection / exfil / anti-forensics / transfer / SSH) that
// survive in EDR/Sysmon telemetry even when the shell history is cleared.
export function reconTechniques(image: string, cmd: string): string[] {
  // The original and its de-escaped reading, as separate strings (#908 item 1) — never joined, or
  // a rule matches across the join. See commandNormalize.ts.
  const blobs = commandCandidates(image, cmd);
  const out = new Set<string>();
  for (const rule of RECON_RULES)
    if (blobs.some((b) => rule.re.test(b))) for (const id of rule.ids) out.add(id);
  return [...out];
}
