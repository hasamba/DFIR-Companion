// The registry of derived note names (see derivedNote.ts), and the two sets of them the
// super-timeline reads (#4086). Constants only, so the storage worker can read them too.

export const DERIVED_NOTE_NAMES: readonly string[] = [
  "Azure command", // azureCallFold.ts (#4136): the name, result and duration of one Run Command
  "Azure role grant", // azureCallFold.ts (#4167): the result of one role assignment write, and why it failed
  "host source", // kapeHost.ts (#3610): where an EZ Tools row's host came from
  "confirmed exfiltration",
  "initial access",
  "unexpected parent",
  "sacrificial process",
  "timestomp corroboration",
  "ransomware precursors",
  "ransomware precursor",
  "BEC pairing",
  "threat address", // azureThreatMerge.ts (#3724): a flow joined to an NTAIpDetails threat from another upload
  "waf verdict", // agwJoinMerge.ts (#3718): an App Gateway request joined to a WAF verdict from another upload
  "new credential sign-in", // entraAppCredentialSignIn.ts (#4008)
  "new credential read", // entraAppCredentialRead.ts
  "certutil transfer",
  "metadata credential access",
  "cloud bulk read",
  "noninteractive account browsing",
  "container escape",
  "jndi injection",
  "download-marked file executed",
  "ran a download-marked file",
  "stream referenced by a command line",
  "command line references a stream",
  "injection sequence",
  "hollowing sequence",
  "after Defender",
  "persistence executed",
  "infection window",
  "app corroboration",
  "smb-staged file executed",
  "ran a share-staged file",
  "service/task creation after a pipe call",
  "preceded by a service-control pipe call",
  "flow resource attribution",
  "flow identity/execution",
  "flow sensitive-data",
  "downloaded from a visited page",
  "referrer page visited",
  "preceded a download mark",
  "matches a download mark",
  "sandbox verdict",
  "download record",
  "persisted as",
  "origin page visited",
  "download URL visited",
  "preceded a quarantine record",
  "ran a quarantine-marked file",
  "quarantine-marked file used",
  "a quarantine-marked file",
  "renamed binary",
  "build-time",
  "shared source mtime",
  "inherited modified time",
  "CLR usage log",
  "own-child handle",
  "normal OS behaviour",
  "setting only read", // powershellSettingRead.ts: a Defender setting a pipeline read, not changed
  "steady replication", // mdeHuntingReplication.ts (#4140): one server's all-day replication requests
  "transfer tool staged",
  "attack tool store",
  "lab-setup",
  "look-alike account",
  "bidi masquerade",
  "named location", // namedLocationCarry.ts (#4011): the location an address falls in
  "attacker address", // attackerAddressRaise.ts (#4029): raised because the analyst labelled an address
  "later evidence", // patternRowSupport.ts (#4048): a derived sign-in row its evidence no longer supports
  "AI reading", // aiPartnerNote.ts (#4077): the other half of a match on this row is an AI reading
  "also in the web server log", // webTransferFold.ts (#4172): a gateway row the web server's log confirms
  "also in the gateway log", // webTransferFold.ts (#4172): how many requests of a row a gateway row holds
  "also matched rule", // matchedRuleNote.ts (#4196): a Sigma rule of a joined row that the text does not name
  "also reported", // otherFindingsNote.ts: another finding about the file of a joined row
];

/**
 * The notes the super-timeline's content key ignores (#4086): every one a pass can write after a row
 * was stored. The three left out are written at import: they stay part of the row's text.
 */
export const SUPER_KEYLESS_NOTE_NAMES: readonly string[] = DERIVED_NOTE_NAMES.filter(
  (name) => !["host source", "Azure command", "Azure role grant"].includes(name),
);

/**
 * The notes a super copy takes from its forensic row (analysis/aiPartnerRestate.ts). The three left
 * out have their own writers: the raw record keeps no attacker-address layer, the location relabel
 * writes "named location", and the pattern restate writes "later evidence". A subset of the keyless
 * names, or a restated copy would no longer fold a re-import of its own record.
 */
export const SUPER_RESTATED_NOTE_NAMES: readonly string[] = SUPER_KEYLESS_NOTE_NAMES.filter(
  (name) => !["attacker address", "named location", "later evidence"].includes(name),
);

/**
 * The notes on a row a Sigma re-grade can read that no merge pass writes (#4218). The merge brings back
 * its own notes after a re-grade; these come from the import or its settle, so the re-grade puts them
 * back itself (sigmaRegrade.ts).
 */
export const IMPORT_ONLY_NOTE_NAMES: readonly string[] = [
  "Azure command",
  "Azure role grant",
  "look-alike account",
  "named location",
  "bidi masquerade",
];

/**
 * How the product's own bracketed suffixes with no registered name open. A rule's note may stand
 * before one, so both readers of a text's trailing notes (the super key, the restate) read past it.
 */
export const UNNAMED_SUFFIX_OPENERS =
  "\\[(?:DFIR collector |first-party update traffic |generic Sysmon alert |event identifier shared |hides mail\\s*;|[^\\[\\]]{0,200}?granted to a user created within 24 hours)";
