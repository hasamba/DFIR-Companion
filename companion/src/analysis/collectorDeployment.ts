// The collector's own deployment on the case host is not evidence (#1460).
//
// INC-2026-028 finding f31 (High, T1070.006) was built from three rows that describe the Companion's
// OWN Velociraptor client arriving on the host: `Velociraptor.exe` fetched from the Velociraptor
// server this Companion is configured against, the `msiexec` install, and the Sysmon EID 2 (file
// creation time changed) an MSI install leaves on the file it wrote. Nothing told the pipeline that
// this is the case's own DFIR infrastructure, so the rows graded like any other download + install +
// timestamp change and synthesis read them as an intrusion.
//
// This is the same mistake veloDetectionNoise.ts exists for — a detection stack finding its own
// reflection — seen from the deployment side rather than the scanning side, and it follows the same
// discipline. EVERY PREDICATE HERE LOWERS A GRADE OR STRIPS A TECHNIQUE, so every one is a place an
// intruder would like to reach:
//
//   - Known infrastructure comes from CONFIG ONLY (the GUI URL and the api_client config the
//     Velociraptor integration already reads), never from event content. A row cannot declare its
//     own destination to be the DFIR server. A LOOPBACK or unspecified address in that config is
//     dropped (#1471): from a client's point of view loopback is itself, never the server, so a
//     `127.0.0.1:8001` api_connection_string (Velociraptor's default when the Companion runs on the
//     server) would otherwise demote every local connection on every host — a High 4104 cradle from
//     `http://127.0.0.1:8080/stage.ps1` and a Medium EID 3 from `%TEMP%\x.exe` to `127.0.0.1:4444`
//     both came out Info. A loopback-only configuration leaves rule 1 inert, by design.
//   - The server address is matched only where a row NAMES A DESTINATION — the DestinationIp /
//     DestinationHostname fields the Windows mapper renders, the structured dstIp, or the host of a
//     URL — never as free text. A row whose message merely mentions the address is untouched.
//   - The collector binary is recognised only under its INSTALL ROOT (`\Program Files\Velociraptor\`),
//     the location the 64-bit MSI writes and one an intruder cannot supply without admin — the
//     reasoning isDetectionToolLocation records. A bare `velociraptor.exe` in `C:\Users\Public\` is
//     exactly the masquerade an attacker would pick, and it keeps whatever grade it earned. The
//     `Program Files (x86)` folder is NOT the root (#1486): the fleet ships only the 64-bit MSI, so a
//     client there is a second copy someone else installed.
//   - The root is not the whole identity (#1486). An intruder WITH admin can drop the genuine MSI into
//     that same folder — before our client arrived (the import carries the host's whole log window),
//     beside it, or in a case another team collected — and attackers do ship the real Velociraptor
//     as their remote-control tool. Their copy phones THEIR server, the one fact they cannot make
//     match our configuration. So where a folder-anchored row (rules 2 / 2b) NAMES A DESTINATION the
//     configuration holds, and it is not a configured server, the folder does not
//     vouch for it and the row keeps its grade. This FAILS CLOSED: a name-configured server against
//     an IP-only row is not proven ours, so the row keeps its grade — configure the server by the
//     address the clients use. The connection's own fields (DestinationIp / DestinationHostname /
//     dstIp) are one endpoint and match if either spelling is ours; each URL on a command line is
//     judged alone, so the configured URL pasted beside a foreign one does not launder it. No
//     server configured, or loopback only: nothing to compare with, unchanged. A DNS QueryName is
//     not a destination and is not read. Rule 2c (a child the client spawned) is vetoed the same
//     way; per-row, this seam cannot follow a foreign client's lineage to a child that names no
//     destination of its own.
//   - The EID 2 rule reads the CREATING PROCESS, and only the system `msiexec.exe`. Windows Installer
//     rewrites the creation time of every file it lays down, so an EID 2 whose Image is msiexec.exe
//     is the installer's ordinary footprint, not T1070.006. The row is kept at its grade; only the
//     timestomp claim goes, on any MSI, whether or not Velociraptor is configured.
//   - The rendered fields are read in the shape each importer produces: the Windows mapper's
//     ` - Key=value` and Hayabusa's `— Proc=value Cmdline=value … @ host` under Hayabusa's own key
//     names (#1471). The command line and destination of a Hayabusa row come from the STRUCTURED
//     fields its importer sets, so the 120-character cut on its rendered subject cannot hide the MSI
//     name or the address. Accepted residual risk: the ACTING IMAGE still comes from the rendered
//     subject, which keeps only the first six detail fields — Proc/SrcProc is the first or second
//     field in every Hayabusa default profile for EID 1/2/3/10/11/22/4688/7045, so the cap does not
//     reach it.
//
//   - The rendered text also holds COMMANDS, and a comment in one can imitate any field (#4260). So the
//     event number is the first the text states, a record of logged command text is never read as a
//     process row, and a row of the Windows mapper is judged by the image, account and parent the
//     mapper took from the record's own fields.
//
//   - A process the client itself SPAWNED (rule 2c, #1477) needs both the collector exe as its parent
//     — a path Sysmon recorded, not one the child chose — and a Tools-tree file on its command line.
//     Children of that process are not covered here (collectorChildren.ts follows them by GUID).
//   - Any OTHER process the client started as SYSTEM (rule 2d, #1593) is claimed on the same parent
//     and SYSTEM facts, unless its command line carries strong tradecraft. It is claimed alone: only
//     a rule 2c spawn, proved by its Tools path, vouches for children and script blocks.
//   - Every demotion here also sets `origin: "collector"`, the structured mark the post-import tagger
//     honours (tagger.ts): the tagger matches the retained raw message, so without it a row graded
//     Info here came back High when PersistenceSniper's `Add-Type … AdjPriv` met the bundled rule.
//
// Runs once per mapped row at the shared aggregation seam (eventAggregate.ts), in place like the
// other mapper overlays, BEFORE the severity floor so a demoted row is floored as Info.

import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import type { MappedEvent } from "./siemImport.js";
import { STRONG_CMD, tradecraftSignal } from "./tradecraftRules.js";
import { commandCandidates } from "./commandNormalize.js";
import { collectorEndpoints, type CollectorEndpoint } from "./collectorEndpointSource.js";

export interface CollectorInfrastructure {
  /** Lower-cased hostnames / IPs of the configured Velociraptor server(s). Empty ⇒ rule 1 is inert. */
  servers: ReadonlySet<string>;
}

const DEPLOYMENT_DOWNLOAD_NOTE =
  " [DFIR collector deployment — download from the configured Velociraptor server]";
const DEPLOYMENT_INSTALL_NOTE = " [DFIR collector deployment — Velociraptor client install]";
const FOOTPRINT_NOTE = " [DFIR collector footprint — tool run by the Velociraptor client]";
const SPAWN_NOTE = " [DFIR collector footprint — spawned by the Velociraptor client]";
const SERVICE_CHILD_NOTE = " [DFIR collector footprint — SYSTEM process the Velociraptor client started]";
const MSI_TIME_CHANGE_NOTE =
  " [MSI install artifact — creation-time change by msiexec.exe is not timestomping]";
const TIMESTOMP_TECHNIQUE = "T1070.006";

const CREATION_TIME_CHANGED_EID = 2;
// The system installer, under either bitness. Anchored to \Windows\ so a copy an intruder dropped
// elsewhere and named msiexec.exe is not the installer.
const SYSTEM_MSIEXEC = /^[a-z]:[\\/]windows[\\/](?:system32|syswow64)[\\/]msiexec\.exe$/i;
// The collector's own install root — the 64-bit MSI's folder, which an intruder cannot supply
// without admin (#1486: never the (x86) folder) — holding the client exe. Traversal is refused
// separately: a prefix match on a path holding `..` proves nothing.
const COLLECTOR_INSTALL_ROOT = /^[a-z]:[\\/]program files[\\/]velociraptor[\\/]/i;
const COLLECTOR_INSTALL_EXE = new RegExp(`${COLLECTOR_INSTALL_ROOT.source}velociraptor\\.exe$`, "i");
// The tree the client unpacks an artifact's tools into (`\Tools\tmp<digits>\…`), as a token INSIDE a
// command line: preceded by a quote, a space or the start, so `import-module "C:\Program Files\
// Velociraptor\Tools\tmp…\PersistenceSniper.psm1"` is found and `C:\ProgramData\Velociraptor\Tools\`
// is not (rule 2c). Runs to the closing quote / whitespace so traversal inside the token is visible.
const COLLECTOR_TOOLS_ARG =
  /(?:^|[\s"'])([a-z]:[\\/]program files[\\/]velociraptor[\\/]tools[\\/][^"'\s]*)/gi;
const PATH_TRAVERSAL = /(?:^|[\\/])\.\.(?:[\\/]|$)/;
// The identity the client runs its artifacts under, as Sysmon renders the token's account: the only
// two spellings LocalSystem produces (SYSTEM is a reserved name no user or domain account can take).
const SYSTEM_ACCOUNT = /^(?:NT AUTHORITY|WORKGROUP)\\SYSTEM$/i;
// The client MSI as Velociraptor publishes it: `velociraptor-<version>[-suffix].msi`, or the bare
// `velociraptor.msi` an analyst renamed it to.
const COLLECTOR_MSI = /(?:^|[\\/\s"'])velociraptor(?:-[^\s"'\\/]*)?\.msi(?=$|[\s"'])/i;
const URL_HOST = /\bhttps?:\/\/(?:[^\s/?#@"']*@)?(\[[^\]\s]+\]|[^\s/?#:"']+)/gi;
// The api_client.yaml line the Velociraptor integration connects with. A YAML scalar; quotes optional.
const API_CONNECTION_STRING = /^\s*api_connection_string:\s*["']?([^\s"'#]+)/m;
// Addresses that name the host itself or no host at all. `new URL` has already canonicalised the
// configured spelling (`127.1` → 127.0.0.1, `[0:0:0:0:0:0:0:1]` → ::1, `[::ffff:127.0.0.1]` →
// ::ffff:7f00:1); the raw IPv4-mapped form is listed as well for a caller that skipped that step.
const LOCAL_HOST_NAMES = new Set(["localhost", "localhost.", "::1", "::", "0.0.0.0", "::ffff:7f00:1"]);
// Both spellings of IPv4-mapped 127/8: dotted, and the hex form `new URL` canonicalises it to (`::ffff:7f00:2`).
const LOOPBACK_V4 = /^(?:::ffff:)?127\.\d{1,3}\.\d{1,3}\.\d{1,3}$|^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/i;
// Hayabusa's key for each Windows-mapper key this file reads (hayabusaImport.ts renders the detail
// fields under Hayabusa's own aliases). A key with no entry is looked up under its own name.
const HAYABUSA_PREFIX = /^(?:Velociraptor )?Hayabusa: /;
const HAYABUSA_KEY: Readonly<Record<string, readonly string[]>> = {
  Image: ["Proc"],
  NewProcessName: ["Proc"],
  SourceImage: ["SrcProc"],
  CommandLine: ["Cmdline"],
  ImagePath: ["Path"],
  ServiceFileName: ["Path"],
  DestinationIp: ["TgtIP", "DstIP"],
  DestinationHostname: ["TgtHost", "DstHost"],
};

// ───────────────────────────── configuration ─────────────────────────────

// The host of a URL as configured or written, lower-cased, brackets off an IPv6 literal, trailing
// dot off a name, IPv6 compressed the way `new URL` does it — so a configured host and an event's
// spelling of the same host compare equal. A value without a scheme (`velo:8889`) is read as a
// host:port. Returns "" for anything unparseable.
function urlHost(value: string): string {
  const s = value.trim();
  if (!s) return "";
  // A bare IPv6 literal (Sysmon renders DestinationIp without brackets) must be bracketed to parse.
  for (const candidate of isIP(s) === 6 ? [`https://[${s}]`] : [s, `https://${s}`]) {
    try {
      const host = new URL(candidate).hostname.toLowerCase();
      if (host) return host.replace(/^\[|\]$/g, "").replace(/\.$/, "");
    } catch {
      /* try the next spelling */
    }
  }
  return "";
}

// api_connection_string from the api_client config, when the file is named and readable. A missing
// or unreadable file is not an error here — the integration reports that on its own surface.
function apiConfigHost(path: string): string {
  if (!path.trim()) return "";
  try {
    const text = readFileSync(path.trim(), "utf8");
    const m = API_CONNECTION_STRING.exec(text);
    return m ? urlHost(m[1]) : "";
  } catch {
    return "";
  }
}

/**
 * Is this host the machine itself (loopback) or no machine at all (unspecified)? Such an address in
 * the configuration names where the Companion runs, not where the clients connect, so it is never
 * the collector server (#1471). Brackets and case are ignored.
 */
export function isLocalOrUnspecifiedHost(host: string): boolean {
  const h = host
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  return LOCAL_HOST_NAMES.has(h) || LOOPBACK_V4.test(h);
}

/**
 * The analyst's Velociraptor server host(s): the GUI URL host and the `api_connection_string` host
 * (from the API config file) of every server set, as composition registered them. Read at call time,
 * so an edited set is seen without a restart. Lower-cased, de-duplicated, and never loopback: a
 * `localhost` GUI URL or a `127.0.0.1:8001` api_connection_string yields nothing, so rule 1 stays
 * inert instead of matching every host's own loopback traffic.
 */
export function configuredCollectorServers(endpoints: CollectorEndpoint[] = collectorEndpoints()): string[] {
  const hosts = endpoints.flatMap((e) => [urlHost(e.guiUrl ?? ""), apiConfigHost(e.apiConfigPath ?? "")]);
  return [...new Set(hosts.filter((h) => h && !isLocalOrUnspecifiedHost(h)))];
}

export function loadCollectorInfrastructure(
  endpoints: CollectorEndpoint[] = collectorEndpoints(),
): CollectorInfrastructure {
  return { servers: new Set(configuredCollectorServers(endpoints)) };
}

// ───────────────────────────── description fields ─────────────────────────────

// One `Key=value` field as the Windows mapper renders it: fields joined by " - ", the value running
// to the next ` - Key=` field or to the ` @ host` tail. Case-insensitive on the key. A `foo=bar`
// inside a command line is not a field boundary — only the " - " join is.
function mapperField(description: string, key: string): string {
  const re = new RegExp(`(?:^|\\s-\\s)${key}=(.*?)(?=\\s-\\s[A-Z][A-Za-z]*=|\\s@\\s\\S+$|$)`, "i");
  const m = re.exec(description);
  return m ? m[1].trim() : "";
}

// The same field as Hayabusa renders it (#1471): `— Key=value Key=value … @ host`, joined by ONE
// space under Hayabusa's own key names, so the value runs to the next ` Key=` token or the tail. A
// `Key=` token inside a value does cut it, which is why rules 1 and 2 prefer the structured
// commandLine / dstIp the Hayabusa importer sets; the acting image is a path and holds no such token.
function hayabusaField(description: string, key: string): string {
  for (const alias of HAYABUSA_KEY[key] ?? [key]) {
    const re = new RegExp(`(?:^|\\s)${alias}=(.*?)(?=\\s[A-Za-z]+=|\\s@\\s\\S+$|$)`, "i");
    const m = re.exec(description);
    if (m) return m[1].trim();
  }
  return "";
}

// A rendered field by its Windows-mapper key, read in the shape the row's importer produced.
export function descriptionField(description: string, key: string): string {
  return HAYABUSA_PREFIX.test(description) ? hayabusaField(description, key) : mapperField(description, key);
}

// The event number a row states: the FIRST in its text. A later one is inside a value, such as a
// command (#4260). The Windows mapper renders `(EID N)`, Hayabusa `(EID N <channel>)` or `(EID ? …)`.
const STATED_EID = /\(EID (\d+|\?)/;
function statedEid(m: MappedEvent): number {
  return Number(STATED_EID.exec(m.description)?.[1] ?? NaN);
}

function isWindowsMapped(m: MappedEvent): boolean {
  return m.canonical?.producer?.importer === "windows-event";
}

// PowerShell's own records of command text: pipeline details (800, 4103) and script blocks (4104).
const COMMAND_TEXT_EIDS: ReadonlySet<number> = new Set([800, 4103, 4104]);

// Can the text of this row hold the fields of a process or service (#4260)? A row of the Windows
// mapper that names an image has it in a structured field too; a command record has none. That also
// covers a record whose label, before the event number, is the first line of its message.
function hasImageFields(m: MappedEvent): boolean {
  if (COMMAND_TEXT_EIDS.has(statedEid(m))) return false;
  if (!isWindowsMapped(m)) return true;
  const { event, process } = m.canonical!;
  return Boolean(m.path || m.processName || process?.executable || event.type === "start");
}

// The process a row is about, by its two spellings (Sysmon Image, Security 4688 NewProcessName). A
// process start of the Windows mapper answers with its own field: 4688 renders the command line first,
// and the command can imitate either spelling (#4260).
function imagePath(m: MappedEvent): string {
  const rendered =
    descriptionField(m.description, "Image") || descriptionField(m.description, "NewProcessName");
  if (!isWindowsMapped(m) || m.canonical?.event?.type !== "start") return rendered;
  return rendered && (m.canonical.process?.executable?.trim() ?? "");
}

// A process-creation row: the mapper sets commandLine / processName only for a process row; a row
// from another importer shows the same fact by rendering a CommandLine field or the process EID
// (Sysmon 1, Security 4688).
const PROCESS_CREATE_EIDS: ReadonlySet<number> = new Set([1, 4688]);
export function isProcessRow(m: MappedEvent): boolean {
  if (!hasImageFields(m)) return false;
  return (
    Boolean(m.commandLine || m.processName) ||
    /(?:^|\s-\s)CommandLine=/i.test(m.description) ||
    PROCESS_CREATE_EIDS.has(statedEid(m))
  );
}

// A process-SHAPED row — one whose Image is the process that acted: process create (1 / 4688),
// network connection (3), process access (10), file create (11). The Image of a file or registry
// event is still the acting process, but those are read by other overlays; this list is what the
// real collection showed graded High.
const PROCESS_ACCESS_EID = 10;
const PROCESS_SHAPED_EIDS: ReadonlySet<number> = new Set([1, 3, PROCESS_ACCESS_EID, 11, 22, 4688]);
function isProcessShapedRow(m: MappedEvent): boolean {
  return isProcessRow(m) || (hasImageFields(m) && PROCESS_SHAPED_EIDS.has(statedEid(m)));
}

// The ACTING process of a process-shaped row: Image (Sysmon 1/3/11/22), SourceImage (Sysmon 10) or
// NewProcessName (4688). Never TargetImage — that is the process acted UPON, and an intruder's tool
// opening lsass is not the collector because lsass is not under the collector's root either way.
function actingImagePath(m: MappedEvent): string {
  const image = imagePath(m);
  if (image || statedEid(m) !== PROCESS_ACCESS_EID) return image;
  return descriptionField(m.description, "SourceImage");
}

// ───────────────────────────── rules ─────────────────────────────

// The connection a row names, as ONE endpoint in up to three spellings: the structured `dstIp` and
// the rendered `DestinationIp` / `DestinationHostname` fields. Canonicalised like the configuration;
// the empty and `-` spellings dropped.
function endpointHosts(m: MappedEvent): string[] {
  return [
    m.dstIp ?? "",
    descriptionField(m.description, "DestinationIp"),
    descriptionField(m.description, "DestinationHostname"),
  ]
    .map(canonicalHost)
    .filter((h) => h !== "");
}

// The host of every URL the row carries — the structured command line (whole, where the importer
// keeps it: Hayabusa renders six fields cut at 120 chars) and the rendered description.
function urlHosts(m: MappedEvent): string[] {
  const hosts = new Set<string>();
  for (const text of [m.commandLine ?? "", m.description])
    for (const u of text.matchAll(URL_HOST)) {
      const h = canonicalHost(u[1]);
      if (h) hosts.add(h);
    }
  return [...hosts];
}

function canonicalHost(value: string): string {
  const s = value.trim();
  return s === "" || s === "-" ? "" : urlHost(s);
}

/**
 * Rule 1 — does this row's DESTINATION name the configured Velociraptor server?
 *
 * Destinations: the structured `dstIp`, the rendered `DestinationIp` / `DestinationHostname` fields,
 * and the host of any URL in the command line or description (the download command names the server
 * there). Never the address as free text — the same digits in a message body are not a destination
 * claim.
 */
export function isCollectorServerDestination(m: MappedEvent, infra: CollectorInfrastructure): boolean {
  if (infra.servers.size === 0) return false;
  return [...endpointHosts(m), ...urlHosts(m)].some((h) => infra.servers.has(h));
}

/**
 * Rule 1b — does this row name a destination that is NOT a configured server (#1486)? A refusal,
 * never a demotion: `annotateCollectorDeployment` lets it veto rules 2, 2b and 2c, so a genuine
 * Velociraptor an intruder put under the install root — which phones their server, not ours —
 * keeps its grade.
 *
 *   - Nothing configured ⇒ false: nothing to compare with (loopback-only counts as nothing, #1471).
 *   - The connection's own fields are one endpoint: foreign when none of its spellings is a
 *     configured server (Sysmon renders the IP and its reverse name for the same connection — if
 *     either is ours, the connection is ours).
 *   - Each URL is judged alone: one foreign URL makes the row foreign, whatever else sits beside it.
 *   - A row that names no destination (EID 1/10/11, a file write, a DNS query) ⇒ false.
 *
 * FAILS CLOSED: a name-configured server against an IP-only row is not proven ours, so the row
 * keeps its grade. That can leave a legitimate collector's connections at their grade on a
 * network with no reverse DNS; the fix is to configure the server by the address the clients use.
 * The alternative — demoting whatever the folder holds when the address cannot be checked — is
 * exactly the gap this rule closes.
 */
export function isForeignDestination(m: MappedEvent, infra: CollectorInfrastructure): boolean {
  if (infra.servers.size === 0) return false;
  const ours = (h: string): boolean => infra.servers.has(h);
  const endpoint = endpointHosts(m);
  return (endpoint.length > 0 && !endpoint.some(ours)) || urlHosts(m).some((h) => !ours(h));
}

/**
 * Rule 2 — is this a process-creation row for the collector's own install?
 *
 * Either the client exe under its install root (the service start the MSI performs, the client
 * itself), or the SYSTEM `msiexec.exe` — under \Windows\System32 or \SysWOW64, the same anchor rule 3
 * uses — installing a `velociraptor*.msi`. A `velociraptor.exe` anywhere else is a name an intruder
 * picks, and so is an `msiexec.exe` anywhere else (#1471): a copy in `C:\Users\Public\` installing
 * its own `velociraptor.msi` is T1218.007, not the collector arriving. The MSI path itself is not
 * anchored — an analyst downloads it anywhere; the installer is what an intruder cannot supply.
 */
export function isCollectorInstallBinary(m: MappedEvent): boolean {
  if (isCollectorServiceInstall(m)) return true;
  if (!isProcessRow(m)) return false;
  const image = imagePath(m);
  if (PATH_TRAVERSAL.test(image)) return false;
  if (COLLECTOR_INSTALL_EXE.test(image)) return true;
  if (!SYSTEM_MSIEXEC.test(image)) return false;
  const cmd = m.commandLine || descriptionField(m.description, "CommandLine");
  return COLLECTOR_MSI.test(cmd);
}

// The MSI registers the client as a service, which Windows logs as System 7045 (or Security 4697)
// with the binary in ImagePath — quoted, as the installer writes it. The PATH is the test, never the
// service name: "Velociraptor Service" is a string anyone can register.
const SERVICE_INSTALL_EIDS: ReadonlySet<number> = new Set([7045, 4697]);
function isCollectorServiceInstall(m: MappedEvent): boolean {
  if (!hasImageFields(m) || !SERVICE_INSTALL_EIDS.has(statedEid(m))) return false;
  const raw =
    descriptionField(m.description, "ImagePath") || descriptionField(m.description, "ServiceFileName");
  const image = raw.replace(/^"([^"]*)".*$/, "$1").trim();
  return !PATH_TRAVERSAL.test(image) && COLLECTOR_INSTALL_EXE.test(image);
}

/**
 * Rule 2b — is this the collector's own FOOTPRINT: a tool the Velociraptor client ran out of its
 * install root?
 *
 * Velociraptor unpacks the tools an artifact needs under `\Program Files\Velociraptor\Tools\tmp*\`
 * and runs them as SYSTEM — THOR opens every process including lsass (Sysmon EID 10, SeDebugPrivilege),
 * Hayabusa reads every log, both connect out. On a real collection 24 of those rows graded High and
 * became an "LSASS access" lead the AI later had to dismiss. The ACTING image is what is tested,
 * root-anchored like isDetectionToolLocation and with traversal refused: `thor64-lite.exe` under
 * `C:\Users\Public\` is a name an intruder picks, and so is a `\Velociraptor\` directory anywhere
 * but Program Files. The client exe's own process-create and service registration are rule 2's
 * (install note, applied first); its other rows — the DNS query for its server (EID 22), its
 * connections, the files it writes — land here with everything else under the root.
 */
export function isCollectorFootprint(m: MappedEvent): boolean {
  if (!isProcessShapedRow(m)) return false;
  const image = actingImagePath(m);
  if (!image || PATH_TRAVERSAL.test(image)) return false;
  return COLLECTOR_INSTALL_ROOT.test(image);
}

/**
 * Rule 2c — is this a process the Velociraptor client ITSELF started to run one of its artifacts?
 *
 * Windows.Forensics.PersistenceSniper makes the client spawn the SYSTEM `powershell.exe` with
 * `import-module "<install root>\Tools\tmp…\PersistenceSniper\PersistenceSniper.psm1"`. The
 * acting image is System32\powershell.exe, so rule 2b never sees it, and on a real collection the
 * Sigma "Change PowerShell Policies" / "Non Interactive PowerShell" hits on that one launch became a
 * High finding that the collector had been hijacked (#1477). Two facts, BOTH required:
 *
 *   - the PARENT executable is the collector exe under its install root — Sysmon recorded that path
 *     from the parent's own image, so the child could not choose it (read from the canonical
 *     envelope the Windows mapper builds, else the rendered ParentImage field); and
 *   - the COMMAND LINE names a file under the collector's Tools tree, root-anchored like rule 2b and
 *     with traversal refused.
 *
 * Parent alone is provenance, not enough: an artifact the analyst did not intend, or a server that
 * is not theirs, can make the client run anything, so a collector child with an ordinary command
 * line keeps its grade (the ParentProc negative in the tests). A Tools path alone is a string anyone
 * can type. And a parent can be CHOSEN: Windows lets a creator name another process as the parent
 * (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS) and Sysmon records the chosen one — but naming the
 * collector's SYSTEM process as parent needs a handle to it, which needs SYSTEM. So the row must
 * also run as SYSTEM (the Sysmon `User` field, read from the canonical actor), the identity the
 * client runs its artifacts under — the same bound isDetectionToolScript rests on: an intruder
 * already at SYSTEM can satisfy every predicate, and has better ways to be quiet than this.
 * Children of the spawned process are NOT covered — that needs process-GUID lineage across rows,
 * which this per-row seam does not have. Never lowers a Critical, the bound isDetectionToolScript
 * keeps for the same module's script blocks.
 */
export function isCollectorSpawn(m: MappedEvent): boolean {
  if (!isCollectorParentedSystemProcess(m)) return false;
  for (const hit of commandLineOf(m).matchAll(COLLECTOR_TOOLS_ARG))
    if (!PATH_TRAVERSAL.test(hit[1])) return true;
  return false;
}

/**
 * Rule 2d — is this ANY process the Velociraptor client started as SYSTEM (#1593)?
 *
 * Rule 2c needs a Tools-tree file on the command line, so it reaches only the artifacts that unpack a
 * tool. Artifacts that run an inline script do not: on INC-2026-005 the client's `klist`-to-JSON
 * collection (`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "…klist
 * sessions…"`) graded High as "Potential PowerShell Command Line Obfuscation". This rule keeps every
 * other fact rule 2c rests on — a process row, run as SYSTEM, the parent exe under the install root
 * with traversal refused — and the callers keep the foreign-destination veto (#1486) and the
 * Critical floor. Two bounds replace the Tools path:
 *
 *   - A command line with STRONG tradecraft is refused: the STRONG_CMD markers (Mimikatz, lsadump, a
 *     log clear, a hive save, …) and every strong rule of the importer's tradecraft tables (Defender
 *     tampering, recovery inhibition, a remote scriptlet, …). A hijacked collector or an artifact the analyst did not intend can make the client run
 *     anything; this keeps the loudest of those at their grade.
 *   - The row is claimed ALONE. It is not a spawn for the GUID / pid lineage (#1488, #1500): only a
 *     rule 2c spawn — proved by the Tools path — vouches for its children and script blocks. So an
 *     ordinary-looking child that launches something worse does not carry the grandchild to Info.
 */
export function isCollectorServiceChild(m: MappedEvent): boolean {
  if (!isCollectorParentedSystemProcess(m)) return false;
  const image = imagePath(m);
  const cmd = commandLineOf(m);
  if (commandCandidates(image, cmd).some((c) => STRONG_CMD.test(c))) return false;
  return tradecraftSignal(image, cmd)?.weight !== "strong";
}

/**
 * Rule 2e — the ONE inline artifact whose children are the collector's too (#1699).
 *
 * Rule 2d claims an inline-script row alone, and that stays the rule. One artifact needs more: the
 * client's klist collection captures `(& klist sessions 2>&1 | Out-String)` (or a bare `klist`) and
 * then runs `cmd.exe /c "klist -li 0x<session>"` per logon session. On INC-2026-014 that cmd.exe child
 * stayed Medium and synthesis reported "Kerberos ticket enumeration" in the attacker path.
 *
 * isCollectorKlistScript marks the script that may seed that lineage; isKlistSessionCommand is the
 * only thing it may claim. collectorChildren.ts joins the two by process GUID alone. Both halves are
 * exact: the system-directory binaries (a same-named copy in a writable folder is refused), and the
 * whole argument list with the executable token removed — one extra argument, redirection or chained
 * command and the row keeps its grade.
 */
const KLIST_CAPTURES = [
  /\(\s*&\s*klist\s+sessions\s+2>&1\s*\|\s*out-string\s*\)/i,
  /\(\s*&\s*klist\s+2>&1\s*\|\s*out-string\s*\)/i,
];
const POWERSHELL_IMAGE = /\\windowspowershell\\v1\.0\\powershell\.exe$/i;
const SYSTEM_KLIST = /^[a-z]:\\windows\\(?:system32|syswow64)\\klist\.exe$/i;
const SYSTEM_CMD = /^[a-z]:\\windows\\(?:system32|syswow64)\\cmd\.exe$/i;
const SESSION = String.raw`(?:sessions|-li\s+0x[0-9a-f]{1,16})`;
const KLIST_ARGS = new RegExp(`^${SESSION}?$`, "i");
const CMD_KLIST_ARGS = new RegExp(`^/c\\s+("?)klist(?:\\.exe)?\\s+${SESSION}\\1$`, "i");

/** Is this the client's inline klist collection, already claimed by rule 2d? */
export function isCollectorKlistScript(m: MappedEvent): boolean {
  if (!isCollectorServiceChild(m) || !POWERSHELL_IMAGE.test(processImage(m))) return false;
  const cmd = commandLineOf(m);
  return KLIST_CAPTURES.some((re) => re.test(cmd));
}

/** Is this row exactly one of the klist commands that collection runs, from the system directory? */
export function isKlistSessionCommand(m: MappedEvent): boolean {
  if (!isProcessRow(m)) return false;
  const image = processImage(m);
  const args = argsAfterExecutable(commandLineOf(m));
  if (SYSTEM_KLIST.test(image)) return KLIST_ARGS.test(args);
  if (SYSTEM_CMD.test(image)) return CMD_KLIST_ARGS.test(args);
  return false;
}

function processImage(m: MappedEvent): string {
  return (m.canonical?.process?.executable ?? "").trim() || imagePath(m).trim();
}

// The arguments after the executable token: a quoted path, a bare word, or the mapper's "…" elision
// of argv[0]. The image is judged separately, so the token itself carries no trust.
function argsAfterExecutable(commandLine: string): string {
  const cmd = commandLine.trim();
  if (cmd.startsWith("\u2026")) return cmd.slice(1).trim();
  if (cmd.startsWith('"')) {
    const end = cmd.indexOf('"', 1);
    return end < 0 ? "" : cmd.slice(end + 1).trim();
  }
  const space = cmd.search(/\s/);
  return space < 0 ? "" : cmd.slice(space).trim();
}

function commandLineOf(m: MappedEvent): string {
  return m.commandLine || descriptionField(m.description, "CommandLine");
}

// Rules 2c and 2d: a process row, run as SYSTEM, whose parent is the collector exe under its root.
function isCollectorParentedSystemProcess(m: MappedEvent): boolean {
  if (!isProcessRow(m)) return false;
  // The Windows mapper puts both in structured fields, so its text is not asked (#4260).
  const rendered = (key: string): string => (isWindowsMapped(m) ? "" : descriptionField(m.description, key));
  if (!SYSTEM_ACCOUNT.test(m.canonical?.actor?.name ?? rendered("User"))) return false;
  const parent = m.canonical?.process?.parent?.executable?.trim() || rendered("ParentImage");
  return !!parent && !PATH_TRAVERSAL.test(parent) && COLLECTOR_INSTALL_EXE.test(parent);
}

/**
 * Rule 3 — is this a Sysmon EID 2 (file creation time changed) written by the system msiexec.exe?
 *
 * Windows Installer sets the creation time of every file it lays down to the time recorded in the
 * package, so this event is the installer's ordinary footprint on ANY MSI install — not timestomping.
 * Independent of Velociraptor being configured. The creating process is the whole test: the same
 * event from powershell.exe, or from an msiexec.exe outside \Windows\System32\, is untouched.
 */
export function isMsiexecCreationTimeChange(m: MappedEvent): boolean {
  if (!hasImageFields(m) || statedEid(m) !== CREATION_TIME_CHANGED_EID) return false;
  return SYSTEM_MSIEXEC.test(imagePath(m));
}

// ───────────────────────────── application ─────────────────────────────

function appendNote(m: MappedEvent, note: string): void {
  if (!m.description.endsWith(note)) m.description = `${m.description}${note}`;
}

/** Apply the rules to ONE mapped row, in place. Idempotent. */
export function annotateCollectorDeployment(m: MappedEvent, infra: CollectorInfrastructure): void {
  if (isMsiexecCreationTimeChange(m)) {
    m.mitre = m.mitre.filter((t) => t !== TIMESTOMP_TECHNIQUE);
    appendNote(m, MSI_TIME_CHANGE_NOTE);
    return;
  }
  // Rules 2, 2b and 2c rest on the install root; a destination that is not ours overrides the
  // root (#1486). A row refused here cannot then match rule 1: rule 1 needs a configured host in
  // the row, the refusal needs one that is not.
  const foreign = isForeignDestination(m, infra);
  if (isCollectorInstallBinary(m)) {
    if (!foreign) gradeAsCollector(m, DEPLOYMENT_INSTALL_NOTE);
    return;
  }
  if (isCollectorSpawn(m)) {
    if (!foreign && m.severity !== "Critical") gradeAsCollector(m, SPAWN_NOTE);
    return;
  }
  if (isCollectorServiceChild(m)) {
    if (!foreign && m.severity !== "Critical") gradeAsCollector(m, SERVICE_CHILD_NOTE);
    return;
  }
  if (isCollectorFootprint(m)) {
    if (!foreign) gradeAsCollector(m, FOOTPRINT_NOTE);
    return;
  }
  if (isCollectorServerDestination(m, infra)) gradeAsCollector(m, DEPLOYMENT_DOWNLOAD_NOTE);
}

// Info, the note, and the structured origin the rest of the pipeline reads (#1477): the post-import
// tagger never raises a collector-origin row, so a demotion made here survives the tagger's own
// match on the same message — which is how THOR's lsass access and this file's other demotions
// used to come back as High.
function gradeAsCollector(m: MappedEvent, note: string): void {
  m.severity = "Info";
  m.origin = "collector";
  appendNote(m, note);
}

/** Apply the rules to every row, in place, reading the configuration once. */
export function applyCollectorDeployment(
  events: MappedEvent[],
  infra: CollectorInfrastructure = loadCollectorInfrastructure(),
): void {
  for (const m of events) annotateCollectorDeployment(m, infra);
}
