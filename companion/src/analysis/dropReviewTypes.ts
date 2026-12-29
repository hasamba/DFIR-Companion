/**
 * The log types a large drop is reviewed by (#4334), with the advice for each and its reason. Fixed rules, no
 * AI. The advice says what to import first; it never says that a file has no value. Pure data: how a file is
 * recognised is in dropReviewClassify.ts.
 */

/** import: all of it now. part: some files first (time, host or workload). later: it waits. */
export type DropAdvice = "import" | "part" | "later";

export interface DropReviewType {
  id: string;
  label: string;
  advice: DropAdvice;
  reason: string;
  /** What to pick when only a part is imported first. */
  first?: string;
  /** Shown for a type no importer reads yet. */
  notImported?: string;
  /** Its files are decided together: a part of them would import wrongly. */
  whole?: true;
}

const imp = (id: string, label: string, reason: string): DropReviewType => ({
  ...{ id, label, reason },
  advice: "import",
});
const part = (id: string, label: string, reason: string, first: string): DropReviewType => ({
  ...{ id, label, reason, first },
  advice: "part",
});
const later = (id: string, label: string, reason: string, notImported?: string): DropReviewType => ({
  ...{ id, label, reason },
  advice: "later",
  ...(notImported ? { notImported } : {}),
});

const NEEDS_TOOL = "Companion does not read this file itself";

/** In the order the card shows them. */
export const DROP_REVIEW_TYPES = [
  imp("alerts", "Alerts and incidents", "Leads to start from"),
  imp("cloud-audit", "Cloud audit and activity", "Shows who changed what"),
  imp("signins", "Sign-ins and directory audit", "Shows account use and changes"),
  imp("m365", "Microsoft 365 audit", "Shows mail and file activity"),
  imp("mail", "Mail delivery", "Can show the first phishing mail"),
  imp("graph", "Microsoft Graph activity", "Shows the calls that users and apps made"),
  imp("endpoint", "Endpoint events", "Shows what ran on each host"),
  imp("windows", "Windows event logs", "Shows logons and commands"),
  imp("pstranscript", "PowerShell transcripts", "Shows commands and their output"),
  imp("linux", "Linux security logs", "Shows logons and commands"),
  imp("syslog", "Other syslog", "Can hold logon failures and service changes"),
  imp("k8s", "Kubernetes audit and events", "Shows access to the cluster and what started in it"),
  imp("database", "Database audit", "Shows logons and queries"),
  imp("firewall", "Firewall and WAF decisions", "Shows blocked and detected attempts"),
  imp("storage", "Storage access", "Needed to check for data theft"),
  imp(
    "netalerts",
    "Network alerts",
    "Leads to start from. A sample with no alert does not show that the file has none",
  ),
  { ...imp("velo-hunt", "Velociraptor hunt folder", "Often the main evidence of a host"), whole: true },
  imp("triage", "Host triage collections", "Often the main evidence of a host"),
  imp(
    "archives",
    "Archives (not opened)",
    "Not opened for this review. Triage collections often arrive as archives",
  ),
  imp("tools", "Analysis tool output", "Results of a tool that already looked at the evidence"),
  imp("settings", "Security settings", "Can show how an attacker stays in"),
  imp("screenshots", "Screenshots", "Pictures that somebody chose to keep"),
  part(
    "web",
    "Web and gateway access",
    "Can show the first access. Most requests are routine",
    "Import the suspected days first",
  ),
  part("proxy", "Proxy", "Can show downloads and control traffic", "Import the suspected days first"),
  part(
    "flows",
    "Network flows",
    "Can be the only trace of movement between hosts, or of data that left",
    "Import the suspected days first",
  ),
  part(
    "zeek",
    "Zeek logs",
    "Can be the only trace of movement between hosts, or of data that left",
    "Import the logs of one time period together",
  ),
  part("dns", "DNS queries", "Can give the first bad domain or host", "Import the suspected days first"),
  part(
    "container",
    "Container output",
    "Mostly routine, but can hold an attacker's commands",
    "Import the suspected workloads first",
  ),
  later("health", "Agent health and metrics", "About the sensor. Look at it when a host stops sending logs"),
  later(
    "inventory",
    "Inventory",
    "A state at one time, not events",
    "Companion does not import resource lists",
  ),
  later("pcap", "Packet captures", "Needs a tool such as Suricata. Import its output", NEEDS_TOOL),
  later("disk", "Memory and disk images", "Needs a forensic tool. Import its output", NEEDS_TOOL),
  later(
    "records",
    "Collection records",
    "Not evidence of the attack. Read them first: they show what the collection does not hold",
  ),
  imp("mixed", "Mixed or unknown", "Not known, so not set aside"),
] as const satisfies readonly DropReviewType[];

export type DropTypeId = (typeof DROP_REVIEW_TYPES)[number]["id"];

const BY_ID = new Map<string, DropReviewType>(DROP_REVIEW_TYPES.map((t) => [t.id, t]));

/** The type of an id; one a newer or older version stored reads as Mixed or unknown. */
export const dropReviewType = (id: string): DropReviewType => BY_ID.get(id) ?? BY_ID.get("mixed")!;

/** Below this many bytes a "part first" type is small enough to import whole. */
export const PART_FIRST_MIN_BYTES = 256 * 1024 * 1024;

export const adviceFor = (id: string, bytes: number): DropAdvice => {
  const { advice } = dropReviewType(id);
  return advice === "part" && bytes < PART_FIRST_MIN_BYTES ? "import" : advice;
};

/** The types that show account, admin or host activity: with none of them, the others matter more. */
const AUDIT_TYPES: ReadonlySet<string> = new Set([
  ...["alerts", "cloud-audit", "signins", "m365", "graph", "endpoint", "windows", "pstranscript", "linux"],
  ...["k8s", "velo-hunt", "triage"],
]);

/** True when no file of the drop was sampled as an audit log or an endpoint log. */
export const lacksAuditLogs = (types: Iterable<string>): boolean =>
  ![...types].some((t) => AUDIT_TYPES.has(t));
