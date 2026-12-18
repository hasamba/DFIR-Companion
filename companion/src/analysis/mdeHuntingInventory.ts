import type { MappedEvent } from "./siemImport.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { field, jsonArray, MDE_HUNTING_SOURCE, plainText, readField, shown } from "./mdeHuntingFields.js";
import type { AhInventoryTable } from "./mdeHuntingTables.js";
import { normalizeTimeOrEmpty } from "./undatedTime.js";

// Defender XDR advanced-hunting inventory tables (#3688): DeviceInfo, DeviceNetworkInfo,
// DeviceFileCertificateInfo, DeviceTvm*, IdentityInfo, IdentityAccountInfo. They are reference
// data — periodic snapshots of what a device or account looks like — not events.
//
// Each row becomes an Info row. Info never reaches the forensic timeline (CLAUDE.md §7), so these
// land only in the analyst's super-timeline, where they can be searched ("what IPs did host X have",
// "who signed this file"). Rows are aggregated on their content without the time, so the same
// snapshot repeated every hour is one counted row. No IOCs: a device's own public IP or a signed
// file's hash is inventory, not an indicator.

type Row = Record<string, unknown>;

const DESCRIPTION_MAX = 600;
const VALUE_MAX = 160;

type Detail = [caption: string, read: (row: Row) => string];

interface InventorySpec {
  label: string;
  subject: (row: Row) => string;
  details: readonly Detail[];
  /** Device tables name the host as the row's asset. */
  device: boolean;
}

const f = (name: string) => (row: Row) => field(row, name);
const yesNo = (name: string) => (row: Row) => {
  const v = field(row, name).toLowerCase();
  if (v === "1" || v === "true") return "yes";
  if (v === "0" || v === "false") return "no";
  return v;
};
/** The `key` member of each object in a JSON-array column (`[{"IPAddress":"…"}]` → "…, …"). */
const members =
  (name: string, ...keys: string[]) =>
  (row: Row): string =>
    jsonArray(readField(row, name))
      .map((item) => {
        if (typeof item !== "object" || item === null) return plainText(item);
        const rec = item as Row;
        return keys
          .map((k) => plainText(rec[k]))
          .filter(Boolean)
          .join("\\");
      })
      .filter(Boolean)
      .join(", ");

const UNTRUSTED = (row: Row): boolean => yesNo("IsSigned")(row) === "no" || yesNo("IsTrusted")(row) === "no";

const SPECS: Readonly<Record<AhInventoryTable, InventorySpec>> = {
  DeviceInfo: {
    label: "Device inventory",
    subject: f("DeviceName"),
    device: true,
    details: [
      [
        "OS",
        (r) => [field(r, "OSPlatform"), field(r, "OSVersion"), field(r, "OSBuild")].filter(Boolean).join(" "),
      ],
      ["type", f("DeviceType")],
      ["onboarding", f("OnboardingStatus")],
      ["sensor", f("SensorHealthState")],
      ["exposure", f("ExposureLevel")],
      ["public IP", f("PublicIP")],
      ["logged-on users", members("LoggedOnUsers", "DomainName", "UserName")],
    ],
  },
  DeviceNetworkInfo: {
    label: "Device network inventory",
    subject: f("DeviceName"),
    device: true,
    details: [
      ["adapter", f("NetworkAdapterName")],
      ["status", f("NetworkAdapterStatus")],
      ["MAC", f("MacAddress")],
      ["IPs", members("IPAddresses", "IPAddress")],
      ["gateways", f("DefaultGateways")],
      ["networks", members("ConnectedNetworks", "Name")],
    ],
  },
  DeviceFileCertificateInfo: {
    label: "File signature inventory",
    subject: f("DeviceName"),
    device: true,
    details: [
      ["signer", f("Signer")],
      ["issuer", f("Issuer")],
      ["signed", yesNo("IsSigned")],
      ["trusted", yesNo("IsTrusted")],
      // A trusted signature groups by signer; an unsigned or untrusted file keeps its own row.
      ["sha1", (r) => (UNTRUSTED(r) ? field(r, "SHA1") : "")],
    ],
  },
  DeviceTvmSecureConfigurationAssessment: {
    label: "Secure configuration assessment",
    subject: f("DeviceName"),
    device: true,
    details: [
      ["configuration", f("ConfigurationId")],
      [
        "category",
        (r) =>
          [field(r, "ConfigurationCategory"), field(r, "ConfigurationSubcategory")]
            .filter(Boolean)
            .join(" / "),
      ],
      ["compliant", yesNo("IsCompliant")],
      ["applicable", yesNo("IsApplicable")],
      ["impact", f("ConfigurationImpact")],
    ],
  },
  DeviceTvmInfoGathering: {
    label: "Vulnerability-management inventory",
    subject: f("DeviceName"),
    device: true,
    details: [["OS", f("OSPlatform")]],
  },
  IdentityInfo: {
    label: "Identity inventory",
    subject: (r) => field(r, "AccountUpn") || field(r, "AccountDisplayName") || field(r, "AccountObjectId"),
    device: false,
    details: [
      ["name", f("AccountDisplayName")],
      ["object id", f("AccountObjectId")],
      ["department", f("Department")],
      ["title", f("JobTitle")],
      ["enabled", yesNo("IsAccountEnabled")],
      ["roles", f("AssignedRoles")],
      ["environment", f("IdentityEnvironment")],
      ["source", (r) => field(r, "SourceProvider") || field(r, "SourceProviders")],
    ],
  },
  IdentityAccountInfo: {
    label: "Identity account inventory",
    subject: (r) => field(r, "AccountUpn") || field(r, "DisplayName") || field(r, "AccountId"),
    device: false,
    details: [
      ["name", f("DisplayName")],
      ["account id", f("AccountId")],
      ["status", f("AccountStatus")],
      ["roles", f("AssignedRoles")],
      ["source", (r) => field(r, "SourceProvider") || field(r, "SourceProviders")],
    ],
  },
};

/** One inventory row as an Info super-timeline row, keyed on its content so repeated snapshots collapse. */
export function mapInventoryRow(table: AhInventoryTable, row: Row): MappedEvent {
  const spec = SPECS[table];
  const subject = shown(spec.subject(row), VALUE_MAX) || "?";
  const values = spec.details.map(([caption, read]) => [caption, shown(read(row), VALUE_MAX)] as const);
  const shownDetails = values.filter(([, v]) => v).map(([caption, v]) => `${caption}: ${v}`);
  const description = `${spec.label}: ${subject}${shownDetails.length ? ` — ${shownDetails.join(", ")}` : ""}`;
  const host = spec.device ? field(row, "DeviceName") : "";
  return {
    timestamp: normalizeTimeOrEmpty(field(row, "Timestamp") || field(row, "TimeGenerated")),
    description: boundedTextTo(description, DESCRIPTION_MAX),
    severity: "Info",
    mitre: [],
    ...(host ? { asset: host } : {}),
    aggKey: boundedAggKey(`mde-inv|${table}|${subject}|${values.map(([, v]) => v).join("|")}`.toLowerCase()),
    sources: [MDE_HUNTING_SOURCE],
  };
}
