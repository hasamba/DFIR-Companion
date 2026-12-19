import { hasColumn, hasField, field } from "./mdeHuntingFields.js";

// Which Defender XDR advanced-hunting table a row without an ActionType comes from (#3688). The
// sign-in, email and inventory tables carry no ActionType, so the event-table signature
// (looksLikeMdeHunting) never claimed them and they fell to the SIEM catch-all.
//
// The `Type` column names the table in a Log Analytics / Graph export, but it is not always there
// (a portal export has no `Type`) and not always the table (IdentityInfo rows carry `Type: "User"`),
// so every table also has a column signature. Both paths need a time column.

type Row = Record<string, unknown>;

export type AhInventoryTable =
  | "DeviceInfo"
  | "DeviceNetworkInfo"
  | "DeviceFileCertificateInfo"
  | "DeviceTvmSecureConfigurationAssessment"
  | "DeviceTvmInfoGathering"
  | "IdentityInfo"
  | "IdentityAccountInfo";

export type AhTable = "signin" | "spnsignin" | "email" | "emailurl" | "emailattachment" | AhInventoryTable;

const TIME_KEYS = ["Timestamp", "TimeGenerated"] as const;

// `Type` value (lower case) → table. The AAD*Beta and EntraId* names are the old and new names of
// one table; both map to the same kind so their twin rows dedupe (see mdeHuntingSignIn.ts).
const BY_TYPE: Readonly<Record<string, AhTable>> = {
  aadsignineventsbeta: "signin",
  entraidsigninevents: "signin",
  aadspnsignineventsbeta: "spnsignin",
  entraidspnsigninevents: "spnsignin",
  emailevents: "email",
  emailurlinfo: "emailurl",
  emailattachmentinfo: "emailattachment",
  deviceinfo: "DeviceInfo",
  devicenetworkinfo: "DeviceNetworkInfo",
  devicefilecertificateinfo: "DeviceFileCertificateInfo",
  devicetvmsecureconfigurationassessment: "DeviceTvmSecureConfigurationAssessment",
  devicetvminfogathering: "DeviceTvmInfoGathering",
  identityinfo: "IdentityInfo",
  identityaccountinfo: "IdentityAccountInfo",
};

const all = (row: Row, names: readonly string[]): boolean => names.every((n) => hasField(row, n));
const some = (row: Row, names: readonly string[]): boolean => names.some((n) => hasField(row, n));

// A `Type` match still needs one column of that table, so an unrelated log whose `Type` happens to
// read "DeviceInfo" is not claimed on the word alone.
const TYPE_ANCHOR: Readonly<Record<AhTable, readonly string[]>> = {
  signin: ["ErrorCode", "ReportId"],
  spnsignin: ["ErrorCode", "ReportId"],
  email: ["NetworkMessageId"],
  emailurl: ["NetworkMessageId"],
  emailattachment: ["NetworkMessageId"],
  DeviceInfo: ["DeviceId", "DeviceName"],
  DeviceNetworkInfo: ["DeviceId", "DeviceName"],
  DeviceFileCertificateInfo: ["DeviceId", "DeviceName"],
  DeviceTvmSecureConfigurationAssessment: ["DeviceId", "DeviceName"],
  DeviceTvmInfoGathering: ["DeviceId", "DeviceName"],
  IdentityInfo: ["AccountUpn", "AccountObjectId", "IdentityId"],
  IdentityAccountInfo: ["AccountUpn", "AccountId", "IdentityId"],
};

// Column signatures, tried in order, for rows whose `Type` does not name the table.
const SIGNATURES: ReadonlyArray<[AhTable, (row: Row) => boolean]> = [
  [
    "signin",
    (r) =>
      all(r, ["ErrorCode", "Application", "ReportId"]) &&
      some(r, ["AccountUpn", "AccountObjectId"]) &&
      some(r, ["LogonType", "EndpointCall", "ConditionalAccessStatus", "AuthenticationRequirement"]),
  ],
  [
    "spnsignin",
    (r) =>
      all(r, ["ErrorCode", "ReportId"]) &&
      some(r, ["ServicePrincipalId", "ServicePrincipalName"]) &&
      !hasField(r, "AccountUpn"),
  ],
  [
    "email",
    (r) => all(r, ["NetworkMessageId", "SenderFromAddress", "RecipientEmailAddress", "DeliveryAction"]),
  ],
  [
    "emailurl",
    (r) => all(r, ["NetworkMessageId", "Url"]) && some(r, ["UrlLocation", "UrlChainId", "UrlDomain"]),
  ],
  ["emailattachment", (r) => all(r, ["NetworkMessageId", "FileName"]) && some(r, ["SHA256", "FileType"])],
  ["DeviceNetworkInfo", (r) => all(r, ["DeviceId", "NetworkAdapterName", "MacAddress"])],
  [
    "DeviceFileCertificateInfo",
    (r) => all(r, ["DeviceId", "SHA1", "IsSigned"]) && some(r, ["Signer", "IssuerHash"]),
  ],
  ["DeviceTvmSecureConfigurationAssessment", (r) => all(r, ["DeviceId", "ConfigurationId", "IsCompliant"])],
  [
    "DeviceInfo",
    (r) =>
      all(r, ["DeviceId", "DeviceName", "OSPlatform"]) &&
      some(r, ["OnboardingStatus", "SensorHealthState", "ExposureLevel"]),
  ],
  [
    "IdentityAccountInfo",
    (r) =>
      all(r, ["IdentityId", "AccountId", "AccountUpn"]) && some(r, ["SourceProvider", "SourceProviders"]),
  ],
  [
    "IdentityInfo",
    (r) =>
      all(r, ["AccountObjectId", "AccountUpn"]) &&
      some(r, ["IsAccountEnabled", "IdentityEnvironment", "CriticalityLevel"]) &&
      !hasField(r, "ErrorCode"),
  ],
];

/** The AH table a row without ActionType comes from, or null when it is not one this importer reads. */
export function ahTableOf(row: Row): AhTable | null {
  // A blank time cell still marks the shape; the row is kept undated (#3865).
  if (!TIME_KEYS.some((k) => hasColumn(row, k))) return null;
  const type = field(row, "Type").toLowerCase();
  // Own keys only: a `Type` of "constructor" or "__proto__" must not resolve an inherited member.
  const byType = Object.hasOwn(BY_TYPE, type) ? BY_TYPE[type] : undefined;
  if (byType && some(row, TYPE_ANCHOR[byType])) return byType;
  return SIGNATURES.find(([, matches]) => matches(row))?.[0] ?? null;
}

export function isInventoryTable(table: AhTable): table is AhInventoryTable {
  return !["signin", "spnsignin", "email", "emailurl", "emailattachment"].includes(table);
}
