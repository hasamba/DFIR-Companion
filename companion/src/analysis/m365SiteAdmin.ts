import { boundedTextTo } from "./aggKey.js";
import { getCI, str } from "./siemFieldPick.js";
import { oneLine } from "./siemImport.js";

// "SiteCollectionAdminAdded" (SharePoint / OneDrive): someone was given full control of a site's files.
// The site and the new administrator are what the analyst needs, so both are part of the row and of
// its key: five sites are five rows.

const NAME_MAX = 120;

export const isSiteAdminAdd = (op: string): boolean => /^sitecollectionadminadded$/i.test(op.trim());

/** The site: `ObjectId` in the audit log, `OfficeObjectId` / `Site_Url` in a Sentinel export. */
export function siteOfAdminAdd(op: string, rec: Record<string, unknown>): string {
  if (!isSiteAdminAdd(op)) return "";
  const named = ["ObjectId", "OfficeObjectId", "SiteUrl", "Site_Url"].map((k) => str(getCI(rec, k)).trim());
  return named.find(Boolean) ?? "";
}

/** The account that became administrator, safe to show in brackets; "" when the record names none. */
export function newSiteAdmin(op: string, rec: Record<string, unknown>): string {
  if (!isSiteAdminAdd(op)) return "";
  const who = oneLine(str(getCI(rec, "TargetUserOrGroupName"))).trim();
  return boundedTextTo(who.replace(/\[/g, "(").replace(/\]/g, ")"), NAME_MAX);
}
