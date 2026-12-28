// A new disk, image or snapshot in Google Cloud, and who may read one (#4330). Creating one moves nothing out
// of the project. Two things do cross a project line: a copy whose source is in another project, and a grant
// that lets an outsider copy the data. Pure.

import type { Severity } from "./stateTypes.js";
import type { GcpProjectRef } from "./canonicalGcp.js";
import { field, lower, principalOf, projectRefOf, readPrincipal, show } from "./gcpIdentity.js";
import { matchGcpRule } from "./gcpSeverityRules.js";
import { getCI, isObject } from "./siemImport.js";

type Row = Record<string, unknown>;

export const DISK_COPY_MITRE = "T1537";
const COPY_METHOD =
  /(?:^|\.)compute\.((?:region)?disks|(?:region)?(?:instant)?snapshots|images|machineimages)\.insert$/;
const SNAPSHOT_OR_IMAGE = /(?:snapshots|images)\.insert$|disks\.createsnapshot$/;
const SOURCE_FIELDS = ["sourceDisk", "sourceSnapshot", "sourceInstantSnapshot", "sourceInstance"];
const API_ADDRESS = /^https?:\/\/[a-z0-9.-]+\/(?:compute\/)?(?:v1|beta|alpha)\//i;

// The projects Google publishes its public images in. An exact list: anyone can name a project `x-cloud`.
const PUBLIC_IMAGE_PROJECTS: ReadonlySet<string> = new Set([
  "almalinux-cloud",
  "centos-cloud",
  "cos-cloud",
  "debian-cloud",
  "deeplearning-platform-release",
  "fedora-cloud",
  "fedora-coreos-cloud",
  "gke-node-images",
  "opensuse-cloud",
  "rhel-cloud",
  "rhel-sap-cloud",
  "rocky-linux-cloud",
  "suse-cloud",
  "suse-sap-cloud",
  "ubuntu-os-cloud",
  "ubuntu-os-gke-cloud",
  "ubuntu-os-pro-cloud",
  "windows-cloud",
  "windows-sql-cloud",
]);

/** Two projects known to differ. An id and a number may be one project, so they say nothing. */
const differ = (a: GcpProjectRef | undefined, b: GcpProjectRef | undefined): boolean =>
  !!a &&
  !!b &&
  a.namespace === "projects" &&
  b.namespace === "projects" &&
  a.kind === b.kind &&
  a.value !== b.value;

/** The project a new disk, image or snapshot was copied from, when the record names one that is not its own. */
function foreignSource(pp: Row, method: string): string {
  const object = COPY_METHOD.exec(method)?.[1];
  const request = getCI(pp, "request");
  if (!object || !isObject(request)) return "";
  const own = projectRefOf(field(pp, "resourceName"));
  // The source image of a DISK is not read: a boot disk is made from a public or shared image each time.
  const names = object === "images" ? [...SOURCE_FIELDS, "sourceImage"] : SOURCE_FIELDS;
  for (const name of names) {
    const source = projectRefOf(field(request, name).replace(API_ADDRESS, ""));
    if (!source || !differ(source, own)) continue;
    if (name === "sourceImage" && PUBLIC_IMAGE_PROJECTS.has(source.value)) continue;
    return source.value;
  }
  return "";
}

export interface GcpCallRule {
  severity: Severity;
  mitre: string[];
  /** The other project the data came from. */
  copiedFrom?: string;
}

/**
 * What the row says about such a copy, and the key that keeps it apart from the caller's routine ones.
 * The entry that names the source is written when Google accepts the copy, not when it ends, so the words
 * state the source and never that the copy finished.
 */
export function copySource(rule: GcpCallRule | null): { words: string; key: string } {
  const from = rule?.copiedFrom;
  return from
    ? { words: ` with its source in project ${show(from, 60)}`, key: `|from|${from}` }
    : { words: "", key: "" };
}

/** The table grade of one call, with what the record says about a copy. A refused copy moved nothing. */
export function gcpCallRule(pp: Row, method: string): GcpCallRule | null {
  const rule = matchGcpRule(method);
  const m = lower(method);
  const code = Number(field(pp, "status", "code")) || 0;
  const copiedFrom = code === 0 ? foreignSource(pp, m) : "";
  if (copiedFrom) return { severity: "High", mitre: [DISK_COPY_MITRE], copiedFrom };
  // Google's own agent makes the snapshots of a schedule: a backup is no attack stage.
  if (rule && SNAPSHOT_OR_IMAGE.test(m) && readPrincipal(pp).kind === "service-agent")
    return { ...rule, mitre: [] };
  return rule;
}

const SHAREABLE =
  /^projects\/[^/]+\/(?:global|zones\/[^/]+|regions\/[^/]+)\/(?:disks|(?:instant)?snapshots|images|machineImages)\/[^/]+$/i;
// Predefined roles that let their holder use the object as the source of a copy of their own.
const COPY_ROLES: ReadonlySet<string> = new Set([
  "roles/compute.admin",
  "roles/compute.imageuser",
  "roles/compute.instanceadmin",
  "roles/compute.instanceadmin.v1",
  "roles/compute.storageadmin",
  "roles/editor",
  "roles/owner",
]);

/** Whether a binding lets someone outside the project copy a disk, an image or a snapshot. */
export function sharesDiskOutside(
  resourceName: string,
  role: string,
  member: string,
  outsider: boolean, // public, or outside the caller's domain
): boolean {
  const resource = resourceName.replace(/^\/\/[^/]+\//, "");
  if (!SHAREABLE.test(resource) || !COPY_ROLES.has(lower(role))) return false;
  if (outsider) return true;
  const account = /^serviceAccount:(.+)$/i.exec(member.trim())?.[1];
  return !!account && differ(principalOf(account).homeProject, projectRefOf(resource));
}
