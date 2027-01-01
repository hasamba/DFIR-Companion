import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { StateLock } from "./stateLock.js";
import type { BundleOs } from "./bundleOs.js";
import type { CollectorEncryption, CollectorFormat } from "./bundleCollectorSettings.js";
import { COLLECTOR_SECRETS_FILE } from "./caseSecretPaths.js";

// The offline collectors built in a case from a Velociraptor bundle (#3336). Two files under the
// case's state/ folder:
//
//   collector-builds.json        — the build records: what was built, from which bundle and artifacts,
//                                  for which OS and window, and the collector's name, size and hash.
//                                  Never a password. Part of the case like any other record.
//   collector-build-secrets.json — the AUTO passwords, keyed by build id. The case folder is the trust
//                                  boundary, as for all case evidence, but this file never leaves it:
//                                  the case export, the ZIP archive, backups and support bundles all
//                                  skip it (caseSecretPaths.ts), and nothing logs or reports it.
//
// The companion keeps no copy of the collector program itself — only its record.

export const COLLECTOR_BUILDS_FILE = "collector-builds.json";
/** The activity target type of a build: its own entry and the import of its zip both name it (#3357). */
export const COLLECTOR_BUILD_TARGET = "collector-build";
export { COLLECTOR_SECRETS_FILE }; // owned by caseSecretPaths.ts, which keeps it out of every archive

// "finalizing": the server finished; the companion is verifying the program and writing its records.
// It survives a restart (the next read resumes it), unlike "building".
export type CollectorBuildState = "building" | "finalizing" | "ready" | "failed" | "cancelled";
export type CollectorArch = "amd64" | "arm64";
// "embedded": one program with the config inside. "package": Velociraptor's Generic collector — a
// package file run with the server's stock Velociraptor program (#3377).
export type CollectorBuildKind = "embedded" | "package";

/** The stock Velociraptor program a package build runs with, as the server's tool inventory has it. */
export interface CollectorBuildProgram {
  tool: string;
  fileName: string;
  storePath: string;
  size: number;
  sha256: string;
  version?: string;
}

export interface CollectorBuild {
  buildId: string;
  bundleId: string;
  bundleName: string;
  os: BundleOs;
  arch: CollectorArch;
  collectorOs: string; // the value sent as Server.Utils.CreateCollector's OS parameter
  kind?: CollectorBuildKind; // absent = "embedded" (records before #3377)
  fallbackReason?: string; // the server's refusal that switched this build to a Generic package
  // Copy as VQL: the analyst built it on the server by hand from a pasted program. The companion never
  // saw the file — no flow, download or custody record — and keeps the record only so the returned zip
  // imports (its password and bundle link). Recorded "ready" so secrets() and writeSecrets() keep it.
  manual?: boolean;
  artifacts: string[]; // EXACTLY the list sent to the server (after OS filtering and pre-flight)
  superTimelineOnly: boolean;
  timeScope?: { start: string; end?: string };
  encryption: CollectorEncryption; // the mode only — never the password
  format: CollectorFormat;
  outputFileTemplate: string; // includes the -c<buildId8> suffix the import matches on
  filtersNotApplied: string[]; // artifacts whose server-side hunt filter an offline run cannot apply
  osExcludedArtifacts: string[]; // other-OS artifacts left out (an old override of a built-in)
  serverSetId: string; // the build is bound to the server set, org and flow it ran on
  serverIdentity?: string; // hash of the launch server's connection, CA and org (collectorServerIdentity.ts)
  org?: string;
  flowId?: string;
  state: CollectorBuildState;
  error?: string;
  fileName?: string; // the collector program's name on the server
  uploadPath?: string; // its exact upload path in the flow (from the Repacked result)
  size?: number;
  sha256?: string;
  program?: CollectorBuildProgram; // package builds on Windows/Linux: verified with the package
  recorded?: boolean; // the activity + custody records were written (once per build)
  createdAt: string;
  createdBy: string;
  finishedAt?: string;
}

/** What the import of a returned collection zip needs from one build of this case. */
export interface CollectorBuildSecret {
  buildId: string;
  password?: string; // only for an auto-password build
  artifacts: string[];
  superTimelineOnly: boolean;
  bundleId: string;
}

const MAX_BUILDS = 50; // newest first; the records are small, but a case is not a build server

// Builds THIS process is driving. A record left "building" by a process that stopped (restart, crash)
// will never finish, so it reads as failed — resolved on read, no startup wiring needed.
const activeBuilds = new Set<string>();
export function markBuildActive(buildId: string): void {
  activeBuilds.add(buildId);
}
export function markBuildInactive(buildId: string): void {
  activeBuilds.delete(buildId);
}
export function isBuildActive(buildId: string): boolean {
  return activeBuilds.has(buildId);
}

export const INTERRUPTED_ERROR = "Interrupted: the companion stopped while this collector was building";

function settled(b: CollectorBuild, activeBefore?: ReadonlySet<string>): CollectorBuild {
  return b.state === "building" && !activeBuilds.has(b.buildId) && !activeBefore?.has(b.buildId)
    ? { ...b, state: "failed", error: INTERRUPTED_ERROR }
    : b;
}

const lock = new StateLock();

async function readJson<T>(path: string, empty: T): Promise<T> {
  try {
    return JSON.parse(await readFile(path, "utf8")) as T;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return empty;
    throw err;
  }
}

export class CollectorBuildStore {
  constructor(private readonly cases: Pick<CaseStore, "stateDir">) {}

  private buildsPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), COLLECTOR_BUILDS_FILE);
  }

  private secretsPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), COLLECTOR_SECRETS_FILE);
  }

  private async rawList(caseId: string): Promise<CollectorBuild[]> {
    const v = await readJson<unknown>(this.buildsPath(caseId), []);
    return Array.isArray(v) ? (v as CollectorBuild[]) : [];
  }

  /** The case's builds, newest first. A build orphaned by a restart reads as failed. */
  async list(caseId: string): Promise<CollectorBuild[]> {
    // A build that ends during the read is not interrupted: the next read shows how it ended (#4443).
    const activeBefore = new Set(activeBuilds);
    return (await this.rawList(caseId)).map((b) => settled(b, activeBefore));
  }

  async get(caseId: string, buildId: string): Promise<CollectorBuild | null> {
    return (await this.list(caseId)).find((b) => b.buildId === buildId) ?? null;
  }

  /** Record a new build, and its auto password (if any) in the secrets file. */
  create(caseId: string, build: CollectorBuild, autoPassword?: string): Promise<CollectorBuild> {
    return lock.runExclusive(caseId, async () => {
      const next = [build, ...(await this.rawList(caseId))].slice(0, MAX_BUILDS);
      await this.writeSecrets(caseId, next, autoPassword ? { [build.buildId]: autoPassword } : {});
      await atomicWrite(this.buildsPath(caseId), JSON.stringify(next, null, 2));
      return build;
    });
  }

  /**
   * Read-modify-write one build under the case lock. `fn` sees the record as stored now (settled) and
   * returns the new one, or null to leave it unchanged. Returns what is stored after the call.
   */
  update(
    caseId: string,
    buildId: string,
    fn: (cur: CollectorBuild) => CollectorBuild | null,
  ): Promise<CollectorBuild | null> {
    return lock.runExclusive(caseId, async () => {
      const builds = await this.rawList(caseId);
      const idx = builds.findIndex((b) => b.buildId === buildId);
      if (idx < 0) return null;
      const cur = settled(builds[idx]);
      const next = fn(cur);
      if (!next) return cur;
      const all = builds.map((b, i) => (i === idx ? next : b));
      await atomicWrite(this.buildsPath(caseId), JSON.stringify(all, null, 2));
      if (next.state === "failed" || next.state === "cancelled") await this.writeSecrets(caseId, all, {});
      return next;
    });
  }

  /**
   * Keep a password only while its build can still be imported (building, finalizing or ready, and still on the
   * list): a failed, cancelled, interrupted or trimmed build's password is dropped. Caller holds the lock.
   */
  private async writeSecrets(
    caseId: string,
    builds: readonly CollectorBuild[],
    add: Record<string, string>,
  ): Promise<void> {
    const cur = { ...(await readJson<Record<string, string>>(this.secretsPath(caseId), {})), ...add };
    const live = new Set(
      builds
        .map((b) => settled(b))
        .filter((b) => b.state === "building" || b.state === "finalizing" || b.state === "ready")
        .map((b) => b.buildId),
    );
    const kept = Object.fromEntries(Object.entries(cur).filter(([id]) => live.has(id)));
    if (Object.keys(kept).length === Object.keys(cur).length && !Object.keys(add).length) return;
    // Owner-only: this file holds plaintext collection passwords (#3358).
    await atomicWrite(this.secretsPath(caseId), JSON.stringify(kept, null, 2), { mode: 0o600 });
  }

  /** This case's READY builds with what an import needs; the password only for auto-password builds. */
  async secrets(caseId: string): Promise<CollectorBuildSecret[]> {
    const builds = (await this.list(caseId)).filter((b) => b.state === "ready");
    if (!builds.length) return [];
    const pw = await readJson<Record<string, string>>(this.secretsPath(caseId), {});
    return builds.map((b) => ({
      buildId: b.buildId,
      ...(b.encryption === "auto" && typeof pw[b.buildId] === "string" ? { password: pw[b.buildId] } : {}),
      artifacts: [...b.artifacts],
      superTimelineOnly: b.superTimelineOnly,
      bundleId: b.bundleId,
    }));
  }
}

// The one store the composition root registers, so the zip import can ask for this case's build
// passwords by case id alone (the contract of listCollectorBuildSecrets below).
let registered: CollectorBuildStore | undefined;

export function registerCollectorBuildStore(store: CollectorBuildStore | undefined): void {
  registered = store;
}

/**
 * This case's READY offline-collector builds: build id, the artifact list sent to the server, the
 * bundle's superTimelineOnly and id, and — for an auto-password build only — its password. Empty when
 * no store is registered or the case has no ready build. The password must never be logged.
 */
export async function listCollectorBuildSecrets(caseId: string): Promise<CollectorBuildSecret[]> {
  return registered ? registered.secrets(caseId) : [];
}
