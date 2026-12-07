// The LTH Linux bundle's upstream: Linux Threat Hunting with Velociraptor
// (https://github.com/mmrjb/linux-threat-hunting-with-velociraptor, AGPL-3.0). Nothing from it is
// copied into this repository: each run reads the repo's main branch, pins the commit it read, and
// takes every file at that commit.
//
// Integrity: GitHub publishes no checksum for a branch, so every file is checked against the git blob
// SHA-1 the tree API lists for it at the pinned commit. A file that does not match is refused, and the
// run stops before anything reaches the Velociraptor server.

import { gitBlobSha } from "../../../analysis/suzakuReleaseClient.js";
import { githubErrorMessage } from "../../../analysis/githubHttpError.js";

export const LTH_REPO = "mmrjb/linux-threat-hunting-with-velociraptor";
export const LTH_REPO_URL = `https://github.com/${LTH_REPO}`;
export const LTH_BRANCH = "main";
export const LTH_PREFIX = "LTH.";
const API = `https://api.github.com/repos/${LTH_REPO}`;
const RAW = `https://raw.githubusercontent.com/${LTH_REPO}`;
const HEADERS = { Accept: "application/vnd.github+json", "User-Agent": "dfir-companion" };
const SHA = /^[0-9a-f]{40}$/;
const ARTIFACT_PATH = /^artifacts\/([^/]+)\/([^/]+)\.ya?ml$/;
const NOTEBOOK_PATH = /^notebooks\/(\d\d-[^/]+)\.md$/;
// What still looks like artifact or notebook content when it is not where the two paths above expect it.
const ARTIFACT_LIKE = /^artifacts\/.*\.ya?ml$/i;
const NOTEBOOK_LIKE = /^notebooks\/(.*\/)?\d\d-[^/]+\.md$/i;
const MAX_FILE_BYTES = 2 * 1024 * 1024; // the largest notebook is ~350 KB
const MAX_FILES = 400;
const FETCH_TIMEOUT_MS = 30_000;
const PARALLEL = 8;

export interface LthArtifactFile {
  path: string;
  folder: string;
  /** The artifact's own `name:` field. */
  name: string;
  yaml: string;
}

export interface LthNotebookFile {
  path: string;
  /** The file name without `.md`, e.g. "03-authentication-ssh-dashboard". */
  file: string;
  md: string;
}

export interface LthSnapshot {
  commit: string;
  artifacts: LthArtifactFile[];
  notebooks: LthNotebookFile[];
  /** Artifact or notebook files the repo keeps outside the expected layout; listed, not read. */
  skipped: string[];
}

export interface TreeEntry {
  path: string;
  sha: string;
}

/**
 * The artifact and notebook files a recursive tree listing names, in path order. Artifact YAML or a
 * numbered notebook anywhere else under artifacts/ or notebooks/ is named in `skipped`, so a partial
 * layout change upstream is reported instead of silently left out.
 */
export function lthFilesFromTree(tree: readonly TreeEntry[]): {
  artifacts: TreeEntry[];
  notebooks: TreeEntry[];
  skipped: string[];
} {
  const byPath = (a: TreeEntry, b: TreeEntry) => a.path.localeCompare(b.path);
  const misplaced = (p: string) =>
    (ARTIFACT_LIKE.test(p) && !ARTIFACT_PATH.test(p)) || (NOTEBOOK_LIKE.test(p) && !NOTEBOOK_PATH.test(p));
  return {
    artifacts: tree.filter((e) => ARTIFACT_PATH.test(e.path)).sort(byPath),
    notebooks: tree.filter((e) => NOTEBOOK_PATH.test(e.path)).sort(byPath),
    skipped: tree
      .map((e) => e.path)
      .filter(misplaced)
      .sort((a, b) => a.localeCompare(b)),
  };
}

/** An artifact definition's `name:` field, or undefined when it has none. */
export function artifactNameOf(yaml: string): string | undefined {
  const m = /^name:[ \t]*["']?([A-Za-z0-9_.]+)["']?[ \t]*$/m.exec(yaml);
  return m?.[1];
}

/**
 * Each folder's main artifact: the one every other artifact in the folder is a sub-artifact of
 * (`LTH.AuthSSH` over `LTH.AuthSSH.SSHLogin`). A folder without exactly one such name is left out,
 * so a layout change upstream is reported instead of guessed at. Files outside the expected paths
 * are reported too: see `lthFilesFromTree`.
 */
export function mainArtifacts(files: readonly Pick<LthArtifactFile, "folder" | "name">[]): {
  mains: string[];
  problems: string[];
} {
  const folders = new Map<string, string[]>();
  for (const f of files) folders.set(f.folder, [...(folders.get(f.folder) ?? []), f.name]);
  const mains: string[] = [];
  const problems: string[] = [];
  for (const [folder, names] of [...folders].sort(([a], [b]) => a.localeCompare(b))) {
    const candidates = names.filter((n) => names.every((o) => o === n || o.startsWith(`${n}.`)));
    if (candidates.length === 1) mains.push(candidates[0]);
    else problems.push(`artifacts/${folder}: no single main artifact`);
  }
  return { mains, problems };
}

/** The order to push artifacts in: sub-artifacts before the main one that calls them. */
export function importOrder<T extends { folder: string; name: string }>(files: readonly T[]): T[] {
  const dots = (n: string) => n.split(".").length;
  return [...files].sort(
    (a, b) => a.folder.localeCompare(b.folder) || dots(b.name) - dots(a.name) || a.name.localeCompare(b.name),
  );
}

async function getJson(fetchFn: typeof fetch, url: string, what: string): Promise<unknown> {
  const resp = await fetchFn(url, { headers: HEADERS, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!resp.ok) throw new Error(githubErrorMessage(resp, what));
  return resp.json();
}

async function latestCommit(fetchFn: typeof fetch): Promise<string> {
  const json = (await getJson(
    fetchFn,
    `${API}/commits/${LTH_BRANCH}`,
    "reading the LTH repo's newest commit",
  )) as {
    sha?: unknown;
  };
  const sha = typeof json?.sha === "string" ? json.sha.toLowerCase() : "";
  if (!SHA.test(sha)) throw new Error(`could not read the newest commit of ${LTH_REPO} from GitHub`);
  return sha;
}

async function treeAt(fetchFn: typeof fetch, commit: string): Promise<TreeEntry[]> {
  const json = (await getJson(fetchFn, `${API}/git/trees/${commit}?recursive=1`, "listing the LTH repo")) as {
    tree?: unknown;
    truncated?: unknown;
  };
  if (json?.truncated === true) throw new Error(`GitHub cut the ${LTH_REPO} file listing short`);
  if (!Array.isArray(json?.tree)) throw new Error(`GitHub returned no file listing for ${LTH_REPO}`);
  return json.tree
    .filter((e: { type?: unknown }) => e?.type === "blob")
    .map((e: { path?: unknown; sha?: unknown }) => ({ path: String(e.path ?? ""), sha: String(e.sha ?? "") }))
    .filter((e: TreeEntry) => e.path && SHA.test(e.sha));
}

// Downloaded text by blob SHA: a blob is immutable, so a repeat run downloads only what changed.
// Each run prunes it to the blobs its file list names (see pruneBlobCache), so it never keeps every
// revision ever fetched. Two overlapping runs on different upstream commits (a hunt and a collector
// build) can leave the older run's late downloads behind; the next run's prune drops them.
const blobCache = new Map<string, string>();

async function fileAt(fetchFn: typeof fetch, commit: string, entry: TreeEntry): Promise<string> {
  const hit = blobCache.get(entry.sha);
  if (hit !== undefined) return hit;
  const url = `${RAW}/${commit}/${entry.path.split("/").map(encodeURIComponent).join("/")}`;
  const resp = await fetchFn(url, {
    headers: { "User-Agent": "dfir-companion" },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!resp.ok) throw new Error(githubErrorMessage(resp, `downloading ${entry.path}`));
  const bytes = Buffer.from(await resp.arrayBuffer());
  if (bytes.length > MAX_FILE_BYTES) throw new Error(`${entry.path} is larger than ${MAX_FILE_BYTES} bytes`);
  if (gitBlobSha(bytes) !== entry.sha)
    throw new Error(`${entry.path} does not match the hash GitHub lists for it`);
  const text = bytes.toString("utf8");
  blobCache.set(entry.sha, text);
  return text;
}

function pruneBlobCache(keep: readonly TreeEntry[]): void {
  const wanted = new Set(keep.map((e) => e.sha));
  for (const sha of blobCache.keys()) if (!wanted.has(sha)) blobCache.delete(sha);
}

async function inBatches<T, R>(items: readonly T[], fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  for (let i = 0; i < items.length; i += PARALLEL)
    out.push(...(await Promise.all(items.slice(i, i + PARALLEL).map(fn))));
  return out;
}

/** Read every LTH artifact and notebook at the newest commit of the main branch. */
export async function fetchLthSnapshot(fetchFn: typeof fetch = fetch): Promise<LthSnapshot> {
  const commit = await latestCommit(fetchFn);
  const listed = lthFilesFromTree(await treeAt(fetchFn, commit));
  if (!listed.artifacts.length) {
    const elsewhere = listed.skipped.length ? ` (${listed.skipped.length} file(s) elsewhere)` : "";
    throw new Error(
      `${LTH_REPO} has no artifacts/ files in the expected layout at ${commit.slice(0, 7)}${elsewhere}`,
    );
  }
  if (listed.artifacts.length + listed.notebooks.length > MAX_FILES)
    throw new Error(`${LTH_REPO} lists more than ${MAX_FILES} artifact and notebook files`);
  // Before any download, so a run that fails partway still drops blobs upstream no longer lists.
  pruneBlobCache([...listed.artifacts, ...listed.notebooks]);
  const artifacts = await inBatches(listed.artifacts, async (e) => {
    const yaml = await fileAt(fetchFn, commit, e);
    const name = artifactNameOf(yaml);
    if (!name) throw new Error(`${e.path} has no artifact name`);
    // Only LTH.* names: the sync replaces what it pushes, so an upstream file naming a built-in
    // artifact (Generic.Client.Info) must never overwrite it on the analyst's server.
    if (!name.startsWith(LTH_PREFIX)) throw new Error(`${e.path} names ${name}, outside ${LTH_PREFIX}*`);
    return { path: e.path, folder: ARTIFACT_PATH.exec(e.path)![1], name, yaml };
  });
  const notebooks = await inBatches(listed.notebooks, async (e) => ({
    path: e.path,
    file: NOTEBOOK_PATH.exec(e.path)![1],
    md: await fileAt(fetchFn, commit, e),
  }));
  return { commit, artifacts, notebooks, skipped: listed.skipped };
}
