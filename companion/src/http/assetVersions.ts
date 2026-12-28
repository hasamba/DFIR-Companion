import { createHash } from "node:crypto";
import { promisify } from "node:util";
import { gzip } from "node:zlib";
import { readPublicAsset, statPublicAsset } from "../serverAssets.js";

/**
 * Content-versioned dashboard assets.
 *
 * The dashboard loads ~270 scripts and stylesheets. Each is served `no-cache`, so every page load
 * asked the server about every one of them, and the server re-read and re-gzipped each file to answer
 * "unchanged". The dashboard document now names each file with a hash of its bytes (`?v=<hash>`),
 * and a request that names the CURRENT hash may be kept by the browser for good: any change to the
 * file changes the URL, and the document itself is generated per request, so markup and script
 * always belong together. A plain or outdated URL keeps the `no-cache` rule it always had.
 */
export interface VersionedAsset {
  readonly body: Buffer;
  readonly version: string;
  /** Gzipped once, on the first request that accepts it. */
  readonly gzipped: () => Promise<Buffer>;
}

interface CachedAsset {
  readonly stamp: string;
  readonly asset: Promise<VersionedAsset>;
}

const VERSION_LENGTH = 16;
const gzipAsync = promisify(gzip);
const cache = new Map<string, CachedAsset>();

async function readVersioned(route: string): Promise<VersionedAsset> {
  const body = await readPublicAsset(route);
  let encoded: Promise<Buffer> | undefined;
  return {
    body,
    version: createHash("sha256").update(body).digest("hex").slice(0, VERSION_LENGTH),
    gzipped: () => (encoded ??= gzipAsync(body)),
  };
}

/**
 * One file under public/, re-read only when it changed on disk. The stamp is taken BEFORE the read, so
 * a file edited in between is stamped old and read again next time. Rejects when the file is missing.
 */
export async function loadVersionedAsset(route: string): Promise<VersionedAsset> {
  const { mtimeMs, ctimeMs, size, ino } = await statPublicAsset(route);
  const stamp = [mtimeMs, ctimeMs, size, ino].join(":");
  const known = cache.get(route);
  if (known?.stamp === stamp) return known.asset;
  const asset = readVersioned(route);
  cache.set(route, { stamp, asset });
  try {
    return await asset;
  } catch (err) {
    if (cache.get(route)?.asset === asset) cache.delete(route); // a failed read is never remembered
    throw err;
  }
}

/** `<script src>` and stylesheet `<link href>` tags that name one local file with no query. */
const ASSET_TAG = /<(script|link)\b([^>]*?)\s(src|href)="(\/(?:js|css|vendor)\/[^"?#]+)"/g;

/**
 * Name each asset the document loads by its content.
 *
 * `type="module"` scripts stay unversioned on purpose: the browser identifies a module by its full
 * URL, so a file loaded both as `x.js?v=1` and through another module's `import "./x.js"` would run
 * twice. A file that cannot be read keeps its plain URL and fails exactly as it did before.
 */
export async function versionAssetUrls(html: string, routes: ReadonlySet<string>): Promise<string> {
  const wanted = new Set(
    [...html.matchAll(ASSET_TAG)].filter((m) => !isModuleTag(m[0], html, m.index)).map((m) => m[4]),
  );
  const versions = new Map<string, string>();
  await Promise.all(
    [...wanted]
      .filter((route) => routes.has(route))
      .map(async (route) => {
        try {
          versions.set(route, (await loadVersionedAsset(route)).version);
        } catch {
          // Unreadable: leave the plain URL, whose own request answers 404 as before.
        }
      }),
  );
  return html.replace(ASSET_TAG, (tag: string, ...groups: unknown[]) => {
    const route = String(groups[3]);
    const version = versions.get(route);
    if (!version || isModuleTag(tag, html, Number(groups[4]))) return tag;
    return `${tag.slice(0, -1)}?v=${version}"`;
  });
}

/** Whether the tag starting at `index` is a module script, wherever its `type` attribute stands. */
function isModuleTag(tag: string, html: string, index: number): boolean {
  if (!tag.startsWith("<script")) return false;
  return /\stype="module"/.test(html.slice(index, html.indexOf(">", index)));
}
