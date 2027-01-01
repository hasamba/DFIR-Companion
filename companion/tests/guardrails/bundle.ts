import { mkdirSync, mkdtempSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build, type Plugin } from "esbuild";

const COMPANION = join(import.meta.dirname, "..", "..");

/** Each module keeps its own import.meta.url, so data/ and public/ resolve as they do unbundled. */
const ownUrls: Plugin = {
  name: "own-import-meta-url",
  setup(b) {
    b.onLoad({ filter: /[\\/]companion[\\/](src|tests)[\\/].*\.ts$/ }, async ({ path }) => ({
      loader: "ts",
      contents: (await readFile(path, "utf8")).replaceAll(
        "import.meta.url",
        JSON.stringify(pathToFileURL(path).href),
      ),
    }));
  },
};

/** Bundle a TypeScript entry so a child process starts in about a second; through tsx it takes thirty. */
export async function bundleEntry(entry: string): Promise<{ file: string; dir: string }> {
  // Under companion/, so the packages left external still resolve from its node_modules.
  mkdirSync(join(COMPANION, ".guard"), { recursive: true });
  const dir = mkdtempSync(join(COMPANION, ".guard", "run-"));
  const file = join(dir, "entry.mjs");
  await build({
    entryPoints: [entry],
    outfile: file,
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node22",
    packages: "external",
    logLevel: "error",
    plugins: [ownUrls],
  });
  return { file, dir };
}
