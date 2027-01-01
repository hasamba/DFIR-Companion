#!/usr/bin/env node
// Where does a feature live? Searches the glossary, the feature list and every source file's own
// description, and prints the files to open first. Built from the live code on each run.
//
//   npm run find-code -- second look      # search
//   npm run find-code -- --all watson     # no limit on the number of results
//   npm run find-code -- --check          # do the glossary and feature list still name real files?
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describeSource, parseCsv, pathsIn, searchGlossary, searchRecords } from "./findCode.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SOURCE_DIRS = ["companion/src", "companion/scripts", "extension/src", "public/js"];
const MAX_FEATURES = 8;
const MAX_FILES = 20;
const LINE_WIDTH = 170;

const read = (path) => readFileSync(join(ROOT, path), "utf8");
const clip = (text) => (text.length > LINE_WIDTH ? `${text.slice(0, LINE_WIDTH - 1)}…` : text);

function sourceFiles(dir) {
  return readdirSync(join(ROOT, dir), { withFileTypes: true }).flatMap((entry) => {
    const path = `${dir}/${entry.name}`;
    if (entry.isDirectory()) return sourceFiles(path);
    return /\.(ts|mjs|js)$/.test(entry.name) && !/\.d\.m?ts$/.test(entry.name) ? [path] : [];
  });
}

function check(terms, stories) {
  const named = [
    ...terms.flatMap((t) => t.files.map((path) => ({ from: `glossary "${t.term}"`, path }))),
    ...stories.flatMap((s) => pathsIn(s.code_evidence).map((path) => ({ from: s.id, path }))),
  ];
  const dead = named.filter(({ path }) => !existsSync(join(ROOT, path)));
  for (const { from, path } of dead) console.error(`[find-code] ${from} names a missing file: ${path}`);
  if (dead.length > 0) return 1;
  console.log(`[find-code] OK: ${terms.length} glossary terms, ${stories.length} features, all paths exist`);
  return 0;
}

function section(title, records, limit, print) {
  if (records.length === 0) return;
  console.log(`\n${title}`);
  records.slice(0, limit).forEach(print);
  if (records.length > limit) console.log(`  … ${records.length - limit} more, add --all or another word`);
}

function search(query, all, terms, stories) {
  const limit = (n) => (all ? Infinity : n);
  const features = searchRecords(
    stories.map((s) => ({
      ...s,
      name: s.feature,
      text: `${s.area} ${s.user_story} ${s.expected_behaviour}`,
    })),
    query,
  );
  const files = searchRecords(
    SOURCE_DIRS.flatMap(sourceFiles).map((path) => ({ name: path, text: describeSource(read(path)) })),
    query,
  );
  const known = searchGlossary(terms, query);

  section("START HERE (glossary)", known, Infinity, (t) => {
    console.log(`  ${t.term}: ${t.what}`);
    t.files.forEach((file) => console.log(`    ${file}`));
  });
  section("FEATURES (feature-user-stories.csv)", features, limit(MAX_FEATURES), (s) =>
    console.log(clip(`  ${s.id} ${s.feature} -> ${s.code_evidence}`)),
  );
  section("FILES", files, limit(MAX_FILES), (f) => console.log(clip(`  ${f.name}: ${f.text}`)));
  if (known.length + features.length + files.length === 0) {
    console.log("Nothing found. Try fewer or other words, then search the code text.");
  }
}

const args = process.argv.slice(2);
const query = args.filter((a) => !a.startsWith("--")).join(" ");
const { terms } = JSON.parse(read("companion/scripts/code-glossary.json"));
const stories = parseCsv(read("feature-user-stories.csv"));

if (args.includes("--check")) process.exitCode = check(terms, stories);
else if (query) search(query, args.includes("--all"), terms, stories);
else {
  console.error("Usage: npm run find-code -- [--all] <words>   |   npm run find-code -- --check");
  process.exitCode = 1;
}
