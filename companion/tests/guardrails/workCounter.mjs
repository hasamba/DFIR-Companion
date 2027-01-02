// Preloaded (node --import) into a guardrail server and, through execArgv, into its SQLite workers.
// It appends one JSON line per unit of work to the file named in its own URL (?out=): rows and
// statements read from SQLite, whole-case loads asked of the worker pool, bytes read from case files.
// routeBudgetHarness.ts reads the file around a request. It changes no answer.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { fileURLToPath } from "node:url";
import workers from "node:worker_threads";

const out = new URL(import.meta.url).searchParams.get("out");
const append = fs.appendFileSync;
const note = (entry) => append(out, `${JSON.stringify(entry)}\n`);

// `--import` does not run in a worker started from a string, which the SQLite workers are, so each
// one is handed the counter as the first statement of its source.
const inWorker = fileURLToPath(new URL("./workCounterWorker.cjs", import.meta.url));
const Real = workers.Worker;
workers.Worker = class extends Real {
  constructor(source, options) {
    const prelude = `require(${JSON.stringify(inWorker)})(${JSON.stringify(out)});\n`;
    super(options?.eval ? prelude + source : source, options);
  }
  postMessage(message, ...rest) {
    // Opens a paged read of every row of a case (analysis/stateLoadPaged.ts). An overview load,
    // which leaves the forensic rows out, is the single `loadState` op and is counted by its rows.
    if (message?.op === "loadStateOpen") note({ loads: 1 });
    return super.postMessage(message, ...rest);
  }
};

// Bytes read from disk below a cases root. Program files (rules, assets) are not case work.
const inCase = (path) => /[\\/]cases[\\/]/.test(String(path));
const disk = (path, bytes) => inCase(path) && bytes && note({ disk: bytes });
const readFileSync = fs.readFileSync;
fs.readFileSync = function (path, ...rest) {
  const result = readFileSync.call(this, path, ...rest);
  disk(path, result.length);
  return result;
};
const readFile = fs.promises.readFile;
fs.promises.readFile = async function (path, ...rest) {
  const result = await readFile.call(this, path, ...rest);
  disk(path, result.length);
  return result;
};
const open = fs.promises.open;
fs.promises.open = async function (path, ...rest) {
  const handle = await open.call(this, path, ...rest);
  if (!inCase(path)) return handle;
  const read = handle.read.bind(handle);
  handle.read = async (...args) => {
    const result = await read(...args);
    disk(path, result.bytesRead);
    return result;
  };
  const whole = handle.readFile.bind(handle);
  handle.readFile = async (...args) => {
    const result = await whole(...args);
    disk(path, result.length);
    return result;
  };
  return handle;
};
const createReadStream = fs.createReadStream;
fs.createReadStream = function (path, ...rest) {
  const stream = createReadStream.call(this, path, ...rest);
  stream.once("close", () => disk(path, stream.bytesRead));
  return stream;
};
syncBuiltinESMExports();
