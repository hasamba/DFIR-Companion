// The counter of workCounter.mjs inside one SQLite worker: rows and statements, written to the file
// before the worker's answer leaves, so they are on disk when the request ends.
const { appendFileSync } = require("node:fs");
const { parentPort } = require("node:worker_threads");

module.exports = (out) => {
  const { StatementSync } = process.getBuiltinModule("node:sqlite");
  let pending = { rows: 0, statements: 0 };
  const flush = () => {
    if (!pending.rows && !pending.statements) return;
    appendFileSync(out, `${JSON.stringify(pending)}\n`);
    pending = { rows: 0, statements: 0 };
  };
  const count = (name, rowsOf) => {
    const real = StatementSync.prototype[name];
    StatementSync.prototype[name] = function (...args) {
      pending.statements++;
      return rowsOf(real.apply(this, args));
    };
  };
  count("all", (result) => ((pending.rows += result.length), result));
  count("get", (result) => ((pending.rows += result === undefined ? 0 : 1), result));
  count("run", (result) => result);
  count("iterate", (iterator) => {
    const next = iterator.next.bind(iterator);
    iterator.next = () => {
      const step = next();
      if (!step.done) pending.rows++;
      return step;
    };
    return iterator;
  });
  const post = parentPort.postMessage.bind(parentPort);
  parentPort.postMessage = (...args) => (flush(), post(...args));
};
