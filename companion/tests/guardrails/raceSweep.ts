// Source analysis for raceSweep.test.ts: (path, text) → findings. It reads one file at a time with the
// TypeScript parser and imports nothing from src/, so it can also be run over an older tree.
//
// Rules:
//   lost-update     state is read, and later saved, with no lock that covers both.
//   stale-write     what was read is written back, changed or completed, with no lock over both,
//                   whatever the reader and the writer are called.
//   locked-helper   a function declared `…Locked` is called where no lock is visible.
//   optional-lock   a lock that falls back to a function that locks nothing.
//   stale-status    closed/archived is checked before waiting for a lock, and not again inside it.
//   empty-on-error  a failed read of a file that is also written is answered with an empty value.
//   unguarded-start a job is registered with nothing that stops a second one of its kind.
//   late-claim      "already running?" is asked, then awaited on, before the claim is made.
//
// A lock is recognised by shape: a callback handed to `…runExclusive`, `…Exclusive`, `serialized`,
// `enqueue`, `lock` or `update…`. A caller that holds the lock says so with a `…Locked` name, or is
// a private function whose every call in the file is already under one.
import ts from "typescript";

export type Rule =
  | "lost-update"
  | "stale-write"
  | "locked-helper"
  | "optional-lock"
  | "stale-status"
  | "empty-on-error"
  | "unguarded-start"
  | "late-claim";

export interface Finding {
  readonly rule: Rule;
  /** path:function:rule — stable while code moves inside the file. */
  readonly key: string;
  readonly line: number;
  readonly detail: string;
}

const LOCK_CALLEE =
  /(Exclusive|^runPastHolds|^runSized|^seriali[sz]ed?|^enqueue\w*|^mutate|^queued?|^lock|^locked$|^with\w*Lock|^update\w*)$/;
const DECLARED_HELD = /[a-z]Locked$/;
const NOT_A_HELPER = /^(is|was|has|get)[A-Z]|Unlocked$/;
const READ_VERB = /^(load|read|list|get|find|exists|has|peek|current|latest)([A-Z_]\w*)?$/;
const EXISTS_VERB = /^(exists|has|find|\w+Exists)([A-Z]\w*)?$/;
const SAVE_VERB = /^(save|write|persist|put|replace|overwrite)([A-Z_]\w*)?$/;
const CREATE_VERB = /^(create|add|insert)([A-Z_]\w*)?$/;
const FS_READ = /^(readFile|readFileSync|readStateJson|readSideRows|readdir|readRows)$/;
const FS_WRITE =
  /^(atomicWrite|replaceStateFile|replaceStateLedger|atomicWriteSync|writeFile|writeFileSync|writeJson\w*)$/;
const FS_ANY_WRITE =
  /\b(atomicWrite\w*|replaceState\w*|writeFile\w*|appendFile\w*|publishNewFile|renameSync|rename)\(|\.save\(/;
const STATUS_CALL = /^(isFrozenCase|frozenCaseRefusal|isFrozen|isCaseFrozen|isClosed\w*|caseIsClosed)$/;
const ROUTE_VERB = /^(post|put|patch|delete)$/;

type Fn = ts.FunctionLikeDeclaration;

const isFn = (node: ts.Node): node is Fn =>
  ts.isArrowFunction(node) ||
  ts.isFunctionExpression(node) ||
  ts.isFunctionDeclaration(node) ||
  ts.isMethodDeclaration(node) ||
  ts.isConstructorDeclaration(node) ||
  ts.isGetAccessorDeclaration(node);

function calleeName(call: ts.CallExpression): string {
  const e = call.expression;
  if (ts.isIdentifier(e)) return e.text;
  return ts.isPropertyAccessExpression(e) ? e.name.text : "";
}

const receiverOf = (call: ts.CallExpression): string =>
  ts.isPropertyAccessExpression(call.expression) ? call.expression.expression.getText() : "";

const routeOf = (call: ts.CallExpression): string | undefined => {
  const [path] = call.arguments;
  const verb = calleeName(call);
  return /^(get|post|put|patch|delete)$/.test(verb) && path && ts.isStringLiteralLike(path)
    ? `${verb.toUpperCase()} ${path.text}`
    : undefined;
};

/** The name a function can be known by; undefined for a callback that belongs to its surroundings. */
function ownName(fn: Fn): string | undefined {
  if (ts.isConstructorDeclaration(fn)) return "constructor";
  if (fn.name && ts.isIdentifier(fn.name)) return fn.name.text;
  if (fn.name && ts.isPrivateIdentifier(fn.name)) return fn.name.text;
  const p = fn.parent;
  if ((ts.isVariableDeclaration(p) || ts.isPropertyAssignment(p)) && ts.isIdentifier(p.name))
    return p.name.text;
  if (ts.isPropertyDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text;
  return ts.isCallExpression(p) ? routeOf(p) : undefined;
}

/** The nearest named function around `node`. */
function unitOf(node: ts.Node): Fn | undefined {
  let outermost: Fn | undefined;
  for (let n: ts.Node | undefined = node; n; n = n.parent) {
    if (!isFn(n)) continue;
    if (ownName(n)) return n;
    outermost = n;
  }
  return outermost;
}

const unitName = (node: ts.Node): string => {
  const unit = unitOf(node);
  return (unit && ownName(unit)) || "<module>";
};

type IsLock = (call: ts.CallExpression) => boolean;

/** `tail.then(work)` in a function that stores the new tail under a key: a hand-rolled per-key chain. */
const isPromiseChain = (call: ts.CallExpression): boolean => {
  if (calleeName(call) !== "then") return false;
  const unit = unitOf(call);
  return Boolean(unit && /(chain|queue|tail|lock)\w*\.set\(/i.test(unit.getText()));
};

/** Names that lock by shape, plus this file's own wrappers that hand their callback to one. */
function lockTest(fns: Fn[], calls: ts.CallExpression[]): IsLock {
  const wrappers = new Set<string>();
  const shaped: IsLock = (c) =>
    LOCK_CALLEE.test(calleeName(c)) || wrappers.has(calleeName(c)) || isPromiseChain(c);
  for (let grew = true; grew;) {
    grew = false;
    for (const fn of fns) {
      const name = ownName(fn);
      if (!name || wrappers.has(name)) continue;
      const params = fn.parameters.map((p) => p.name.getText());
      const passes = calls.some(
        (c) =>
          c.pos >= fn.pos &&
          c.end <= fn.end &&
          shaped(c) &&
          c.arguments.some((a) => params.includes(a.getText())),
      );
      if (passes) {
        wrappers.add(name);
        grew = true;
      }
    }
  }
  return shaped;
}

const isLockArgument = (fn: ts.Node, isLock: IsLock): boolean => {
  const p = fn.parent;
  return Boolean(p && ts.isCallExpression(p) && p.arguments.includes(fn as ts.Expression) && isLock(p));
};

interface FileFacts {
  readonly calls: ts.CallExpression[];
  readonly fns: Fn[];
  readonly held: ReadonlySet<Fn>;
  readonly isLock: IsLock;
  /** This file's functions that take a lock in their own body. */
  readonly takers: ReadonlySet<string>;
}

/** The lock callback (or held function) that covers `node`; undefined when none is visible. */
function regionOf(node: ts.Node, held: ReadonlySet<Fn>, isLock: IsLock): ts.Node | undefined {
  for (let n: ts.Node | undefined = node; n; n = n.parent) {
    if (!isFn(n)) continue;
    const name = ownName(n);
    if (isLockArgument(n, isLock) || held.has(n) || (name && DECLARED_HELD.test(name))) return n;
  }
  return undefined;
}

const isPrivate = (fn: Fn): boolean => {
  if (ts.isMethodDeclaration(fn))
    return (
      ts.isPrivateIdentifier(fn.name) ||
      Boolean(ts.getModifiers(fn)?.some((m) => m.kind === ts.SyntaxKind.PrivateKeyword))
    );
  const statement = ts.isFunctionDeclaration(fn)
    ? fn
    : ts.isVariableDeclaration(fn.parent)
      ? fn.parent.parent.parent
      : undefined;
  if (!statement || !ts.canHaveModifiers(statement)) return false;
  return !ts.getModifiers(statement)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
};

const localCallName = (call: ts.CallExpression): string | undefined => {
  const recv = receiverOf(call);
  return recv === "" || recv === "this" ? calleeName(call) : undefined;
};

/** Functions handed to a lock by name, and private ones whose every call in this file is under one. */
function heldFunctions(fns: Fn[], calls: ts.CallExpression[], isLock: IsLock): Set<Fn> {
  const handed = new Set(
    calls
      // `hash.update(text)` hands over data, not work.
      .filter((c) => isLock(c) && !/^update/.test(calleeName(c)))
      .flatMap((c) => c.arguments.filter(ts.isIdentifier).map((a) => a.text)),
  );
  const held = new Set<Fn>(fns.filter((f) => handed.has(ownName(f) ?? "\0")));
  for (let grew = true; grew;) {
    grew = false;
    for (const fn of fns) {
      const name = ownName(fn);
      if (!name || held.has(fn) || !isPrivate(fn)) continue;
      const uses = calls.filter((c) => localCallName(c) === name);
      if (uses.length && uses.every((c) => regionOf(c, held, isLock))) {
        held.add(fn);
        grew = true;
      }
    }
  }
  return held;
}

function facts(source: ts.SourceFile): FileFacts {
  const calls: ts.CallExpression[] = [];
  const fns: Fn[] = [];
  const walk = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) calls.push(node);
    if (isFn(node)) fns.push(node);
    ts.forEachChild(node, walk);
  };
  walk(source);
  const isLock = lockTest(fns, calls);
  const takers = new Set(
    calls.filter(isLock).flatMap((c) => {
      const unit = unitOf(c);
      return (unit && ownName(unit)) || [];
    }),
  );
  return { calls, fns, isLock, takers, held: heldFunctions(fns, calls, isLock) };
}

interface LocalKinds {
  readonly readers: ReadonlySet<string>;
  readonly savers: ReadonlySet<string>;
}

/** Which of this file's own functions read state, and which save it without a lock of their own. */
function localKinds({ calls, fns, held, isLock }: FileFacts): LocalKinds {
  const named = fns.filter((f) => ownName(f));
  const closure = (primitive: (c: ts.CallExpression) => boolean): Set<string> => {
    const found = new Set<string>();
    for (let grew = true; grew;) {
      grew = false;
      for (const fn of named) {
        const name = ownName(fn)!;
        if (found.has(name)) continue;
        const inside = calls.filter((c) => c.pos >= fn.pos && c.end <= fn.end);
        if (inside.some((c) => primitive(c) || found.has(localCallName(c) ?? "\0"))) {
          found.add(name);
          grew = true;
        }
      }
    }
    return found;
  };
  const bare = (c: ts.CallExpression): boolean => {
    const region = regionOf(c, new Set(), isLock);
    return !region || held.has(region as Fn);
  };
  return {
    readers: closure((c) => FS_READ.test(calleeName(c)) || /^(load\w*)$/.test(calleeName(c))),
    savers: closure(
      (c) =>
        bare(c) && (FS_WRITE.test(calleeName(c)) || (SAVE_VERB.test(calleeName(c)) && receiverOf(c) !== "")),
    ),
  };
}

interface Access {
  readonly call: ts.CallExpression;
  readonly kind: "read" | "save" | "create";
  /** What the access is on: two accesses with one target touch the same state. */
  readonly target: string;
  readonly exists: boolean;
  readonly noun: string;
}

function accessOf(call: ts.CallExpression, local: LocalKinds): Access | undefined {
  const name = calleeName(call);
  const recv = receiverOf(call);
  const first = call.arguments[0]?.getText() ?? "";
  const at = (kind: Access["kind"], target: string): Access => ({
    call,
    kind,
    target,
    exists: EXISTS_VERB.test(name),
    noun: name.replace(/^[a-z]+/, ""),
  });
  if (FS_READ.test(name)) return at("read", `file ${first}`);
  if (FS_WRITE.test(name)) return at("save", `file ${first}`);
  const here = recv === "" || recv === "this";
  const target = here ? "this file's store" : recv;
  if (here && local.savers.has(name) && SAVE_VERB.test(name)) return at("save", target);
  if (here && local.readers.has(name) && !SAVE_VERB.test(name) && !CREATE_VERB.test(name))
    return at("read", target);
  if (READ_VERB.test(name) || EXISTS_VERB.test(name)) return at("read", target);
  if (!here && SAVE_VERB.test(name)) return at("save", target);
  if (CREATE_VERB.test(name)) return at("create", target);
  return undefined;
}

/** `loadOverview`/`saveOverview` and `load`/`save` name one record; `getCaseMeta`/`saveImport` do not. */
const sameRecord = (read: Access, write: Access): boolean =>
  read.noun.startsWith(write.noun) || write.noun.startsWith(read.noun);

/** True when the promise is waited for, so another request can run between this call and the next. */
function isAwaited(call: ts.CallExpression): boolean {
  let node: ts.Node = call;
  while (node.parent) {
    const p: ts.Node = node.parent;
    if (ts.isAwaitExpression(p) || ts.isReturnStatement(p)) return true;
    if (ts.isArrowFunction(p) && p.body === node) return true;
    const chained = ts.isPropertyAccessExpression(p) || (ts.isCallExpression(p) && p.expression === node);
    const grouped =
      ts.isParenthesizedExpression(p) ||
      ts.isArrayLiteralExpression(p) ||
      (ts.isCallExpression(p) && /Promise\.(all|allSettled)$/.test(p.expression.getText())) ||
      (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken);
    if (!chained && !grouped) return false;
    node = p;
  }
  return false;
}

const covers = (region: ts.Node, node: ts.Node): boolean => node.pos >= region.pos && node.end <= region.end;

type Report = (rule: Rule, node: ts.Node, detail: string) => void;

function lostUpdates(f: FileFacts, local: LocalKinds, report: Report): void {
  const accesses = f.calls
    .filter(isAwaited)
    .flatMap((c) => accessOf(c, local) ?? [])
    .map((a) => ({ ...a, unit: unitOf(a.call), region: regionOf(a.call, f.held, f.isLock) }));
  for (const write of accesses) {
    if (write.kind === "read") continue;
    const before = accesses.filter(
      (r) =>
        r.kind === "read" &&
        r.unit === write.unit &&
        r.target === write.target &&
        sameRecord(r, write) &&
        // Before the save, or among its own arguments.
        r.call !== write.call &&
        r.call.pos < write.call.end &&
        (write.kind === "save" || (r.exists && ts.isAwaitExpression(write.call.parent))),
    );
    if (!before.length || before.some((r) => r.region && covers(r.region, write.call))) continue;
    report(
      "lost-update",
      write.call,
      `${write.call.expression.getText()} follows ${before[0].call.expression.getText()} ` +
        (write.region ? "but only the write is locked" : "with no lock around both"),
    );
  }
}

function lockedHelpers(f: FileFacts, report: Report): void {
  for (const call of f.calls) {
    const name = calleeName(call);
    if (!DECLARED_HELD.test(name) || NOT_A_HELPER.test(name) || regionOf(call, f.held, f.isLock)) continue;
    // `runLocked(id, fn)` and `archiveCaseLocked(id)` take the lock themselves.
    if (call.arguments.some(isFn) || f.takers.has(name)) continue;
    report("locked-helper", call, `${name}() is called where no lock is visible`);
  }
}

function optionalLocks(source: ts.SourceFile, f: FileFacts, report: Report): void {
  // `if (lock) await lock.runExclusive(id, write); else await write();`
  for (const fn of f.held) {
    const name = ownName(fn);
    for (const call of f.calls)
      if (
        ts.isIdentifier(call.expression) &&
        call.expression.text === name &&
        !regionOf(call, f.held, f.isLock)
      )
        report("optional-lock", call, `${name}() also runs outside the lock it is handed to`);
  }
  const walk = (node: ts.Node): void => {
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken &&
      /(unlocked|nolock)/i.test(node.right.getText()) &&
      /(lock|exclusive)/i.test(node.left.getText() + node.right.getText())
    )
      report("optional-lock", node, `${node.getText()} runs without a lock when none was given`);
    ts.forEachChild(node, walk);
  };
  walk(source);
}

/** True when the subtree asks whether the case is closed or archived. */
function asksStatus(node: ts.Node): boolean {
  if (ts.isCallExpression(node) && STATUS_CALL.test(calleeName(node))) return true;
  if (ts.isStringLiteral(node) && (node.text === "closed" || node.text === "archived")) {
    const p = node.parent;
    if (ts.isBinaryExpression(p) && /status/i.test(p.getText())) return true;
  }
  return Boolean(ts.forEachChild(node, (child) => asksStatus(child) || undefined));
}

const writesSomething = (node: ts.Node): boolean =>
  FS_ANY_WRITE.test(node.getText()) ||
  /\.(update|add|remove|set|delete|push|append)\w*\(/.test(node.getText());

const insideWriteRoute = (node: ts.Node): boolean => {
  for (let n: ts.Node | undefined = node; n; n = n.parent)
    if (ts.isCallExpression(n) && ROUTE_VERB.test(calleeName(n)) && routeOf(n)) return true;
  return false;
};

function staleStatus(path: string, f: FileFacts, report: Report): void {
  for (const call of f.calls) {
    const name = calleeName(call);
    // update() re-reads its own record; runUnfrozenExclusive checks the case on entry.
    if (!/(Exclusive|^serialized|^lock|^runSized|^runPastHolds)$/.test(name)) continue;
    if (/Unfrozen/.test(name)) continue;
    const callback = call.arguments.find(isFn);
    if (!callback || asksStatus(callback) || !writesSomething(callback)) continue;
    const unit = unitOf(call);
    if (!unit || asksStatus(unit) === false) {
      // The request gate (composition/caseWriteGuard.ts) checks a write route before it queues.
      const gated = /(^|\/)routes\//.test(path) && insideWriteRoute(call) && /State/.test(name);
      if (gated) report("stale-status", call, `${name}: a close can land while this write waits`);
      continue;
    }
    report("stale-status", call, `closed/archived is not checked again inside ${name}`);
  }
}

const EMPTY_VALUE =
  /^(\[\]|\{\}|null|undefined|""|0|false|new (Map|Set)(<[^>]*>)?\(\)|\{\s*\.\.\.(EMPTY|DEFAULT)\w*\s*\}|(EMPTY|DEFAULT|NO)_\w+|empty\w*\(.*\)|default\w*\(.*\)|\{(\s*\w+:\s*(\[\]|\{\}|null|0|"")\s*,?)+\s*\})$/s;
const MISSING_TEST = /ENOENT|\.code\b|isNotFound|isMissing|isEnoent|isFileMissing|NotFoundError/i;
const READS_STATE =
  /\b(readFile|readFileSync|readdir|readStateJson|readSideRows|readRows)\b|\.(load|read)\w*\(/;

const isEmpty = (e: ts.Expression | undefined): boolean =>
  !e || EMPTY_VALUE.test(e.getText().replace(/ as [\w<>[\]]+$/, ""));

/** A `return <empty>` in a catch block that no "the file does not exist" test guards. */
function unguardedEmpty(block: ts.Block, source: ts.SourceFile): ts.Node | undefined {
  let found: ts.Node | undefined;
  let throws = false;
  const walk = (node: ts.Node, guarded: boolean): void => {
    if (isFn(node)) return;
    if (ts.isThrowStatement(node)) throws = true;
    if (ts.isReturnStatement(node) && isEmpty(node.expression) && !guarded) found ??= node;
    const test = ts.isIfStatement(node) ? node.expression.getText(source) : "";
    ts.forEachChild(node, (child) => walk(child, guarded || MISSING_TEST.test(test)));
  };
  walk(block, false);
  if (throws) return undefined;
  // A catch that returns nothing at all and falls through to the code's own empty answer.
  const silent = block.statements.length === 0;
  return found ?? (silent ? block : undefined);
}

function emptyOnError(source: ts.SourceFile, f: FileFacts, report: Report): void {
  if (!FS_ANY_WRITE.test(source.text)) return;
  const walk = (node: ts.Node): void => {
    if (ts.isTryStatement(node) && node.catchClause && READS_STATE.test(node.tryBlock.getText())) {
      // Only a try whose job is the read: one that also writes is handling something else.
      const bad = FS_ANY_WRITE.test(node.tryBlock.getText())
        ? undefined
        : unguardedEmpty(node.catchClause.block, source);
      if (bad) report("empty-on-error", bad, "a failed read is answered as if there were nothing");
    }
    ts.forEachChild(node, walk);
  };
  walk(source);
  for (const call of f.calls) {
    if (calleeName(call) !== "catch" || !ts.isPropertyAccessExpression(call.expression)) continue;
    const [handler] = call.arguments;
    if (
      !handler ||
      !isFn(handler) ||
      !handler.body ||
      !READS_STATE.test(call.expression.expression.getText())
    )
      continue;
    const body = handler.body;
    const empty = ts.isBlock(body)
      ? unguardedEmpty(body, source)
      : isEmpty(ts.isParenthesizedExpression(body) ? body.expression : body);
    if (empty)
      report("empty-on-error", call.expression.name, ".catch() answers a failed read with an empty value");
  }
}

const ANY_READ =
  /^(load|read|get|peek|current|latest|list)([A-Z_]\w*)?$|^(readFile|readFileSync|readStateJson|readSideRows|readdir|readRows)$/;
const ANY_WRITE =
  /^(atomicWrite|atomicWriteSync|writeFile|writeFileSync|writeJson\w*|save|write|persist|put|replace|overwrite)([A-Z_]\w*)?$/;

/** The names a subtree reads, property names left out. */
function namesIn(node: ts.Node, out = new Set<string>()): Set<string> {
  if (ts.isIdentifier(node) && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node))
    out.add(node.text);
  ts.forEachChild(node, (child) => void namesIn(child, out));
  return out;
}

/** The awaited read the declaration's value comes from, directly or through another of `from`. */
function readBehind(
  declaration: ts.VariableDeclaration,
  from: ReadonlyMap<string, ts.CallExpression>,
): ts.CallExpression | undefined {
  let read: ts.CallExpression | undefined;
  const find = (x: ts.Node): void => {
    if (
      ts.isAwaitExpression(x) &&
      ts.isCallExpression(x.expression) &&
      ANY_READ.test(calleeName(x.expression))
    )
      read ??= x.expression;
    if (!isFn(x)) ts.forEachChild(x, find);
  };
  find(declaration.initializer!);
  for (const name of namesIn(declaration.initializer!)) read ??= from.get(name);
  return read;
}

/** True when the write lands where the read came from: one receiver, or this file's own state. */
function sameSide(read: ts.CallExpression, write: ts.CallExpression): boolean {
  const own = (r: string) => r === "" || r === "this";
  if (receiverOf(read) === receiverOf(write)) return true;
  const ownRead = own(receiverOf(read)) || FS_READ.test(calleeName(read));
  return ownRead && (FS_WRITE.test(calleeName(write)) || own(receiverOf(write)));
}

/** A function's declarations and calls, without those of the functions inside it. */
function ownBody(fn: Fn): { calls: ts.CallExpression[]; declarations: ts.VariableDeclaration[] } {
  const calls: ts.CallExpression[] = [];
  const declarations: ts.VariableDeclaration[] = [];
  const walk = (x: ts.Node): void => {
    if (ts.isCallExpression(x)) calls.push(x);
    if (ts.isVariableDeclaration(x) && x.initializer) declarations.push(x);
    if (x === fn || !isFn(x)) ts.forEachChild(x, walk);
  };
  walk(fn);
  return { calls, declarations };
}

function staleWrites(f: FileFacts, report: Report): void {
  for (const fn of f.fns) {
    const { calls, declarations } = ownBody(fn);
    const from = new Map<string, ts.CallExpression>();
    for (const d of declarations) {
      const read = readBehind(d, from);
      if (read)
        for (const name of ts.isIdentifier(d.name) ? [d.name.text] : namesIn(d.name)) from.set(name, read);
    }
    for (const write of calls) {
      if (!ANY_WRITE.test(calleeName(write))) continue;
      let read: ts.CallExpression | undefined;
      for (const argument of write.arguments) for (const name of namesIn(argument)) read ??= from.get(name);
      if (!read || !sameSide(read, write)) continue;
      const region = regionOf(write, f.held, f.isLock);
      if (region && covers(region, read)) continue;
      report(
        "stale-write",
        write,
        `${write.expression.getText()} writes back what ${read.expression.getText()} read, with no lock around both`,
      );
    }
  }
}

interface Claim {
  readonly test: ts.CallExpression;
  readonly take: ts.CallExpression;
  /** True when something is awaited between asking and taking. */
  readonly late: boolean;
}

/** `if (busy.has(key)) return …; … busy.add(key)` pairs, per function. */
function closestFn(node: ts.Node): ts.Node | undefined {
  let n: ts.Node | undefined = node.parent;
  while (n && !isFn(n)) n = n.parent;
  return n;
}

function claims(source: ts.SourceFile, f: FileFacts): Claim[] {
  const awaits: ts.Node[] = [];
  const walk = (node: ts.Node): void => {
    if (ts.isAwaitExpression(node)) awaits.push(node);
    ts.forEachChild(node, walk);
  };
  walk(source);
  const refuses = (call: ts.CallExpression): ts.IfStatement | undefined => {
    for (let n: ts.Node = call; n.parent && !isFn(n); n = n.parent)
      if (ts.isIfStatement(n.parent) && n.parent.expression === n)
        return /\b(return|throw)\b/.test(n.parent.thenStatement.getText()) ? n.parent : undefined;
    return undefined;
  };
  return f.calls.flatMap((test) => {
    if (!/^(has|isBusy|get)$/.test(calleeName(test))) return [];
    const gate = refuses(test);
    if (!gate) return [];
    const key = test.arguments[0]?.getText();
    const take = f.calls.find(
      (c) =>
        c.pos >= gate.end &&
        /^(add|set)$/.test(calleeName(c)) &&
        receiverOf(c) === receiverOf(test) &&
        c.arguments[0]?.getText() === key &&
        unitOf(c) === unitOf(test),
    );
    if (!take) return [];
    // An await inside the refusing branch ends in return, so only what follows the gate counts.
    // An await inside a callback or an IIFE does not suspend this function.
    const late = awaits.some(
      (a) => a.pos >= gate.end && a.end <= take.pos && closestFn(a) === closestFn(take),
    );
    return [{ test, take, late }];
  });
}

/** The object literal of a `…jobs.register({ kind: "…" })` call. */
/** The object literals a job argument is written as, through `const job = {…}` and `{ ...job }`. */
function literalsOf(node: ts.Expression, depth = 0): ts.ObjectLiteralExpression[] {
  if (ts.isAsExpression(node)) return literalsOf(node.expression, depth);
  if (ts.isObjectLiteralExpression(node))
    return [
      node,
      ...node.properties.flatMap((p) =>
        ts.isSpreadAssignment(p) && depth < 2 ? literalsOf(p.expression, depth + 1) : [],
      ),
    ];
  if (!ts.isIdentifier(node) || depth >= 2) return [];
  let found: ts.Expression | undefined;
  const walk = (n: ts.Node): void => {
    // The nearest declaration above the use: the same name may be declared again elsewhere.
    if (ts.isVariableDeclaration(n) && n.name.getText() === node.text && n.pos < node.pos)
      found = n.initializer ?? found;
    ts.forEachChild(n, walk);
  };
  walk(node.getSourceFile());
  return found ? literalsOf(found, depth + 1) : [];
}

function jobOf(call: ts.CallExpression): ts.ObjectLiteralExpression[] | undefined {
  const name = calleeName(call);
  if (name !== "register" && name !== "runAsRouteJob") return undefined;
  // runAsRouteJob(jobs, res, job, …) registers `job` for its caller.
  const arg = call.arguments[name === "runAsRouteJob" ? 2 : 0];
  const job = arg ? literalsOf(arg) : [];
  return job.some((o) => /\bkind\b/.test(o.getText())) ? job : undefined;
}

function starts(source: ts.SourceFile, f: FileFacts, report: Report): void {
  const found = claims(source, f);
  for (const c of found)
    if (c.late)
      report(
        "late-claim",
        c.take,
        `${c.take.expression.getText()} comes after an await: two starts both pass`,
      );
  for (const call of f.calls) {
    const job = jobOf(call);
    if (!job) continue;
    const named = job.flatMap((o) => o.properties.map((p) => (p.name ? p.name.getText() : "")));
    const exclusive =
      job.some((o) => /\bexclusive:\s*true\b/.test(o.getText())) || named.includes("idempotencyKey");
    const claimed = found.some((c) => !c.late && c.take.end <= call.pos && unitOf(c.take) === unitOf(call));
    if (!exclusive && !claimed && !regionOf(call, f.held, f.isLock))
      report("unguarded-start", call, "a second call while this job runs starts another one");
  }
}

/** The job kinds this file registers as exclusive: a second one replaces the first. */
export function exclusiveKinds(path: string, text: string): string[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  return facts(source).calls.flatMap((call) => {
    const job = (jobOf(call) ?? []).map((o) => o.getText()).join("\n");
    const kind = /\bkind:\s*"([\w-]+)"/.exec(job)?.[1];
    return kind && /\bexclusive:\s*true\b/.test(job) ? [kind] : [];
  });
}

export function sweepSource(path: string, text: string): Finding[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const findings: Finding[] = [];
  const seen = new Map<Rule, Set<ts.Node>>();
  const report: Report = (rule, node, detail) => {
    // One lost update is one finding, whichever of the two shapes saw it first.
    if (rule === "stale-write" && seen.get("lost-update")?.has(node)) return;
    if (seen.get(rule)?.has(node)) return;
    seen.set(rule, (seen.get(rule) ?? new Set<ts.Node>()).add(node));
    const first = `${path}:${unitName(node)}:${rule}`;
    // A second finding in the same function has its own key, so one allow entry cannot hide it.
    const same = findings.filter((x) => x.key === first || x.key.startsWith(`${first}#`)).length;
    const key = same ? `${first}#${same + 1}` : first;
    const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
    findings.push({ rule, key, line, detail });
  };
  const f = facts(source);
  lostUpdates(f, localKinds(f), report);
  staleWrites(f, report);
  lockedHelpers(f, report);
  optionalLocks(source, f, report);
  staleStatus(path, f, report);
  emptyOnError(source, f, report);
  starts(source, f, report);
  return findings;
}
