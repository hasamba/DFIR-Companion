// Project lint rules for the server and the extension. One rule per defect that shipped more than once.
//
// Each rule names the bugs it comes from and the helper to use instead. They are separate rules, not
// `no-restricted-syntax` selectors, so that eslint-suppressions.json can count them one by one.

/** A rule that reports every node a selector matches. */
const ban = (selectors, message, { allow = [] } = {}) => ({
  meta: { type: "problem", schema: [], messages: { banned: message }, docs: { allow } },
  create(context) {
    const file = context.filename.replace(/\\/g, "/");
    // lintSites.test.ts asks for every site, the allowed files' too, and holds each one by name.
    if (!context.settings?.dfirNoAllow && allow.some((suffix) => file.endsWith(suffix))) return {};
    return Object.fromEntries(
      [selectors].flat().map((s) => [s, (node) => context.report({ node, messageId: "banned" })]),
    );
  },
});

// A string flag that creates, truncates or appends: "w", "wx", "a+", "xw", "as". "r" and "r+" do not.
const WRITE_FLAG = "/^[xs]*[wa][x+s]*$/";

const TIME_FIELD =
  "/^(timestamp|createdAt|updatedAt|markedAt|importedAt|startedAt|finishedAt|firstSeen|lastSeen)$/";

const FS = "/^(fs|fsp|fsPromises|promises)$/";

/** True when the node runs inside a `try` block of its own function. */
function insideTry(node) {
  for (let child = node, up = node.parent; up; child = up, up = up.parent) {
    if (up.type === "TryStatement" && up.block === child) return true;
    if (/Function/.test(up.type)) return false;
  }
  return false;
}

const problem = (message, create) => ({
  meta: { type: "problem", schema: [], messages: { banned: message } },
  create,
});

const HANDLES_IT = /\bthrow\b|log|warn|note|report|error\s*\(|Error\(|reject|fail/i;

// Tidying up, or asking whether something is there: a failure is an expected answer or changes nothing.
const TIDY_OR_PROBE =
  /^(rm|rmdir|unlink|rmSync|unlinkSync|close|closeSync|destroy|cancel|abort|kill|release|end|terminate|stat|lstat|statSync|lstatSync|access|accessSync|existsSync|realpath|realpathSync|URL|parse|decodeURIComponent|test|BigInt|stripBom)$/;

/** True when every call in the guarded code only tidies up or probes. */
function onlyTidiesOrProbes(sourceCode, node) {
  const names = [...sourceCode.getText(node).matchAll(/([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*>)?\(/g)]
    .map((m) => m[1])
    .filter((name) => !/^(if|for|while|switch|return|await|catch|function)$/.test(name));
  return names.length > 0 && names.every((name) => TIDY_OR_PROBE.test(name));
}

/** A catch handler that drops the error: it neither reads it, reports it, nor says in a comment why not. */
function dropsTheError(sourceCode, body, param) {
  const text = sourceCode.getText(body);
  const reads = param?.type === "Identifier" && new RegExp(`\\b${param.name}\\b`).test(text);
  if (body.type !== "BlockStatement") return !reads;
  return !reads && !HANDLES_IT.test(text) && sourceCode.getCommentsInside(body).length === 0;
}

/** The executor's reject parameter, when it is kept for later instead of only called here. */
function keptRejecter(sourceCode, executor) {
  const reject = executor?.params?.[1];
  if (reject?.type !== "Identifier") return false;
  const [variable] = sourceCode.getDeclaredVariables(executor).filter((v) => v.name === reject.name);
  return Boolean(
    variable?.references.some(({ identifier }) => {
      const up = identifier.parent;
      return (
        (up.type === "AssignmentExpression" && up.right === identifier) ||
        (up.type === "Property" && up.value === identifier)
      );
    }),
  );
}

export const serverRules = {
  // A promise whose reject is kept may be rejected before anyone waits for it, and Node ends the
  // process for an unhandled rejection.
  "no-unhandled-deferred": problem(
    "This promise can be rejected before anyone waits for it, and an unhandled rejection ends the server. Add `promise.catch(() => {})` where it is made; every real awaiter still sees the error.",
    (context) => ({
      "VariableDeclarator > NewExpression.init[callee.name='Promise']"(node) {
        if (!keptRejecter(context.sourceCode, node.arguments[0])) return;
        const name = node.parent.id.name;
        let scope = node.parent;
        while (scope.parent && !/Function|Program/.test(scope.type)) scope = scope.parent;
        const rest = context.sourceCode.getText(scope);
        if (
          new RegExp(`\\b${name}\\s*\\.\\s*(catch|finally\\([^)]*\\)\\.catch|then\\([^)]*,)\\s*`).test(rest)
        )
          return;
        context.report({ node, messageId: "banned" });
      },
    }),
  ),

  // #760 #854 #855 #856 #927 #3136 #3158: a bare fetch has no deadline, follows redirects with its
  // credentials, and can reach the host's own network.
  "no-bare-fetch": ban(
    [
      "CallExpression[callee.name='fetch']",
      "CallExpression[callee.object.name='globalThis'][callee.property.name='fetch']",
    ],
    "Bare fetch(): use the guarded client (routes/outboundFetchGuard.ts) or take a `fetch` from the caller. A direct call has no deadline, no redirect rule and no internal-address check.",
    {
      allow: [
        // Each owns its timeout and redirect rule, and its host is fixed or set by the administrator.
        "src/analysis/presidio.ts",
        "src/integrations/cloudCollectGcp/gcpWire.ts",
        "src/integrations/cloudCollectMicrosoft/microsoftWire.ts",
        "src/routes/slashCommand.ts",
      ],
    },
  ),

  // #251 #2152 #2764 #3181 #3191 3d67fd9e4 9f1c3b643: a crash mid-write leaves half a file, a bare rename
  // fails while a Windows sync client holds the target, and neither asks whether the case still exists.
  // #4436: open(path, "wx") then write shows every reader an empty file under its final name.
  "no-raw-state-write": ban(
    [
      "CallExpression[callee.name=/^(writeFile|appendFile|rename|writeFileSync|appendFileSync|renameSync)$/]",
      "CallExpression[callee.object.name=/^(fs|fsp|promises|fsPromises)$/][callee.property.name=/^(writeFile|appendFile|rename|writeFileSync|appendFileSync|renameSync)$/]",
      `CallExpression[callee.name=/^open(Sync)?$/][arguments.1.value=${WRITE_FLAG}]`,
      `CallExpression[callee.object.name=/^(fs|fsp|promises|fsPromises)$/][callee.property.name='open'][arguments.1.value=${WRITE_FLAG}]`,
      // Any object: an injected fs (`this.fs.openSync`) writes the same file.
      `CallExpression[callee.property.name='openSync'][arguments.1.value=${WRITE_FLAG}]`,
    ],
    "Raw file write: use atomicWrite (storage/atomicWrite.ts). It writes beside the target, renames with a retry, and refuses a deleted case. For a file that must not replace another, use publishNewFile (storage/publishNewFile.ts).",
    {
      allow: [
        "src/storage/atomicWrite.ts",
        "src/storage/atomicWriteSync.ts",
        "src/storage/publishNewFile.ts",
      ],
    },
  ),

  // #862 #863: scryptSync on a request path stops every other request while it runs.
  "no-sync-crypto": ban(
    [
      "CallExpression[callee.name=/^(scrypt|pbkdf2|hkdf)Sync$/]",
      "CallExpression[callee.property.name=/^(scrypt|pbkdf2|hkdf)Sync$/]",
    ],
    "Synchronous key derivation blocks the event loop for every analyst. Use the async form.",
    {
      allow: [
        // Run once at boot or inside a worker, never on a request.
        "src/analysis/zipCrypto.ts",
        "src/integrations/cloudAccounts/vaultCrypto.ts",
        "src/integrations/serverSets/secretBox.ts",
      ],
    },
  ),

  // fbe6906e0 3557a5a9b and the 30 Windows failures of v0.35.0: "/D:/a/…" is not a path.
  "no-url-pathname-as-path": ban(
    "MemberExpression[property.name='pathname'] > NewExpression[callee.name='URL']:has(MetaProperty)",
    "`new URL(…, import.meta.url).pathname` is not a file path on Windows. Use fileURLToPath().",
  ),

  // #515: a character split across two chunks decodes to two U+FFFD.
  "no-chunk-to-string": ban(
    "CallExpression[callee.property.name='on'][arguments.0.value='data'] AssignmentExpression[operator='+='] > .right:matches([callee.property.name='toString'], [callee.name='String'])",
    "Decoding each chunk alone breaks any multi-byte character that crosses a chunk. Call stream.setEncoding('utf8') first.",
  ),

  // #3390 e797829bf faf5dca55: an operator who sets 0 gets the default.
  "no-zero-swallowing-default": ban(
    [
      "LogicalExpression[operator='||']:not([right.value=0]) > CallExpression.left[callee.name=/^(Number|parseInt|parseFloat)$/]",
      "LogicalExpression[operator='||']:not([right.value=0]) > CallExpression.left[callee.object.name='Number'][callee.property.name=/^parse/]",
    ],
    "`Number(x) || fallback` throws away an explicit 0. Test Number.isFinite() and then choose.",
  ),

  // #3272 #3317 #3332 c6b3cd206: "10.20.30.40".split(".")[0] is "10", and two machines become one.
  "no-first-label-split": ban(
    "MemberExpression[computed=true][property.value=0] > CallExpression.object[callee.property.name='split'][arguments.0.value='.']",
    "Cutting a host at its first dot turns an IP address into one number. Use shortHostKey() (analysis/hostShortKey.ts), which leaves addresses whole.",
  ),

  // e885cc89a #4113 #4116 #4126: "…:00Z" sorts after "…:00.500Z", and an offset is not compared at all.
  "no-timestamp-text-compare": ban(
    [
      `BinaryExpression[operator=/^[<>]=?$/]:has(> MemberExpression.left[property.name=${TIME_FIELD}]):has(> MemberExpression.right[property.name=${TIME_FIELD}])`,
      `CallExpression[callee.property.name='localeCompare'][callee.object.property.name=${TIME_FIELD}]`,
    ],
    "ISO times do not sort as text when fractions or offsets differ. Compare Date.parse() values.",
  ),

  // ddc92daa8 b35e04ede #939 #940 32f489109 439825dae: the cut removes the last parts of the key, so two
  // hosts or two commands become one event.
  "no-truncated-key": ban(
    [
      "Property[key.name=/Key$/] > CallExpression.value[callee.property.name=/^(slice|substring)$/][arguments.0.value=0]",
      "VariableDeclarator[id.name=/Key$/] > CallExpression.init[callee.property.name=/^(slice|substring)$/][arguments.0.value=0]",
      "Property[key.name=/Key$/] BinaryExpression > CallExpression[callee.property.name='slice'][callee.object.type=/Literal/][arguments.0.value=0]",
    ],
    "Cutting a grouping key merges records that differ only after the cut. Use boundedAggKey() (analysis/aggKey.ts), which hashes the rest.",
  ),

  // f1ee59dcc: a cookie of "%" throws URIError and the request answers 500.
  "no-unguarded-decode": problem(
    "decodeURIComponent() throws on a malformed % sequence, and this text comes from outside. Put it in a try, or keep the raw text.",
    (context) => ({
      "CallExpression[callee.name=/^decodeURI(Component)?$/]"(node) {
        if (!insideTry(node)) context.report({ node, messageId: "banned" });
      },
    }),
  ),

  // #247 #430 #1828 73fd0c253: a few kilobytes inflate to gigabytes.
  "no-uncapped-inflate": problem(
    "Decompression without `maxOutputLength`: a small file can fill the memory.",
    (context) => ({
      "CallExpression:matches([callee.name=/^(inflate|inflateRaw|gunzip|unzip|brotliDecompress)(Sync)?$/], [callee.property.name=/^(inflate|inflateRaw|gunzip|unzip|brotliDecompress)(Sync)?$/])"(
        node,
      ) {
        if (!/maxOutputLength/.test(context.sourceCode.getText(node)))
          context.report({ node, messageId: "banned" });
      },
    }),
  ),

  // #2827 #3633: about 120,000 arguments overflow the stack, and evidence has more rows than that.
  "no-unbounded-spread": ban(
    [
      "CallExpression[callee.object.name='Math'] > SpreadElement.arguments",
      "CallExpression[callee.property.name=/^(push|unshift)$/] > SpreadElement.arguments:matches([argument.type='Identifier'], [argument.type='MemberExpression'])",
    ],
    "Spreading a list into a call overflows the stack on large evidence. Use a loop or reduce().",
  ),

  // 179d4cf2d ab1c1725c b13b5515d: a key named __proto__ is lost, or changes every object.
  "no-plain-object-map": problem(
    "A plain object used as a map mishandles the keys __proto__ and constructor. Use a Map, or Object.create(null).",
    (context) => ({
      "VariableDeclarator[init.type='ObjectExpression'][init.properties.length=0]"(node) {
        if (/Record<\s*string/.test(context.sourceCode.getText(node.id)))
          context.report({ node, messageId: "banned" });
      },
    }),
  ),

  // #243 #818 #1841 #1846 #1847 #1849 #1857 139998550 1465ba42d: a link swapped in after the check is
  // followed, a FIFO hangs the server, and a large file fills the memory.
  "no-raw-read": ban(
    [
      "CallExpression[callee.name=/^(readFile|readFileSync|createReadStream)$/]",
      `CallExpression[callee.object.name=${FS}][callee.property.name=/^(readFile|readFileSync|createReadStream)$/]`,
    ],
    "Raw file read: it follows links and has no size limit. Use readFileNoFollow or openNoFollow (storage/noFollowRead.ts).",
    { allow: ["src/storage/noFollowRead.ts", "src/storage/caseFileRead.ts"] },
  ),

  // #246 #516: a URL lands in logs, proxies and error messages.
  "no-secret-in-query": problem(
    "A secret in a query string is written to logs and proxies. Send it in a header.",
    (context) => ({
      TemplateLiteral(node) {
        node.expressions.forEach((expression, i) => {
          if (/[?&](api_?key|key|token|auth|secret|access_token)=$/i.test(node.quasis[i].value.raw))
            context.report({ node: expression, messageId: "banned" });
        });
      },
    }),
  ),

  // 39e1f189a #2768 #2776 #3180 #3183 #3185 #3190 #3262 #3696 17b2d9aa0: the failure looked like "nothing there".
  "no-silent-catch": problem(
    "This catch drops the error. Log it, return it as a failure, or say in a comment inside the block why nobody needs to know.",
    (context) => ({
      CatchClause(node) {
        if (onlyTidiesOrProbes(context.sourceCode, node.parent.block)) return;
        if (dropsTheError(context.sourceCode, node.body, node.param))
          context.report({ node, messageId: "banned" });
      },
      "CallExpression[callee.property.name='catch'] > :function.arguments"(node) {
        if (onlyTidiesOrProbes(context.sourceCode, node.parent.callee.object)) return;
        if (dropsTheError(context.sourceCode, node.body, node.params[0]))
          context.report({ node, messageId: "banned" });
      },
    }),
  ),

  // #427 0f30ab5d7 9d64d2632: a case id of "../x" leaves the cases folder.
  "no-case-path-join": ban(
    [
      "CallExpression[callee.name='join'] > Identifier.arguments[name='caseId']",
      "CallExpression[callee.name='join'] > MemberExpression.arguments[property.name='caseId']",
    ],
    "Building a case path by hand skips the id check. Use the store's caseDir().",
    { allow: ["src/storage/caseStore.ts", "src/storage/caseDeleteRecovery.ts"] },
  ),
};
