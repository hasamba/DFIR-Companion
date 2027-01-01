// Project lint rules for the server and the extension. One rule per defect that shipped more than once.
//
// Each rule names the bugs it comes from and the helper to use instead. They are separate rules, not
// `no-restricted-syntax` selectors, so that eslint-suppressions.json can count them one by one.

/** A rule that reports every node a selector matches. */
const ban = (selectors, message, { allow = [] } = {}) => ({
  meta: { type: "problem", schema: [], messages: { banned: message } },
  create(context) {
    const file = context.filename.replace(/\\/g, "/");
    if (allow.some((suffix) => file.endsWith(suffix))) return {};
    return Object.fromEntries(
      [selectors].flat().map((s) => [s, (node) => context.report({ node, messageId: "banned" })]),
    );
  },
});

// A string flag that creates, truncates or appends: "w", "wx", "a+", "xw", "as". "r" and "r+" do not.
const WRITE_FLAG = "/^[xs]*[wa][x+s]*$/";

const TIME_FIELD =
  "/^(timestamp|createdAt|updatedAt|markedAt|importedAt|startedAt|finishedAt|firstSeen|lastSeen)$/";

export const serverRules = {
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
};
