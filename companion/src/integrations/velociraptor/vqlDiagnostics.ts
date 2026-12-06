// Why a Velociraptor launch failed, in the server's own words.
//
// The `velociraptor query` CLI does NOT fail loudly when VQL fails. `hunt()` and `collect_client()`
// report a refusal by writing to the scope log and returning NULL: the process exits 0, stdout holds
// one `{"Hunt": null}` row, and stderr is EMPTY unless the binary was started with `-v`. So a caller
// that reads rows alone can only say "no hunt id came back" and guess at the cause — which is exactly
// what the Companion did, for the whole life of the feature, and its guess (an ACL) was usually wrong.
//
// spawnVqlOnce therefore runs the binary verbosely and keeps its stderr; these two pure functions turn
// that log into something an analyst can act on.

// One line of the verbose log: "[INFO] 2026-08-18T16:37:00Z hunt: Get \"…\": …".
const VELO_LOG_LINE_RE = /^\[(\w+)\]\s+\S+\s+(.*)$/;
// A VQL plugin's own scope log, which it writes as "<plugin_name>: <reason>" — a lowercase snake
// symbol and a colon. This is what distinguishes `hunt: …` from the startup chatter around it, with
// no list of plugin names to keep in sync.
const VQL_SCOPE_LOG_RE = /^[a-z_][a-z0-9_]*:\s+\S/;
const VQL_LOG_ERRORS_MAX = 600; // an error banner, not a log file

/**
 * Pull the DIAGNOSIS out of the CLI's stderr and leave the startup noise behind.
 *
 * Keeps: any line that is NOT a verbose log line (a plain error the binary printed itself — e.g. the
 * gRPC message-size failure, which must never be discarded), every non-INFO level, a plugin's scope
 * log, and a compile error (which carries "ERROR:" inline). Returns "" when only noise is left.
 */
export function vqlLogErrors(stderr: string): string {
  const out: string[] = [];
  for (const raw of String(stderr || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const m = VELO_LOG_LINE_RE.exec(line);
    if (!m) {
      out.push(line); // not a log line at all — the binary's own error text
      continue;
    }
    const level = m[1].toUpperCase();
    const msg = m[2].trim();
    if (!msg) continue;
    if (level === "INFO" || level === "DEBUG") {
      if (!msg.includes("ERROR:") && !VQL_SCOPE_LOG_RE.test(msg)) continue; // startup chatter
    }
    if (!out.includes(msg)) out.push(msg); // one failure is often logged per statement
  }
  return out.join("; ").slice(0, VQL_LOG_ERRORS_MAX);
}

// The one phrase every no-launch-id message shares, so a caller can recognise ITS failure (and only
// that one) without matching on wording that drifts. Kept next to the builder that emits it.
const NO_LAUNCH_ID_MARKER = "accepted the query but returned no";

/** True when `message` is a launch that compiled but produced no hunt / flow id. */
export function isNoLaunchIdError(message: string): boolean {
  return String(message || "").includes(NO_LAUNCH_ID_MARKER);
}

/**
 * What to tell the analyst when `hunt()` / `collect_client()` came back with no id.
 *
 * The old message guessed at ACLs. That guess was usually wrong and never actionable: on a real server
 * the api_client is often an administrator and the launch still fails, because Velociraptor resolves
 * every artifact's third-party tools while it compiles the request, and ONE tool with an unconfigured
 * download URL (the `todo.<tool>.download.url` placeholder that ships with e.g. Generic.Scanner.ThorZIP)
 * aborts the whole launch. So `reason` — the server's own log line, when we captured one — comes FIRST,
 * and the guesses come after it.
 *
 * `permissions` is what THIS call actually needs, because the three launch paths do not need the same
 * thing (acls/acls.go): `hunt()` needs START_HUNT ("Allows the user to start a hunt"), `collect_client()`
 * needs COLLECT_CLIENT ("Schedule or cancel new collections on clients"), and the two paths that first
 * define a Custom.* artifact with `artifact_set()` also need ARTIFACT_WRITER ("Add or edit custom
 * artifacts that run on endpoints"). Naming the wrong one sends the analyst to grant a permission that
 * cannot fix their failure.
 */
export function noLaunchIdMessage(what: string, permissions: string, reason = ""): string {
  const said = reason.trim() ? ` — Velociraptor said: ${reason.trim()}` : "";
  return (
    `Velociraptor ${NO_LAUNCH_ID_MARKER} ${what} id${said}.` +
    " Usual causes: an artifact needs a third-party tool whose download URL is not set on the server," +
    ` the VQL references an artifact/plugin that does not exist, or the api_client role lacks ${permissions}.`
  );
}

/**
 * `collect_client()` refused because the server does not know the client id in the api_client's org
 * (#2986): the endpoint re-enrolled (new id) or is enrolled in another org. Definite — nothing was
 * scheduled — so the deploy reports it as "nothing ran", not "maybe". Carries the refused id.
 */
export class VeloClientNotKnownError extends Error {
  constructor(
    message: string,
    readonly clientId: string,
  ) {
    super(message);
    this.name = "VeloClientNotKnownError";
  }
  /** A new error with `note` appended (the refresh outcome); the original is not changed. */
  withNote(note: string): VeloClientNotKnownError {
    return new VeloClientNotKnownError(`${this.message} ${note}`, this.clientId);
  }
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * The error for a `collect_client()` that returned no flow id. Read from the FULL stderr (before
 * vqlLogErrors' display cut), and only a refusal that names THIS client id counts as not-known.
 */
export function collectLaunchError(clientId: string, stderr: string): Error {
  const reason = vqlLogErrors(stderr);
  const line = new RegExp(`collect_client:\\s*Client ID ${escapeRe(clientId)} not known\\b`, "i");
  if (!line.test(String(stderr || "")))
    return new Error(noLaunchIdMessage("collection flow", "ARTIFACT_WRITER and COLLECT_CLIENT", reason));
  return new VeloClientNotKnownError(
    `Velociraptor refused the collection: it does not know client ${clientId} in the org your API client` +
      " config connects to. Usual causes: the endpoint re-enrolled and has a new client id (agent" +
      " reinstalled, VM snapshot reverted), or the host is enrolled in a different org. Search the host in" +
      " the Velociraptor GUI and compare its client id and org.",
    clientId,
  );
}

// Translate a known Velociraptor CLI error into an actionable message. Unlike our OWN
// maxOutputBytes/collectMaxOutputBytes caps (DFIR_VELOCIRAPTOR_*_OUTPUT — bound what we capture
// AFTER gRPC delivers it), the gRPC connection the `velociraptor query` CLI makes to the server
// enforces its own message-size ceiling, independent of both our caps and the server's own config.
// Per Velociraptor's source (config/proto/config.proto, ApiClientConfig.max_grpc_recv_size — "This
// is 4mb by default but you can increase it if you like"), this is a field in the CLIENT-side
// api_client.yaml — the exact file DFIR_VELOCIRAPTOR_API_CONFIG points to, NOT a CLI flag (an
// earlier version of this file tried `--max_message_size`, which does not exist and broke every
// query on some builds; NOT the server's Frontend.resources.max_upload_size either — that's a
// different data path, HTTP client uploads, not this gRPC query connection). No server restart
// needed: add `max_grpc_recv_size: <bytes>` as a top-level key in the api_client.yaml file.
//
// `fullStderr` is the child's whole log: `diagnosis` is shortened, and earlier
// log errors can push the size line out of it (#3381). The size line is then appended.
export function translateVelociraptorError(diagnosis: string, fullStderr = ""): string {
  const sizeLine = /received message larger than max/i.test(diagnosis)
    ? ""
    : (/[^\n]*received message larger than max[^\n]*/i.exec(fullStderr)?.[0].trim() ?? "");
  const stderr = sizeLine ? (diagnosis ? `${diagnosis}; ${sizeLine}` : sizeLine) : diagnosis;
  if (!stderr) return stderr;
  if (/received message larger than max/i.test(stderr)) {
    return `${stderr} — raise this by adding "max_grpc_recv_size: 67108864" (or larger) as a top-level key in the api_client.yaml file your DFIR_VELOCIRAPTOR_API_CONFIG points to (Velociraptor's ApiClientConfig.max_grpc_recv_size, 4MB by default) — no CLI flag or server restart needed. Or narrow the artifact (fewer rows/hosts) so its output stays under the limit.`;
  }
  return stderr;
}
