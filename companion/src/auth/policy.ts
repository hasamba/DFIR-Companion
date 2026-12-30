import type { CaseRole, ServicePermission } from "./types.js";

export type CasePermission = "read" | "write" | "review" | "admin" | "export";

export type RequestPolicy =
  | { kind: "public" }
  | { kind: "authenticated" }
  | { kind: "case-list" }
  | { kind: "global"; permission: "admin" }
  | { kind: "case"; permission: CasePermission; caseId: string }
  | { kind: "capture" };

const PUBLIC_GET = new Set([
  "/health",
  "/login",
  "/favicon.ico",
  "/favicon-16.png",
  "/favicon-32.png",
  "/apple-touch-icon.png",
  "/dfir-companion-logo.jpg",
  "/js/safe-dom.js",
  // The built-in HTTPS local CA certificate (#2285): public by nature, and the login page links it.
  "/tls/ca.crt",
]);
const AUTHENTICATED_SHELLS = new Set(["/", "/dashboard", "/mobile"]);
// "/geo-tiles" is the proxied basemap under the Geographic Map (routes/geoTiles.ts). It carries no
// case data — a tile is the same picture of the world for every user — so it sits with the other
// static assets rather than falling through to the global-admin default, which would blank the map
// for every non-admin role.
const AUTHENTICATED_ASSET_PREFIXES = ["/js", "/vendor", "/geo-tiles"];
const AUTHENTICATED_GLOBAL_READ_PREFIXES = [
  "/templates",
  "/report-templates",
  "/dashboard-views",
  // The shared hunt library (#4388): every signed-in user lists and exports it. Import and delete
  // stay with the instance administrator (the default).
  "/hunt-library",
  "/incident-types",
  "/bundles",
  "/tools/status",
  "/enrich-health",
  // The bundled ATT&CK catalogue behind the MITRE panel's Matrix view (routes/attackMatrix.ts, #1764).
  // Public reference data, the same for every user; unlisted, it would fall to the global-admin default
  // and leave the matrix empty for every non-admin.
  "/attack",
  // What the built-in HTTPS listener serves — fingerprints and expiry, no secrets (#2285).
  "/tls/info",
];
const GLOBAL_ADMIN_PREFIXES = [
  "/settings",
  "/diagnostics",
  "/log-level",
  "/update-check",
  "/tagger",
  "/ioc-whitelist",
  "/nsrl",
  "/kev",
  "/mcp",
  "/notifications",
  "/audit-export",
  "/velociraptor",
  "/importers",
  "/server-sets",
  // Cloud accounts (#2307): every method, GET included — the list names credentials. Since #2308
  // this is the instance administrator's; case writers use the case routes. Since #2347 the list and
  // its deletes are carved out above (isCloudListRoute): the route cuts them to what the caller may see.
  "/cloud-accounts",
];
const CASE_ADMIN_SEGMENTS = [
  "/password",
  "/push-token",
  "/archive",
  "/restore",
  "/delete",
  "/restore-backup",
];
// Case-scoped routes that nonetheless read the SERVER's own filesystem at an operator-named path.
// Holding "write" on one case must not let a user name a path outside that case and have its bytes
// copied in as evidence. Same trust as /nsrl and /kev import-file, already global-admin prefixes.
const CASE_GLOBAL_ADMIN_SEGMENTS = ["/import-file", "/import-mac-login-item"];
// Case-scoped spellings of a GLOBAL action, where the case id in the path authorises nothing. The
// legacy POST /cases/:id/tools/:toolId/update-rules runs the same process-spawning rule update as
// POST /tools/:toolId/update-rules (#2259) — rules belong to the tool, not the case — so it gets the
// same global-admin bar. In the case "write" bucket, an investigator on ANY case could run it (#2264).
// Anchored like the review/export patterns below (a tool id only fills its own slot) and matched
// against the same lowercased, trailing-slash-stripped suffix.
const CASE_GLOBAL_ADMIN_PATTERNS = [/^\/tools\/[^/]+\/update-rules$/];
// The only /cases/* paths that are NOT a case: the two whole-case imports (the encrypted bundle and
// the plain "Archive to ZIP" file, #1784) and the demo seeder.
// "import" and "seed-demo" are themselves valid case ids (isValidCaseId accepts both) and any
// authenticated user can create a case so named, so the exemption has to be these exact paths.
// Exempting the whole /cases/import subtree would hand /cases/import/delete and
// /cases/import/import-file to any authenticated session.
const NON_CASE_PATHS = new Set(["/cases/import/encrypted", "/cases/import/zip", "/cases/seed-demo"]);

/**
 * The spelling Express itself would route by: case-insensitive, trailing slash optional (neither
 * "case sensitive routing" nor "strict routing" is enabled). Matching NON_CASE_PATHS byte-exactly
 * would miss /cases/seed-demo/ and /cases/import/ENCRYPTED, which the router still serves — the
 * seeder would then read as a case named "seed-demo" and drop from global admin to case write.
 */
function collectionPath(path: string): string {
  return (path.length > 1 ? path.replace(/\/+$/, "") : path).toLowerCase();
}

/**
 * True when Express would route `rawPath` to `route` (a lowercase path with no trailing slash).
 * The demo gate's allow rule, so it matches only what the router would actually serve there.
 */
export function isRoutedAs(rawPath: string, route: string): boolean {
  return collectionPath(rawPath) === route;
}

/**
 * The demo gate's refuse rule: any spelling of `route` — Express's own, and the percent-decoded
 * one as well, since refusing a path that would not have routed is harmless.
 */
export function isAnySpellingOf(rawPath: string, route: string): boolean {
  if (isRoutedAs(rawPath, route)) return true;
  try {
    return isRoutedAs(decodeURIComponent(rawPath), route);
  } catch {
    return false; // undecodable: already checked as sent
  }
}

/** True for the /cases/* paths that are not a case (see NON_CASE_PATHS), in Express's spelling. */
export function isNonCasePath(path: string): boolean {
  return NON_CASE_PATHS.has(collectionPath(path));
}
// "/lock" is the dashboard's "forget THIS browser's unlock" (routes/casePassword.ts) — it only clears
// the caller's own cookie, so anyone who may unlock may lock (#2416; this list once named a
// "/lock-forget" route that never existed, leaving readers unable to forget an unlock).
const CASE_READ_SEGMENTS = ["/unlock", "/lock-status", "/lock"];
// A case's cloud accounts and cloud collection (#2308): WRITE for every method, GET included.
// Listing names the credentials a case holds, so a reader must not see it; any writer may add an
// account to the case and collect with it. The route then checks the cases the account is attached
// to (routes/cloudAccountAccess.ts). Matched against the lowercased suffix like the patterns below.
const CASE_CLOUD_WRITE_PATTERN = /^\/cloud-(?:accounts|collect)(?:\/|$)/;
// The same routes from the top: the global admin list and the case routes. The demo gate refuses
// every one of them, GET included (composition/httpStack.ts).
const CLOUD_ROUTE_PATTERN = /^(?:\/cases\/[^/]+)?\/cloud-(?:accounts|collect)(?:\/|$)/;

/**
 * The cloud accounts list and its deletes (#2347): any signed-in user, because the route itself cuts
 * the answer to the accounts of cases the caller can write (routes/cloudCredentialList.ts). Adding,
 * editing, attaching and Reset vault stay global admin. In Express's spelling (case, trailing slash).
 */
function isCloudListRoute(method: string, path: string): boolean {
  const p = collectionPath(path);
  if (method === "GET" || method === "HEAD") return p === "/cloud-accounts";
  if (method === "POST") return p === "/cloud-accounts/delete";
  return method === "DELETE" && /^\/cloud-accounts\/[^/]+$/.test(p);
}

/** True for every cloud-account and cloud-collect route, global or case, in Express's spelling. */
export function isCloudRoutePath(rawPath: string): boolean {
  const spellings = [rawPath];
  try {
    spellings.push(decodeURIComponent(rawPath));
  } catch {
    // An undecodable path is still checked as sent.
  }
  return spellings.some((path) => CLOUD_ROUTE_PATTERN.test(path.toLowerCase()));
}
// Client profiles and the case routes that read one (#2670): a client's reviewed baseline, marks,
// versions and audit trail, and the confirm list derived from them. The public demo has no login, so
// its gate refuses every one of them, GET included (composition/httpStack.ts); the routes refuse again.
const CLIENT_DATA_ROUTE_PATTERN =
  /^(?:\/client-profiles(?:\/|$)|\/cases\/[^/]+\/hunt\/(?:client|candidates|confirm-list\.(?:csv|md))\/?$)/;

export const CLIENT_DATA_DEMO_REFUSAL = "Demo mode: client profiles are disabled on the public demo.";

/** True for every client-profile route and every case route that reads a client profile. */
export function isClientDataRoutePath(rawPath: string): boolean {
  const spellings = [rawPath];
  try {
    spellings.push(decodeURIComponent(rawPath));
  } catch {
    // An undecodable path is still checked as sent.
  }
  return spellings.some((path) => CLIENT_DATA_ROUTE_PATTERN.test(path.toLowerCase()));
}
/**
 * A BUCKET IS CHOSEN BY THE ROUTE, NEVER BY A VALUE THE ROUTE CARRIES.
 *
 * These were an unanchored substring scan over the whole suffix — `suffix.includes("/review")`,
 * `/\/report(?:\.docx|\/|$)/`. The suffix contains user-named segments (an MCP server id, a
 * hostname read out of evidence), so the value picked the permission: an MCP server named "report"
 * put POST /cases/:id/mcp/report/run in the EXPORT bucket, which a reader holds, and one named
 * "review" put it in the reviewer's. The scan was also case-sensitive while Express routing is not,
 * so POST /cases/c1/SECOND-OPINION/APPLY matched nothing and fell through to the "write" default —
 * an investigator performing a reviewer-only action by holding down shift.
 *
 * Anchored patterns fix both at once. Every dynamic segment is written out as `[^/]+`, so a
 * user-named value can only ever fill the slot the route actually has, and folding case is then
 * safe because a folded value still cannot reach past its own segment. Matched against the
 * LOWERCASED suffix.
 *
 * Adding a route to either bucket means adding its pattern here. tests/http/teamAuthPolicy.test.ts
 * pins every route that is meant to be in one, and pins that an adversarial segment value stays out.
 */
const CASE_REVIEW_PATTERNS = [
  /^\/cockpit\/review$/,
  /^\/presidio-pending\/(?:approve|suppress)$/,
  /^\/second-opinion\/(?:apply(?:-all)?|reopened)$/, // reopened: Keep / Drop (#1972)
  // The whole report-version review workflow, not just approve: /review/annotations and
  // /review/request-changes are the reviewer's day job, and a reviewer holds "review" but NOT
  // "write" — so naming only approve here locks the assigned reviewer out of the other two with a
  // 403. Matching the rest of the segment keeps a later addition covered; the versionId can still
  // only fill its own slot, which is what anchoring buys.
  /^\/report-versions\/[^/]+\/review(?:\/[^/]+)?$/,
];
const CASE_EXPORT_PATTERNS = [
  /^\/export(?:\/|$)/,
  /^\/report(?:\.docx|\/|$)/,
  /^\/present\/export$/,
  /^\/incident-timeline\.csv$/,
  /^\/timeline\.jsonl$/,
  /^\/super-timeline\.jsonl$/,
  /^\/super-timeline\.csv$/, // #4389: rows with chosen columns
  /^\/attack-layer\.json$/,
  /^\/geo-map\.csv$/,
  /^\/custody\/manifest$/,
  /^\/hunt\/confirm-list\.(?:csv|md)$/, // #2670 the client's "please confirm" list
];

const ROLE_PERMISSIONS: Record<CaseRole, ReadonlySet<CasePermission>> = {
  reader: new Set(["read", "export"]),
  investigator: new Set(["read", "write", "export"]),
  reviewer: new Set(["read", "review", "export"]),
  administrator: new Set(["read", "write", "review", "admin", "export"]),
};

export function caseRoleAllows(role: CaseRole, permission: CasePermission): boolean {
  return ROLE_PERMISSIONS[role].has(permission);
}

function pathStarts(path: string, prefix: string): boolean {
  return path === prefix || path.startsWith(`${prefix}/`);
}

function casePolicy(method: string, path: string, caseId: string): RequestPolicy {
  const suffix = path.slice(`/cases/${caseId}`.length);
  // Express routing is case-insensitive by default, so /PassWord and /IMPORT-FILE reach the same
  // handlers as their lowercase spellings; an unfolded compare would leave an elevated route one
  // shift key from the permissive "write" default. EVERY check below folds case — including review
  // and export, which used not to. The reason they could not was that they scanned the whole suffix
  // for a substring, so folding would have let an MCP server named "Report" pull POST /mcp/:id/run
  // into the reader's export bucket. Those two are anchored patterns now (see above), which closes
  // that hole at the source and makes folding safe for them too.
  const lowerSuffix = suffix.toLowerCase();
  // Express is not in "strict routing" mode, so /cockpit/review/ reaches the same handler as
  // /cockpit/review. The anchored patterns below end in `$`, so the trailing-slash spelling would
  // miss every one of them and fall through to the permissive "write" default — the same bypass
  // anchoring was added to close, wearing a different hat. Strip it once, here. The pathStarts
  // checks above do not need it (a prefix match already tolerates a trailing segment separator),
  // and collectionPath() does the same job for NON_CASE_PATHS.
  const matchSuffix = lowerSuffix.replace(/\/+$/, "") || "/";
  if (
    CASE_GLOBAL_ADMIN_SEGMENTS.some((segment) => pathStarts(lowerSuffix, segment)) ||
    CASE_GLOBAL_ADMIN_PATTERNS.some((pattern) => pattern.test(matchSuffix))
  ) {
    return { kind: "global", permission: "admin" };
  }
  if (CASE_READ_SEGMENTS.some((segment) => pathStarts(lowerSuffix, segment))) {
    return { kind: "case", permission: "read", caseId };
  }
  if (CASE_CLOUD_WRITE_PATTERN.test(lowerSuffix)) return { kind: "case", permission: "write", caseId };
  // Changing a case's server set stops its monitors and forgets its links: case administrator.
  // GET /cases/:id/server-set (read) is not affected.
  if (method === "POST" && matchSuffix === "/server-set")
    return { kind: "case", permission: "admin", caseId };
  // Linking a hunt case to a client profile (#2670, D3) is a separate right from writing evidence:
  // the case administrator's. GET /cases/:id/hunt/client (read) is not affected.
  if (method === "POST" && matchSuffix === "/hunt/client")
    return { kind: "case", permission: "admin", caseId };
  // Replacing a shared library hunt from this case (#4388) is the instance administrator's. Adding
  // one and copying one into the case are POSTs and stay in the case "write" bucket.
  if (method === "PUT" && /^\/hunt-library\/[^/]+$/.test(matchSuffix))
    return { kind: "global", permission: "admin" };
  if (CASE_ADMIN_SEGMENTS.some((segment) => pathStarts(lowerSuffix, segment))) {
    return { kind: "case", permission: "admin", caseId };
  }
  if (CASE_REVIEW_PATTERNS.some((pattern) => pattern.test(matchSuffix))) {
    return { kind: "case", permission: "review", caseId };
  }
  if (CASE_EXPORT_PATTERNS.some((pattern) => pattern.test(matchSuffix))) {
    return { kind: "case", permission: "export", caseId };
  }
  return {
    kind: "case",
    permission: method === "GET" || method === "HEAD" ? "read" : "write",
    caseId,
  };
}

export function resolveRequestPolicy(method: string, rawPath: string): RequestPolicy {
  const normalizedMethod = method.toUpperCase();
  let path: string;
  try {
    path = decodeURIComponent(rawPath);
  } catch {
    return { kind: "global", permission: "admin" };
  }
  if (normalizedMethod === "GET" && PUBLIC_GET.has(path)) return { kind: "public" };
  if (
    pathStarts(path, "/integrations/slack/command") ||
    pathStarts(path, "/integrations/teams/command") ||
    pathStarts(path, "/integrations/telegram/command")
  ) {
    return { kind: "public" };
  }
  if (normalizedMethod === "POST" && path === "/captures") return { kind: "capture" };
  const match = /^\/cases\/([^/]+)(?:\/|$)/.exec(path);
  if (match && !NON_CASE_PATHS.has(collectionPath(path))) {
    let caseId: string;
    try {
      caseId = decodeURIComponent(match[1]);
    } catch {
      caseId = "";
    }
    return casePolicy(normalizedMethod, path, caseId);
  }
  if (normalizedMethod === "GET" && path === "/cases") return { kind: "case-list" };
  // The cross-case IOC pivot (#679). It names cases, exactly like GET /cases, and it is gated
  // exactly like GET /cases: the route filters its own answer through visibleCaseIds(), so a
  // reader on one case learns nothing about a case they hold no role on. Without this line it
  // would fall through to the global-admin default and be useless to every non-admin — the one
  // role the feature exists for. GET only; any other method on /global/* stays global-admin.
  if (normalizedMethod === "GET" && collectionPath(path) === "/global/iocs") {
    return { kind: "case-list" };
  }
  if (
    path === "/cases" ||
    path === "/captures/recent" ||
    // The new-case wizard's suggested id. Same policy as POST /cases directly above: anyone who
    // may create a case may ask what the next free number is.
    (normalizedMethod === "GET" && path === "/api/next-case-id") ||
    // Both whole-case imports create a NEW case, like POST /cases, so anyone signed in may run them.
    collectionPath(path) === "/cases/import/encrypted" ||
    collectionPath(path) === "/cases/import/zip" ||
    // The set picker on New case and in the case header. Members get names only; the route decides.
    (normalizedMethod === "GET" && collectionPath(path) === "/server-sets") ||
    // Client profiles (#2670, D3): members get names only (the route decides); every other method and
    // every /client-profiles/:id route stays with the instance administrator (the default below).
    (normalizedMethod === "GET" && collectionPath(path) === "/client-profiles") ||
    // AI Agent Forensics (#2690): the rule version and scopes are reference data; the sweep list is
    // cut by the route to the sweeps the caller may see (visibleCaseIds). A launch passes this gate for
    // every signed-in user because only the BODY says where it runs, so the route decides (#2725): a
    // case named in the body needs WRITE on it and every endpoint must be on that case's server set; a
    // launch with NO case (a sweep, on any server set) is the instance administrator's alone. The case's
    // endpoint list (GET /cases/:id/ai-agent/endpoints) is in the case bucket, and the route requires
    // WRITE there. Rule-pack install / roll back stay with the instance administrator (the default below).
    (normalizedMethod === "GET" && (path === "/ai-agent/rules" || path === "/ai-agent/sweeps")) ||
    (normalizedMethod === "POST" && path === "/ai-agent/runs") ||
    pathStarts(path, "/api/jobs") ||
    AUTHENTICATED_SHELLS.has(path) ||
    (normalizedMethod === "GET" &&
      (AUTHENTICATED_ASSET_PREFIXES.some((prefix) => pathStarts(path, prefix)) ||
        path === "/manifest.webmanifest" ||
        path === "/sw.js"))
  ) {
    return { kind: "authenticated" };
  }
  if (
    normalizedMethod === "GET" &&
    AUTHENTICATED_GLOBAL_READ_PREFIXES.some((prefix) => pathStarts(path, prefix))
  ) {
    return { kind: "authenticated" };
  }
  if (isCloudListRoute(normalizedMethod, path)) return { kind: "authenticated" };
  if (GLOBAL_ADMIN_PREFIXES.some((prefix) => pathStarts(path, prefix))) {
    return { kind: "global", permission: "admin" };
  }
  return { kind: "global", permission: "admin" };
}

export function servicePermissionAllows(
  permissions: readonly ServicePermission[],
  permission: CasePermission,
): boolean {
  if (permission === "read") return permissions.includes("read") || permissions.includes("write");
  if (permission === "write") return permissions.includes("write");
  if (permission === "review") return permissions.includes("review");
  if (permission === "export") return permissions.includes("export");
  return false;
}
