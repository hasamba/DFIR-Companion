import { createHash } from "node:crypto";
import { isAbsolute, dirname, join, resolve } from "node:path";
import {
  assertRemoteBindingSafe,
  isLoopbackBinding,
  resolveTeamAuthConfig,
  type OidcConfig,
} from "./authConfig.js";
import { AuthStore } from "./authStore.js";
import { OidcClient } from "./oidcClient.js";
import { TeamAuth } from "./teamAuth.js";
import { acquireWriterGuard, type WriterGuard } from "./writerGuard.js";

export interface TeamAuthRuntime {
  teamAuth?: TeamAuth;
  writerGuard?: WriterGuard;
}

function authDataDir(casesRoot: string, env: NodeJS.ProcessEnv): string {
  const configured = env.DFIR_AUTH_DATA_DIR?.trim();
  if (configured) return isAbsolute(configured) ? configured : resolve(dirname(casesRoot), configured);
  const key = createHash("sha256").update(resolve(casesRoot)).digest("hex").slice(0, 12);
  return join(dirname(resolve(casesRoot)), `.dfir-auth-${key}`);
}

function callbackUri(
  oidc: OidcConfig,
  host: string,
  port: number,
  env: NodeJS.ProcessEnv,
  scheme: "http" | "https",
): string {
  const configured =
    oidc.redirectUri ??
    (env.DFIR_PUBLIC_URL?.trim()
      ? `${env.DFIR_PUBLIC_URL.trim().replace(/\/+$/, "")}/auth/oidc/callback`
      : undefined);
  if (!configured && !isLoopbackBinding(host)) {
    throw new Error("OIDC on a non-loopback binding requires DFIR_PUBLIC_URL or DFIR_AUTH_OIDC_REDIRECT_URI");
  }
  const value = configured ?? `${scheme}://${host}:${port}/auth/oidc/callback`;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("the OIDC redirect URI must be an absolute URL");
  }
  const loopback = isLoopbackBinding(parsed.hostname);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && loopback)) {
    throw new Error("the OIDC redirect URI must use HTTPS, except for a loopback callback");
  }
  return parsed.toString();
}

export function createTeamAuthRuntime(
  casesRoot: string,
  host: string,
  port: number,
  env: NodeJS.ProcessEnv = process.env,
  scheme: "http" | "https" = "http",
): TeamAuthRuntime {
  const config = resolveTeamAuthConfig(env);
  assertRemoteBindingSafe(host, config, env);
  // One server per cases folder in EVERY mode (#3886). Two single-user servers on one folder share
  // the job ledger and the drop folder: the second marks the first one's running jobs interrupted
  // and both import the same dropped file. The lock file keeps its team-era name so an older team
  // server and a newer single-user server still see the same guard.
  const writerGuard = acquireWriterGuard(join(resolve(casesRoot), ".dfir-team-writer.lock"));
  if (!config.enabled) return { writerGuard };

  let store: AuthStore | undefined;
  try {
    const dataDir = authDataDir(casesRoot, env);
    store = new AuthStore(join(dataDir, "auth.sqlite"));
    // The bind address used to exempt loopback here, and the bootstrap route then let any loopback
    // peer in without a token. Behind a same-host reverse proxy EVERY client is a loopback peer,
    // so that exemption handed the first administrator to whoever reached the proxy first (#945).
    // The token is the only guard that says anything about the caller; require it whenever there
    // is still a first administrator to claim. Once one exists the route answers 409 and the token
    // can be removed, as the docs already say.
    if (store.countIdentities() === 0 && !config.bootstrapToken) {
      throw new Error("first team-mode startup requires DFIR_AUTH_BOOTSTRAP_TOKEN while no identity exists");
    }
    const oidcClient = config.oidc
      ? new OidcClient({
          ...config.oidc,
          redirectUri: callbackUri(config.oidc, host, port, env, scheme),
        })
      : undefined;
    return {
      teamAuth: new TeamAuth({
        store,
        bootstrapToken: config.bootstrapToken,
        cookieSecure: config.cookieSecure,
        sessionTtlMs: config.sessionTtlMs,
        sessionMaxMs: config.sessionMaxMs,
        oidcClient,
      }),
      writerGuard,
    };
  } catch (err) {
    store?.close();
    writerGuard.release();
    throw err;
  }
}
