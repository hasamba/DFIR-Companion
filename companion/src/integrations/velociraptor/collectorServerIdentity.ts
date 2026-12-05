/**
 * A non-secret identity of the Velociraptor server a client talks to (#3336), so an offline-collector
 * build stays bound to the server it was launched on. A server set can be edited in place — same set
 * id, another server behind it — and a flow id from the old server must never be polled, cancelled
 * or downloaded from the new one.
 *
 * The identity is a SHA-256 over three things of the client's api_client config: the API connection
 * string (host:port), the fingerprint of the server's CA certificate (each Velociraptor deployment
 * makes its own CA), and the org. Only those two non-secret fields are read from the file — never
 * the client key — and only the hash is stored on the build, so a case record does not carry the
 * server's address. The same server reached through a moved or re-issued api_client config keeps its
 * identity. A config that cannot be read falls back to the config path and the org.
 */
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { parse } from "yaml";

/** What this module needs from a Velociraptor client (VelociraptorClient has it; test fakes may not). */
interface NamespacedClient {
  sourceNamespace?: () => string;
}

export const SERVER_CHANGED_ERROR = "The Velociraptor server for this build changed";

const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");

async function connectionFields(apiConfigPath: string): Promise<{ connection: string; ca: string } | null> {
  try {
    const cfg = parse(await readFile(apiConfigPath, "utf8")) as Record<string, unknown> | null;
    const connection = typeof cfg?.api_connection_string === "string" ? cfg.api_connection_string.trim() : "";
    const ca = typeof cfg?.ca_certificate === "string" ? cfg.ca_certificate.replace(/\s+/g, "") : "";
    return connection && ca ? { connection, ca } : null;
  } catch {
    return null;
  }
}

/**
 * The identity of the server `velo` talks to; "" when the client does not say which config it uses.
 * `readable` is false when the config could not be read and the identity fell back to its path.
 */
async function identityOf(velo: unknown, withOrg = true): Promise<{ id: string; readable: boolean }> {
  const ns = (velo as NamespacedClient | undefined)?.sourceNamespace?.();
  if (typeof ns !== "string" || !ns) return { id: "", readable: false };
  const cut = ns.lastIndexOf("|");
  const path = cut < 0 ? ns : ns.slice(0, cut);
  const org = !withOrg ? "-" : cut < 0 ? "root" : ns.slice(cut + 1);
  const fields = await connectionFields(path);
  const id = sha256(
    fields
      ? `server:${fields.connection}\nca:${sha256(fields.ca)}\norg:${org}`
      : `config:${path}\norg:${org}`,
  );
  return { id, readable: !!fields };
}

/**
 * The identity of the server the VQL queries reach, plus whether it is the real one (#3334): the
 * temporary-artifact cleanup and the restore-before-read need a STRICT match, so an unreadable config
 * fails their check rather than passing as isSameServer() lets it. The GUI org is left out: queries
 * run with the API config alone, so two sets that share it reach the same artifacts whatever their
 * GUI org says.
 */
export async function veloServerIdentityStrict(velo: unknown): Promise<{ id: string; readable: boolean }> {
  return identityOf(velo, false);
}

/** veloServerIdentityStrict's id alone: what a temporary-artifact launch is recorded under. */
export async function veloQueryServerIdentity(velo: unknown): Promise<string> {
  return (await identityOf(velo, false)).id;
}

export async function veloServerIdentity(velo: unknown): Promise<string> {
  return (await identityOf(velo)).id;
}

/**
 * False only when `velo` is provably another server than the one the build recorded. A build without
 * a recorded identity passes, and so does a config that cannot be read right now (a sync client or
 * antivirus holding the file): no query reaches any server through it, so nothing goes to the wrong
 * one, and a passing lock must not fail the build as "server changed" for good.
 */
export async function isSameServer(velo: unknown, recorded: string | undefined): Promise<boolean> {
  if (!recorded) return true;
  const now = await identityOf(velo);
  return now.id === recorded || (!now.readable && now.id !== "");
}
