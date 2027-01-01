// The real server in its own process for exitHarness.ts, with the settings the test gives it and a
// record of every request it tries to send anywhere but the test's own stub.
import dns from "node:dns";
import { appendFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { startServer } from "../../src/server.js";

process.stdin.on("close", () => process.exit(0)).resume();

const [casesRoot, port, configFile] = process.argv.slice(2);
const { env, stubOrigin, outbound } = JSON.parse(readFileSync(configFile, "utf8")) as {
  env: Record<string, string>;
  stubOrigin: string;
  outbound: string;
};
for (const key of Object.keys(process.env)) if (key.startsWith("DFIR_")) delete process.env[key];
process.env.DFIR_ENV_FILE = join(dirname(casesRoot), "none.env");
Object.assign(process.env, env);

const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const request = new Request(input, init);
  if (request.url.startsWith(stubOrigin)) return realFetch(input, init);
  const body = typeof init?.body === "string" ? init.body : "";
  const sent = { url: request.url, headers: Object.fromEntries(request.headers), body };
  appendFileSync(outbound, `${JSON.stringify(sent)}\n`);
  throw new TypeError("fetch failed");
};
// The clients that do not use the global fetch (node:http, undici agents, SMTP) resolve a name first:
// no name but localhost resolves here, so nothing leaves the machine. The attempt is recorded.
const realLookup = dns.lookup.bind(dns) as (...args: unknown[]) => void;
const refused = (host: string) => {
  appendFileSync(outbound, `${JSON.stringify({ url: `dns://${host}`, headers: {}, body: "" })}\n`);
  return Object.assign(new Error(`network is off: ${host}`), { code: "ENOTFOUND" });
};
dns.lookup = ((host: string, ...args: unknown[]) => {
  if (host === "localhost" || /^127\.|^::1$/.test(host)) return realLookup(host, ...args);
  const done = args[args.length - 1] as (err: Error) => void;
  process.nextTick(done, refused(host));
}) as typeof dns.lookup;
dns.promises.lookup = ((host: string) => Promise.reject(refused(host))) as typeof dns.promises.lookup;
// The product waits 0.5, 1 and 2 seconds between the tries of a failed AI call, with no setting for it.
// What leaves is the same after a short wait, so waits of that size are ten times shorter here.
const realTimeout = globalThis.setTimeout;
const shorter = (ms = 0) => (ms >= 500 && ms <= 4000 ? ms / 10 : ms);
globalThis.setTimeout = Object.assign(
  (run: (...args: unknown[]) => void, ms?: number, ...args: unknown[]) =>
    realTimeout(run, shorter(ms), ...args),
  realTimeout,
) as typeof setTimeout;
startServer(casesRoot, Number(port), "127.0.0.1", join(dirname(casesRoot), "logs"));
