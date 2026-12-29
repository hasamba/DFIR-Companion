// The hosts an import file covers, for the line that reports the import (#4374).
//
// Each parser used to hand back only the host with the most records, and the line printed it as if
// the whole file came from that one machine. A parser now also hands back every host name it read,
// and the line names the host only when there is one machine; otherwise it says how many.

import { machineKeyer } from "./correlateHost.js";

/** The hosts of a parse: the representative one, and every name read when there is more than one. */
export interface ImportHosts {
  hostname: string;
  hosts?: string[];
}

/**
 * The distinct names as written, absent when there are fewer than two. Names and not a count: a bare
 * name can only be matched with its FQDN once every part of a file has been read (joinHosts).
 */
export function hostNames(names: Iterable<string>): Pick<ImportHosts, "hosts"> {
  const hosts = [...new Set(names)].filter(Boolean);
  return hosts.length > 1 ? { hosts } : {};
}

/** The most frequent host of a tally (the first one on a tie), with every name in it. */
export function hostSummary(tally: ReadonlyMap<string, number>): ImportHosts {
  const hostname = [...tally.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
  return { hostname, ...hostNames(tally.keys()) };
}

/** The names of two parts of one file, read by different parsers. */
export function joinHosts(a: ImportHosts, b: ImportHosts): Pick<ImportHosts, "hosts"> {
  return hostNames([...(a.hosts ?? [a.hostname]), ...(b.hosts ?? [b.hostname])]);
}

/** ` (host X)` for one machine, ` (N hosts)` for several, "" for none. */
export function hostNote({ hostname, hosts = [] }: ImportHosts): string {
  const machines = new Set(hosts.map(machineKeyer(hosts))).size;
  if (machines > 1) return ` (${machines} hosts)`;
  return hostname ? ` (host ${hostname})` : "";
}
