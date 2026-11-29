/**
 * The Velociraptor client list (fleet inventory) a maintenance CLI reads for host resolution (#3126)
 * — the SAME loader the server wires (`caseFleetInventory` over the case's linked server set), so
 * the duplicate-host gate before synthesis links a short host name to its FQDN exactly as the
 * dashboard does.
 *
 * Read-only and secret-free: the case → set link (`server-sets/links.json`) and the inventory
 * (`velociraptor/clients-<setId>.json`) are plain files. The CLI never constructs the server set
 * store, so it never derives a key from — or creates — the instance secret, and creates no folder.
 *
 * The wrapper records what the gate's own read found, so the CLI reports the roster synthesis
 * actually used rather than a count taken before the run.
 */
import {
  caseFleetInventory,
  fleetInventoryDir,
  setInventories,
  type CaseFleetInventory,
} from "../analysis/velociraptorClientStore.js";
import { readCaseSetId } from "../integrations/serverSets/serverSetStore.js";
import { serverSetStoreDir } from "../integrations/serverSets/storePath.js";

/** What the last fleet read found. */
export type CliFleetRead =
  | { kind: "linked"; clients: number; truncated: boolean }
  | { kind: "unlinked" }
  | { kind: "unavailable"; reason: string }
  | { kind: "failed"; reason: string };

export interface CliFleet {
  fleet: CaseFleetInventory;
  /** The outcome of the most recent read; undefined before any read (e.g. synthesis never ran). */
  lastRead(): CliFleetRead | undefined;
}

export function cliCaseFleetInventory(casesRoot: string): CliFleet {
  const storeDir = serverSetStoreDir(casesRoot);
  let last: CliFleetRead | undefined;
  const inner = caseFleetInventory(
    (caseId) => {
      try {
        const setId = readCaseSetId(storeDir, caseId);
        if (!setId) last = { kind: "unlinked" };
        return setId;
      } catch (err) {
        // caseFleetInventory catches this and fails open with an empty roster, as on the server.
        last = { kind: "unavailable", reason: (err as Error).message };
        throw err;
      }
    },
    setInventories(fleetInventoryDir(casesRoot)),
  );
  return {
    fleet: {
      async load(caseId) {
        last = undefined;
        try {
          const inv = await inner.load(caseId);
          last ??= { kind: "linked", clients: inv.clients.length, truncated: inv.truncated === true };
          return inv;
        } catch (err) {
          // Thrown past the server's fail-open (e.g. a malformed set id in the link): the gate, and so
          // synthesis, stops here — exactly as it does in the dashboard.
          last = { kind: "failed", reason: (err as Error).message };
          throw err;
        }
      },
    },
    lastRead: () => last,
  };
}

/** One plain-English line for the CLI output describing the roster host resolution used. */
export function describeCliFleetRead(read: CliFleetRead): string {
  const noList = "short and full host names were matched without a client list, as in the dashboard";
  switch (read.kind) {
    case "unlinked":
      return `Host names: this case is not linked to a Velociraptor server set, so ${noList}.`;
    case "unavailable":
      return (
        `Host names: the case's server-set link could not be read (${read.reason}); ` +
        `continued without the Velociraptor client list, as the dashboard does.`
      );
    case "failed":
      return `Host names: the case's Velociraptor client list could not be loaded (${read.reason}), so synthesis stopped.`;
    case "linked":
      if (read.clients === 0) {
        // The store reads a missing and an unreadable file alike, so name both.
        return (
          `Host names: no Velociraptor client list could be read for the case's server set ` +
          `(never refreshed, empty, or the file could not be read), so ${noList}.`
        );
      }
      return (
        `Host names: matched with the case's Velociraptor client list (${read.clients} client(s)` +
        `${read.truncated ? ", incomplete — the server's row limit was reached" : ""}), as in the dashboard.`
      );
  }
}
