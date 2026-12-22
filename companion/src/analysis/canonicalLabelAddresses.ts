// Addresses an importer read from a row but must not state as the row's network peer (#4029).
//
// `canonical.network.source.address` is a claim host attribution and the login graph read, so Okta, Defender
// hunting and email rows (#1184) keep their address out of it. This block is where they store it instead:
// ONLY the attacker-address raise reads it. Importer-written; a model or agent delta never keeps it
// (attackerRaiseMerge.ts).
import { z } from "zod";

export const labelAddressesSchema = z.array(
  z.object({ address: z.string(), role: z.enum(["source", "destination", "claimed"]) }),
);

export type LabelAddress = z.infer<typeof labelAddressesSchema>[number];

/** A group of rows keeps this many addresses: past it one row would carry a list nobody can read. */
export const LABEL_ADDRESSES_MAX = 256;

/** Both sides' addresses, the first side's order first, each (address, role) once. */
export function unionLabelAddresses(a: readonly LabelAddress[], b: readonly LabelAddress[]): LabelAddress[] {
  const seen = new Set<string>();
  const all = [...a, ...b].filter((x) => {
    const key = `${x.role}|${x.address}`;
    return seen.has(key) ? false : !!seen.add(key);
  });
  return all.slice(0, LABEL_ADDRESSES_MAX);
}
