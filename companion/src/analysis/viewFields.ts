// The importer-only, display-only values behind the timeline columns (#4389). Grading, correlation,
// pools and AI code must not read them: they exist so a column can show what the record said without
// changing what the row means. A value here is never written into the canonical envelope.
import { z } from "zod";
import { transferVolumeSchema, type TransferVolumeFields } from "./transferVolume.js";

export interface ViewFields {
  protocol?: string;
  action?: string;
  application?: string;
  user?: string;
  sourceAddress?: string;
}

/** The optional display block a ForensicEvent carries. */
export interface EventViewFields {
  viewFields?: ViewFields;
}

export const VIEW_FIELD_MAX = 200;
const KEYS = ["protocol", "action", "application", "user", "sourceAddress"] as const;
const CONTROL = /[\u0000-\u001f\u007f]+/g;

const bounded = (value: string | undefined): string =>
  (value ?? "").replace(CONTROL, " ").trim().slice(0, VIEW_FIELD_MAX);

/** `{ viewFields }` for the values that are not blank, or `{}` so a row with none stays as it was. */
export function viewFieldsOf(fields: ViewFields): EventViewFields {
  const kept = KEYS.map((key) => [key, bounded(fields[key])] as const).filter(([, value]) => value);
  return kept.length ? { viewFields: Object.fromEntries(kept) } : {};
}

// A Map: the key is text from the file, and "constructor" must not find an inherited property.
const PROTOCOL_NAMES = new Map([
  ["1", "ICMP"],
  ["6", "TCP"],
  ["17", "UDP"],
  ["47", "GRE"],
  ["50", "ESP"],
  ["58", "ICMPv6"],
]);

/** A protocol as a name: from its IP number, else the record's own word in capitals. */
export function protocolName(value: string | undefined): string | undefined {
  const text = (value ?? "").trim();
  if (!text) return undefined;
  return PROTOCOL_NAMES.get(text) ?? text.toUpperCase();
}

const viewFieldsSchema = z.object({
  protocol: z.string().optional(),
  action: z.string().optional(),
  application: z.string().optional(),
  user: z.string().optional(),
  sourceAddress: z.string().optional(),
});

/** The importer-only display fields of a delta row: byte counters (#3235) and column values. */
export const importerDisplaySchema = {
  transfer: transferVolumeSchema.optional().catch(undefined),
  viewFields: viewFieldsSchema.optional().catch(undefined),
};

/** Those two from the row whose text a merged group shows: a column never borrows another row's value. */
export function shownImporterFields(shown: TransferVolumeFields & EventViewFields) {
  return { transfer: shown.transfer, viewFields: shown.viewFields };
}
