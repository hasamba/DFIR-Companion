// The two ways an Azure traffic analytics export reaches the builder (#3693): a stored file read from
// disk one line at a time (a 221 MB NTANetAnalytics export is never held as one string), and the whole
// text of a smaller upload. Both feed the same AzureTrafficBuilder record by record, and each record's
// ledger identity is its canonical JSON — so the two paths import the same rows identically.

import { extractRecords } from "./siemImport.js";
import { siemRecordFromLine } from "./siemJsonLinesFile.js";
import { readDecodedText, textLines } from "./streamedTextFile.js";
import { decodeImportedText } from "../ingest/decodeText.js";
import { readFile } from "node:fs/promises";
import {
  AzureTrafficBuilder,
  type AzureTrafficOptions,
  type AzureTrafficParseResult,
} from "./azureTrafficAnalytics.js";

/**
 * Parse an export held as text. JSON Lines is read line by line exactly as the disk path reads it (a
 * non-blank line that is no JSON object is counted malformed, never silently lost); any other shape
 * (a JSON array, one document) goes through `extractRecords`.
 */
export async function parseAzureTraffic(
  text: string,
  opts: AzureTrafficOptions = {},
): Promise<AzureTrafficParseResult> {
  const builder = new AzureTrafficBuilder(opts);
  if (await feedLines(builder, text.split(/[\r\n]/))) return builder.finish();
  const whole = new AzureTrafficBuilder(opts);
  for (const rec of extractRecords(text).records) await whole.add(rec);
  return whole.finish();
}

/** Feeds JSON Lines into the builder; false (nothing fed) when no line is a JSON object. */
async function feedLines(
  builder: AzureTrafficBuilder,
  lines: Iterable<string> | AsyncIterable<string>,
): Promise<boolean> {
  let records = 0;
  let rejected = 0;
  for await (const line of lines) {
    const rec = siemRecordFromLine(line);
    if (rec) {
      records++;
      await builder.add(rec);
    } else if (line.trim()) rejected++;
  }
  if (records === 0) return false;
  builder.noteMalformedLines(rejected);
  return true;
}

/**
 * Parse a stored export from disk, one JSON Lines record at a time. A file whose lines yield no record
 * (one pretty-printed JSON document) is read whole after all, as the SIEM streamed parser does.
 */
export async function parseAzureTrafficFile(
  path: string,
  opts: AzureTrafficOptions = {},
  io: { signal?: AbortSignal; chunkBytes?: number } = {},
): Promise<AzureTrafficParseResult> {
  const builder = new AzureTrafficBuilder(opts);
  if (await feedLines(builder, textLines(readDecodedText(path, io).chunks))) return builder.finish();
  return parseAzureTraffic(decodeImportedText(await readFile(path)), opts);
}
