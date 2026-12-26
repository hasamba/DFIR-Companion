// The length bound on an importer's aggregation key.
//
// A key is a DISCRIMINATOR, and a collision does not merely miscount: the aggregator keeps ONE row
// and applyEventIdentity overwrites its path, hash and description with whichever row landed last,
// so two rows sharing a key DELETE one row's evidence. Keys are length-capped so one pathological
// row cannot blow up the key set, and that cap must never be paid for by a discriminator.
//
// Build the key with the short fields (host, rule, action) FIRST and the unbounded one (a path, a
// URL, a command line) LAST, then bound it here. A key that already fits comes back untouched, so
// nothing that aggregates correctly today starts aggregating differently. An over-long key keeps a
// digest of the FULL key in its tail, so two values sharing a 400-character prefix stay two rows.
//
// Both halves were learned from real collections. A deep path pushed the trailing host out of a
// BinaryRename key, and one renamed binary found on two machines came back as one finding on one
// machine (#670 — the cross-host merge #659 fixed for Windows events, arriving by another route).
// The same deep path collapsed two distinct binaries under one directory into a single row. The
// Velociraptor and CLI YARA mappers reached the bound the same way.

import { createHash } from "node:crypto";
import { keepBeforeFed } from "./anonSecretStdin.js";

export { cutFed } from "./anonSecretStdin.js";

const AGG_KEY_MAX = 400;
const AGG_KEY_DIGEST = 16; // 64 bits of hex — collision-free at any case's row count

export function boundedAggKey(key: string): string {
  return boundedTextTo(key, AGG_KEY_MAX);
}

// The same bound at a caller-chosen length. A description an importer clips to 600, or a target it
// shows at 120, is an identity downstream (see boundedText) and needs the digest tail at THAT
// length — the import route drops aggKey before the timeline, and correlation's exact-duplicate
// pass keys on timestamp + description + host, so a key that kept two rows apart is undone by two
// clipped descriptions that read the same (#940 review).
export function boundedTextTo(text: string, max: number): string {
  if (text.length <= max) return text;
  return digested(text, max - AGG_KEY_DIGEST - 1);
}

// The same bound for a shown command: it ends before a password that would be kept without the word that
// marks it (#4271).
export function boundedDescription(text: string, max: number): string {
  if (text.length <= max) return text;
  return digested(text, keepBeforeFed(text, max - AGG_KEY_DIGEST - 1));
}

function digested(text: string, keep: number): string {
  const digest = createHash("sha256").update(text).digest("hex").slice(0, AGG_KEY_DIGEST);
  return `${text.slice(0, keep)}#${digest}`;
}

// The same bound for PROSE that is also an identity. An importer whose description is what every
// later step keys on (correlation's exact-duplicate pass, the import diff, the super-timeline
// content key) must keep two long rows distinct in the description itself, not only in the key —
// a description clipped with a raw slice collapses them downstream no matter what the key said.
// One implementation, one rule; the name says what it is for.
export const boundedText = boundedAggKey;

// Free text an importer prints into a description must never open or close a bracket. A
// correlation pass appends its reason as a trailing "[<name>: …]" note, and derivedNote.ts finds
// that note by its bracket — so a forged drop reason, VM name or rule token that reads
// "[flow resource attribution: …]" would print as a note no pass ever wrote (#1388, the same
// forgery class #1330 names for rowId). The AWS join passes strip the same two characters from
// every evidence-derived string before interpolating it; importers use this one for the same
// reason. The words still print — only the brackets go.
export function stripNoteBrackets(text: string): string {
  return text.replace(/[[\]]/gu, "");
}

// Volatile identifiers (pids, record ids, GUIDs) fold so one detection repeated with a fresh id stays
// one row. Apply it to a key's DISCRIMINATOR fields only, never to the host: WS01 and WS02 are two
// machines, and folding their digits merges them into one event on the first (#1905, #1917).
// The GUID pattern is lowercase hex, so callers lowercase first.
const GUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g;

export function foldVolatileIds(s: string): string {
  return s.replace(GUID_RE, "<guid>").replace(/\d+/g, "#");
}
