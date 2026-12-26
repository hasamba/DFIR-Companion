// Shortening a text for the AI without parting a secret from the text that marks it (#4182).
//
// Masking runs later, on the finished prompt, and finds a password by its key or flag, and an encoded
// block by the command in front of it. A cut between the two leaves a piece nothing recognises, and it
// went to the AI in clear. So a cut that would part a masked value is made on the MASKED text instead.
// Every other text keeps the plain cut, so the normal pass still gives its values their own tokens.
//
// The replacement is one way and also applies when masking is off for the case: a renderer does not know
// that setting, and the cut had already broken the value.
//
// PURE — no I/O.

import { replaceEncodedCommands } from "./anonEncodedCmd.js";
import { redactSecretText } from "./anonSecrets.js";

const ENCODED_BLOCK = "[ENCODED_BLOCK]";

/** A cut text and the pieces of the original it kept; `tail` is "" when only the start is kept. */
export interface KeptText {
  text: string;
  head: string;
  tail: string;
}

/** `text` with its secrets and encoded blocks replaced, one way. */
export function maskForCut(text: string): string {
  const noBlocks = replaceEncodedCommands(text, {
    cmd: () => ENCODED_BLOCK,
    ip: false,
    ended: (result) => result,
  });
  return redactSecretText(noBlocks);
}

/** True when each kept piece, masked alone, reads as it does in the masked whole. */
function partsNothing(masked: string, kept: KeptText): boolean {
  const whole = masked.trim();
  return (
    whole.startsWith(maskForCut(kept.head).trim()) &&
    (!kept.tail || whole.endsWith(maskForCut(kept.tail).trim()))
  );
}

/**
 * `cut(text)`, or the cut of the masked text when the plain cut would part a masked value. `cut` returns
 * a text that already fits as it is. The kept pieces are compared, never found in the result by the
 * " … " between them: a description can hold that mark itself.
 */
export function cutKeepingMasks(text: string, cut: (text: string) => KeptText): string {
  const kept = cut(text);
  if (kept.text === text) return text;
  const masked = maskForCut(text);
  return masked === text || partsNothing(masked, kept) ? kept.text : cut(masked).text;
}

/** The start of a text longer than `max`: its first `keep` characters plus `mark`. */
export function cutStart(text: string, max: number, mark = "", keep = max): string {
  return cutKeepingMasks(text, (t) => {
    if (t.length <= max) return { text: t, head: t, tail: "" };
    const head = t.slice(0, keep);
    return { text: `${head}${mark}`, head, tail: "" };
  });
}

// How far masking reads on each side of a middle cut (#4211): a Windows command line cannot be longer.
// A pasted line can be 50 MB, and masking all of it for each excerpt would take seconds.
const REACH = 32_768;
// Where a value that the edge of that region cut through has ended.
const VALUE_END = /[\s"'<>|;,]/;

/** The kept middle of a text, and which sides of the ORIGINAL text it leaves out. */
export interface MiddleText {
  text: string;
  before: boolean;
  after: boolean;
}

/** The [start, end) of `width` characters around `at`, inside [from, to). */
function windowAround(at: number, width: number, from: number, to: number): [number, number] {
  const start = Math.max(from, Math.min(at - Math.floor(width / 2), to - width));
  return [start, Math.min(start + width, to)];
}

/**
 * The `width` characters of `text` around `at`. When that cut would part a masked value, the same place
 * is cut from the masked text instead (#4211). The place is found by the length of the masked text in
 * front of it, never by searching: the search word can be hidden, or stand in a marker elsewhere.
 */
export function cutMiddle(text: string, at: number, width: number): MiddleText {
  const [start, end] = windowAround(at, width, 0, text.length);
  const kept = text.slice(start, end);
  const from = Math.max(0, start - REACH);
  const to = Math.min(text.length, end + REACH);
  const region = text.slice(from, to);
  const masked = maskForCut(region);
  if (masked === region || masked.includes(maskForCut(kept))) {
    return { text: kept, before: start > 0, after: end < text.length };
  }
  const place = Math.min(maskForCut(region.slice(0, at - from)).length, masked.length);
  // The region can start inside a value, which nothing recognises then: its rest is never shown.
  const firstEnd = from > 0 ? masked.search(VALUE_END) : 0;
  const lowest = firstEnd < 0 ? place : Math.min(firstEnd, place);
  const [s, e] = windowAround(place, width, lowest, masked.length);
  return {
    text: masked.slice(s, e),
    before: from > 0 || s > 0,
    after: to < text.length || e < masked.length,
  };
}
