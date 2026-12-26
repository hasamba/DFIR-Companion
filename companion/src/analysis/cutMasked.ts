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
