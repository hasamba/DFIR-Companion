// Secrets inside a URL-encoded request value (#4256): ?cmd=net%20user%20svc%20<password>. The secret
// pass reads plain text, so it knew the password in the decoded copy of a web request and not in the
// request as it was sent. Here each such value is decoded, read by the normal pass, and the same places
// are replaced in the text as sent. The rest of the value keeps its encoding.
//
// PURE — no I/O.

import { locateSecrets } from "./anonSecretLocate.js";
import { replaceSpans } from "./anonSecretWords.js";

/** The value of a request parameter: what stands behind ?name= or &name=. */
export const REQUEST_VALUE = /(?<=[?&][\w.[\]%-]{1,64}=)[^\s"&<>]{3,}/g;

const ENCODED = /%[0-7][0-9a-f]/i;
const MAX_LAYERS = 3;

interface Decoded {
  text: string;
  /** Where each character of `text` starts in the value as sent, and the value's end behind the last. */
  at: number[];
}

/** One layer of decoding. "+" is a space only in the layer that was sent. */
function decodeLayer({ text, at }: Decoded, plusIsSpace: boolean): Decoded {
  const chars: string[] = [];
  const places: number[] = [];
  for (let i = 0; i < text.length; i += 1) {
    places.push(at[i]);
    if (text[i] === "%" && /^[0-7][0-9a-f]$/i.test(text.slice(i + 1, i + 3))) {
      chars.push(String.fromCharCode(parseInt(text.slice(i + 1, i + 3), 16)));
      i += 2;
    } else {
      chars.push(plusIsSpace && text[i] === "+" ? " " : text[i]);
    }
  }
  return { text: chars.join(""), at: [...places, at[at.length - 1]] };
}

function decodeValue(value: string): Decoded {
  let out: Decoded = { text: value, at: Array.from({ length: value.length + 1 }, (_v, i) => i) };
  for (let layer = 0; layer < MAX_LAYERS; layer += 1) {
    if (!ENCODED.test(out.text) && !(layer === 0 && value.includes("+"))) break;
    out = decodeLayer(out, layer === 0);
  }
  return out;
}

/** Redact what `redact` finds in the decoded text of each encoded request value. */
export function redactEncodedValues(
  text: string,
  redact: (plain: string) => string,
  placeholder: string,
): string {
  if (!text.includes("=")) return text;
  return text.replace(REQUEST_VALUE, (value) => {
    if (!value.includes("+") && !ENCODED.test(value)) return value;
    const decoded = decodeValue(value);
    const redacted = redact(decoded.text);
    if (redacted === decoded.text) return value;
    const secrets = locateSecrets(decoded.text, redacted, placeholder);
    if (!secrets) return placeholder;
    return replaceSpans(
      value,
      secrets.map(({ loose }) => [decoded.at[loose.start], decoded.at[loose.end]]),
      placeholder,
    );
  });
}
