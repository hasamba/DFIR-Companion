/**
 * The first number of a saved phone value, which can end a dotted IPv4 in front of it (#3019, #3066).
 *
 * A phone value such as "100 555-0100" starts in the last number of "10.0.0.100 555-0100": the
 * dotted tail steps split it off the saved phone token so the address keeps its own token. A dotted
 * value ("100.555.0100", #3065) opens the same way, with "." after its first number.
 */

// A phone value whose first (dotted) number can end a dotted IPv4 in front of it ("100 555-0100").
export const PHONE_HEAD = /^(\d{1,3}(?:\.\d{1,3}){0,3})([^\d.]\D*)(\d.*)$/s;
// A dotted phone value ("100.555.0100"): PHONE_HEAD needs a separator other than "." after the first number.
export const DOTTED_PHONE_HEAD = /^(\d{1,3})(\.)(\d+(?:\.\d+)+)$/;

/** A saved phone value split into [whole, first number, separator, rest], plain or dotted, or null. */
export function phoneHead(value: string): RegExpExecArray | null {
  return PHONE_HEAD.exec(value) ?? DOTTED_PHONE_HEAD.exec(value);
}

/** A saved phone value split as [whole, head, separator, rest]. */
export type PhoneSplit = readonly [string, string, string, string];

/**
 * phoneHead, but a dotted value ("100.100.5555") gives as many leading numbers as the run in front
 * of it needs to hold `min` dotted numbers (#3102): `lead` + head. Only 1-3 digit numbers lead, and
 * at least one number stays the rest. A run that cannot reach `min` gets phoneHead's split.
 */
export function phoneHeadFor(value: string, lead: string, min: number): PhoneSplit | null {
  const ph = phoneHead(value);
  if (!ph || !DOTTED_PHONE_HEAD.test(value)) return ph && [ph[0], ph[1], ph[2], ph[3]];
  const parts = value.split(".");
  for (let k = 1; k < parts.length && /^\d{1,3}$/.test(parts[k - 1]); k++) {
    const head = parts.slice(0, k).join(".");
    if ((lead + head).split(".").length >= min) return [value, head, ".", parts.slice(k).join(".")];
  }
  return [ph[0], ph[1], ph[2], ph[3]];
}
