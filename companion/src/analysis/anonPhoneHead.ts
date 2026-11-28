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
