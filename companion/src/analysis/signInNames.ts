// What an SSH or PAM sign-in line of a text log names: the caller's address or host name, the account,
// and the local account that acts (#4204, #4223). signInCallerRows.ts keeps the rows apart by them.
//
// The caller chooses the account name, and it can hold ` from 10.0.0.1 port 1`. In sshd's own lines it
// stands before the caller, so it runs up to the LAST one; in a PAM line it stands after `rhost=`.

import { cleanIp } from "./siemImport.js";

/** How the line gives the caller: `rhost=` of PAM, the last `<address> port <n>`, or the first one. */
export type CallerForm = "rhost" | "last" | "first";

/** A name with the text of the message before it, which finds its place in the row's description. */
export interface NameInText {
  text: string;
  before: string;
}

export interface SignInNames {
  accepted: boolean;
  form: CallerForm;
  /** The caller's address, or "" when the line has no usable one. */
  address: string;
  /** The caller's name where PAM gives one instead of an address, if it has a number in it. */
  hostName?: NameInText;
  account?: NameInText;
  /** The local account that asks for another one, as in `su`. */
  actor?: string;
  /** The message for the aggregation key: a fixed word in place of the address and its port. */
  keyText: string;
}

const SIGN_IN_RE = /\b(?:failed|accepted|invalid user|authentication failures?|authentication attempts)\b/i;
const REPEATED_RE = /^message repeated \d+ times: \[ ?/i;
const PAM_RE = /^pam[ _]/i;
const PAM_ERROR_RE = /^(?:error: )?pam: /i; // sshd's own report of a PAM result
const RHOST_RE = /\brhost=(\S+)/i;
// The words after the address of a disconnect are the client's own.
const DISCONNECT_RE = /^(?:error: )?received disconnect from (\S+?)(?: port \d+:|: )/i;
const AT_END_RE = /\bfrom (\S+?)(?: \[preauth\])?\]?$/i; // older sshd, and its PAM error, give no port
const WITH_PORT_RE = /(?<!\S)(\S+) port \d+/g;
const PORT_AFTER_RE = / port \d+/y;
const HOST_NAME_RE = /^(?=[^\d]*\d)(?=[^a-z]*[a-z])[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?\.?$/i;

const ACCOUNT_LEAD_RE =
  /^(?:(?:failed|accepted) \S+ for |invalid user |(?:error: )?maximum authentication attempts exceeded for |(?:error: )?pam: authentication failure for |disconnecting (?=(?:invalid|illegal|authenticating) user ))(?:(?:invalid|illegal|authenticating) user )?/i;
const RHOST_MARK_RE = /\brhost=(\S*)/i;
const USER_RE = /\suser=/i;
const RUSER_RE = /\bruser=/i;

/** The address as it is compared and shown, or "" for text that is not a caller's address. */
export const callerAddress = (raw: string): string => cleanIp(raw).toLowerCase();

const isPamForm = (app: string, body: string): boolean => !/^sshd\b/i.test(app) || PAM_RE.test(body);

function findCaller(app: string, body: string): { match: RegExpExecArray; form: CallerForm } | null {
  const found = (match: RegExpExecArray | null | undefined, form: CallerForm) =>
    match ? { match, form } : null;
  // An account name comes before the address of sshd's own lines, and after the one of a PAM line: the
  // caller chooses it, so it must not be read as the address.
  if (isPamForm(app, body)) return found(RHOST_RE.exec(body), "rhost");
  if (/^(?:error: )?received disconnect /i.test(body)) return found(DISCONNECT_RE.exec(body), "first");
  return found(AT_END_RE.exec(body) ?? [...body.matchAll(WITH_PORT_RE)].at(-1), "last");
}

/** The part of the body from `start` to `end`, or undefined when it is empty. */
const nameAt = (body: string, start: number, end: number): NameInText | undefined => {
  const text = body.slice(start, end).trim();
  return text ? { text, before: body.slice(0, start) } : undefined;
};

/** The account of one of sshd's own lines: between the fixed words and the caller. */
function sshdAccount(body: string, callerStart: number): NameInText | undefined {
  const start = ACCOUNT_LEAD_RE.exec(body)?.[0].length;
  if (start === undefined || callerStart <= start) return undefined;
  const gap = /^disconnecting /i.test(body) ? " " : " from ";
  // One space can stand for both sides of an empty account.
  if (!body.slice(start - 1, callerStart).endsWith(gap)) return undefined;
  return nameAt(body, start, Math.max(start, callerStart - gap.length));
}

/** The account of a PAM line, and the local account that asks for it when there is no remote caller. */
function pamAccount(body: string): Pick<SignInNames, "account" | "actor"> {
  const rhost = RHOST_MARK_RE.exec(body);
  if (!rhost) return {};
  const after = rhost.index + rhost[0].length;
  const userMark = USER_RE.exec(body.slice(after));
  const userStart = userMark ? after + userMark.index + userMark[0].length : body.length;
  // PAM writes `user=` last, and the name can hold spaces; another program can write more fields.
  const userEnd = PAM_RE.test(body) ? body.length : userStart + body.slice(userStart).search(/\s|$/);
  const user = nameAt(body, userStart, userEnd);
  const ruserMark = RUSER_RE.exec(body.slice(0, rhost.index));
  const ruser = ruserMark ? nameAt(body, ruserMark.index + ruserMark[0].length, rhost.index) : undefined;
  const isOther = user && ruser && user.text.toLowerCase() !== ruser.text.toLowerCase();
  return { account: user ?? ruser, ...(isOther && !rhost[1] ? { actor: ruser.text } : {}) };
}

/** What a sign-in line names. Null for any other line, and for one that names nothing to keep it apart. */
export function signInNames(app: string, message: string): SignInNames | null {
  if (!SIGN_IN_RE.test(message)) return null;
  const lead = REPEATED_RE.exec(message)?.[0] ?? "";
  const inner = message.slice(lead.length);
  const body = lead ? inner.replace(/\]$/, "") : inner;
  const caller = findCaller(app, body);
  const raw = caller?.match[1] ?? "";
  const start = caller ? caller.match.index + caller.match[0].indexOf(raw) : 0;
  const address = callerAddress(raw);
  const { account, actor } = isPamForm(app, body)
    ? pamAccount(body)
    : { account: caller ? sshdAccount(body, start) : undefined, actor: undefined };
  const isNamed = !address && HOST_NAME_RE.test(raw) && (caller?.form === "rhost" || PAM_ERROR_RE.test(body));
  if (!address && !isNamed && !account) return null;
  const inMessage = (name: NameInText): NameInText => ({ ...name, before: lead + name.before });
  PORT_AFTER_RE.lastIndex = start + raw.length;
  const end = PORT_AFTER_RE.test(body) ? PORT_AFTER_RE.lastIndex : start + raw.length;
  return {
    address,
    accepted: /^accepted\b/i.test(body),
    form: caller?.form ?? "last",
    ...(isNamed ? { hostName: inMessage({ text: raw, before: body.slice(0, start) }) } : {}),
    ...(account ? { account: inMessage(account) } : {}),
    ...(actor ? { actor } : {}),
    keyText: address
      ? `${message.slice(0, lead.length + start)}<address>${message.slice(lead.length + end)}`
      : message,
  };
}
