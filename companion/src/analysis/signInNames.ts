// What an SSH or PAM sign-in line of a text log names: the caller's address or host name, the account,
// and the local account that acts (#4204, #4223, #4239). Lines about local accounts are read by
// localAccountNames.ts and come out in the same form. signInCallerRows.ts keeps the rows apart by them.
//
// The caller chooses the account name, and it can hold ` from 10.0.0.1 port 1`. In sshd's own lines it
// stands before the caller, so it runs up to the LAST one; in a PAM line it stands after `rhost=`.

import { localAccountNames, nameAt, type NameInText, type NameWord } from "./localAccountNames.js";
import { cleanIp } from "./siemImport.js";

/** How the line gives the caller: `rhost=` of PAM, the last `<address> port <n>`, or the first one. */
export type CallerForm = "rhost" | "last" | "first";

/**
 * A refused or a good sign-in, a line about local accounts, or a `sudo` line with a numbered command:
 * each kind has a row budget of its own.
 */
export type SignInKind = "refused" | "accepted" | "local" | "command";

export interface SignInNames {
  kind: SignInKind;
  form: CallerForm;
  /** The caller's address, or "" when the line has no usable one. */
  address: string;
  /** The caller's name where PAM gives one instead of an address, if it has a number in it. */
  hostName?: NameInText;
  account?: NameInText;
  /** What a counted row calls the accounts, if not "accounts". */
  accountWord?: NameWord;
  /** The command of a `sudo` line, if it has a number in it. */
  command?: NameInText;
  /** The other account of the line, such as the one that asks in `su`, or the group. Never counted. */
  actor?: string;
  /** The message for the aggregation key: a fixed word in place of the address and its port. */
  keyText: string;
}

const SIGN_IN_RE = /\b(?:failed|accepted|invalid user|authentication failures?|authentication attempts)\b/i;
// More refused sign-in lines of sshd, and a PAM module's report that names the account (#4239).
const SSHD_REFUSED_RE =
  /^(?:(?:connection (?:closed|reset) by|disconnected from) authenticating user |user .* not allowed because |(?:fatal: )?access denied for user |(?:error: )?pam: )/i;
const PAM_RECEIVED_RE = /^pam_[^\s()]+\([^()]*\): received for user /i;
const REPEATED_RE = /^message repeated \d+ times: \[ ?/i;
const PAM_RE = /^pam[ _]/i;
const PAM_ERROR_RE = /^(?:error: )?pam: /i; // sshd's own report of a PAM result
const RHOST_RE = /\brhost=(\S+)/i;
// The words after the address of a disconnect are the client's own.
const DISCONNECT_RE = /^(?:error: )?received disconnect from (\S+?)(?: port \d+:|: )/i;
const AT_END_RE = /\bfrom (\S+?)(?: \[preauth\])?\]?$/i; // older sshd, and its PAM error, give no port
const WITH_PORT_RE = /(?<!\S)(\S+) port \d+/g;
const NOT_ALLOWED_LINE_RE = /^user .* not allowed because /i;
const NOT_ALLOWED_RE = /(?<= )from (\S+) not allowed because\b/gi;
const PORT_AFTER_RE = / port \d+/y;
const HOST_NAME_RE = /^(?=[^\d]*\d)(?=[^a-z]*[a-z])[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?\.?$/i;

// One PAM reason itself ends in "for service".
const ACCOUNT_LEAD_RE =
  /^(?:(?:failed|accepted|postponed) \S+ for |invalid user |(?:error: )?maximum authentication attempts exceeded for |disconnecting: too many authentication failures for |(?:error: )?pam: (?:have exhausted maximum number of retries for service|.+?) for |(?:disconnecting|disconnected from|connection (?:closed|reset) by) (?=(?:invalid|illegal|authenticating) user )|user (?=.* not allowed because ))(?:(?:invalid|illegal|authenticating) user )?/i;
const SPACE_BEFORE_CALLER_RE = /^(?:disconnect(?!ing: )|connection )/i; // the other forms have "from"
// Lines that name an account and no caller; the account is the caller's text up to the last such end.
const NO_CALLER_FORMS: readonly { lead: RegExp; end: RegExp }[] = [
  // sshd 6.6 and older name no caller here; 6.7 ends the same words in `from <address> port <n> ssh2`.
  {
    lead: /^(?:error: )?disconnecting: too many authentication failures for (?!.* from \S+ port \d+ ssh2(?: \[preauth\])?$)/i,
    end: / \[preauth\]$|(?<! \[preauth\])$/g,
  },
  { lead: /^input_userauth_request: (?:invalid|illegal) user /i, end: / \[preauth\]$|(?<! \[preauth\])$/g },
  { lead: /^(?:fatal: )?access denied for user /i, end: / by pam account configuration/gi },
  { lead: /^user (?!.* from \S+ not allowed because )/i, end: / not allowed because /gi },
  { lead: PAM_RECEIVED_RE, end: /: \d+ \(/g },
];
const RHOST_MARK_RE = /\brhost=(\S*)/i;
const USER_RE = /\suser=/i;
const RUSER_RE = /\bruser=/i;

/** The address as it is compared and shown, or "" for text that is not a caller's address. */
export const callerAddress = (raw: string): string => cleanIp(raw).toLowerCase();

const isSshd = (app: string): boolean => /^sshd\b/i.test(app);
const isPamForm = (app: string, body: string): boolean => !isSshd(app) || PAM_RE.test(body);

function findCaller(app: string, body: string): { match: RegExpExecArray; form: CallerForm } | null {
  const found = (match: RegExpExecArray | null | undefined, form: CallerForm) =>
    match ? { match, form } : null;
  // An account name comes before the address of sshd's own lines, and after the one of a PAM line: the
  // caller chooses it, so it must not be read as the address.
  if (isPamForm(app, body)) return found(RHOST_RE.exec(body), "rhost");
  if (/^(?:error: )?received disconnect /i.test(body)) return found(DISCONNECT_RE.exec(body), "first");
  if (NOT_ALLOWED_LINE_RE.test(body)) return found([...body.matchAll(NOT_ALLOWED_RE)].at(-1), "last");
  return found(AT_END_RE.exec(body) ?? [...body.matchAll(WITH_PORT_RE)].at(-1), "last");
}

/** The account of a line that has no caller by its form, so that no address is read from the account. */
function accountWithoutCaller(app: string, body: string): NameInText | undefined {
  for (const { lead, end } of NO_CALLER_FORMS) {
    if (lead !== PAM_RECEIVED_RE && !isSshd(app)) continue;
    const start = lead.exec(body)?.[0].length;
    const last = start === undefined ? undefined : [...body.matchAll(end)].at(-1);
    if (start !== undefined && last) return nameAt(body, start, Math.max(start, last.index));
  }
  return undefined;
}

/** The account of one of sshd's own lines: between the fixed words and the caller. */
function sshdAccount(body: string, callerStart: number): NameInText | undefined {
  const start = ACCOUNT_LEAD_RE.exec(body)?.[0].length;
  if (start === undefined || callerStart <= start) return undefined;
  const gap = SPACE_BEFORE_CALLER_RE.test(body) ? " " : " from ";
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

const isSignInLine = (app: string, message: string, body: string): boolean =>
  SIGN_IN_RE.test(message) || PAM_RECEIVED_RE.test(body) || (isSshd(app) && SSHD_REFUSED_RE.test(body));

/** The caller and the accounts of an SSH or PAM sign-in line, with the caller's place in the body. */
function callerAndAccount(
  app: string,
  body: string,
): Pick<SignInNames, "form" | "account" | "actor"> & { raw: string; start: number } {
  const alone = accountWithoutCaller(app, body);
  if (alone) return { raw: "", start: 0, form: "last", account: alone };
  const caller = findCaller(app, body);
  const raw = caller?.match[1] ?? "";
  const start = caller ? caller.match.index + caller.match[0].indexOf(raw) : 0;
  const names = isPamForm(app, body)
    ? pamAccount(body)
    : { account: caller ? sshdAccount(body, start) : undefined };
  return { raw, start, form: caller?.form ?? "last", ...names };
}

/**
 * What a line about a sign-in or about local accounts names. Null for any other line, and for one that
 * names nothing to keep it apart.
 */
export function signInNames(app: string, message: string): SignInNames | null {
  const lead = REPEATED_RE.exec(message)?.[0] ?? "";
  const inner = message.slice(lead.length);
  const body = lead ? inner.replace(/\]$/, "") : inner;
  const inMessage = (name: NameInText): NameInText => ({ ...name, before: lead + name.before });
  // First, because the command of a `sudo` line can hold any text, also that of a sign-in line.
  const local = localAccountNames(app, body);
  if (local)
    return {
      kind: local.command ? "command" : "local",
      form: "last",
      address: "",
      account: inMessage(local.account),
      ...(local.word === "accounts" ? {} : { accountWord: local.word }),
      ...(local.other ? { actor: local.other } : {}),
      ...(local.command ? { command: inMessage(local.command) } : {}),
      keyText: message,
    };
  if (!isSignInLine(app, message, body)) return null;
  const { raw, start, form, account, actor } = callerAndAccount(app, body);
  const address = callerAddress(raw);
  const canBeNamed = form === "rhost" || PAM_ERROR_RE.test(body) || NOT_ALLOWED_LINE_RE.test(body);
  const isNamed = !address && canBeNamed && HOST_NAME_RE.test(raw);
  if (!address && !isNamed && !account) return null;
  PORT_AFTER_RE.lastIndex = start + raw.length;
  const end = PORT_AFTER_RE.test(body) ? PORT_AFTER_RE.lastIndex : start + raw.length;
  return {
    address,
    kind: /^accepted\b/i.test(body) ? "accepted" : "refused",
    form,
    ...(isNamed ? { hostName: inMessage({ text: raw, before: body.slice(0, start) }) } : {}),
    ...(account ? { account: inMessage(account) } : {}),
    ...(actor ? { actor } : {}),
    keyText: address
      ? `${message.slice(0, lead.length + start)}<address>${message.slice(lead.length + end)}`
      : message,
  };
}
