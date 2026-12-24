// What each AWS sweep counts, its limits and its words (awsSweeps.ts does the counting). One entry per
// kind, so a new kind cannot borrow another one's wording.
//
// The limits are this project's own, set from CloudTrail of a real intrusion that somebody else
// labelled call by call. For the three later kinds the attackers reached 5, 12 and 172 role names, 35
// and 38 servers, 23 and 46 secrets. The staff in that data made none of these three calls, so ordinary
// use is NOT measured: that is why the rows are Medium at most and say what else looks the same.

export const REFUSED_ACTIONS_MIN = 15;
export const CHECKED_IDENTITIES_MIN = 5;
export const GUESSED_ROLES_MIN = 5;
export const STARTUP_SERVERS_MIN = 5;
/** Higher than for the others: a deployment reads several secrets as its ordinary work. */
export const READ_SECRETS_MIN = 10;

const MINUTE_MS = 60_000;

export type SweepKind =
  "refused-actions" | "identity-checks" | "role-guessing" | "startup-data" | "secret-reads";

export interface SweepWords {
  /** How many different values, within `windowMs`, make a sweep. */
  min: number;
  windowMs: number;
  /** The head of the row's text. */
  title: string;
  /** Who swept: an identity (its addresses are then listed) or an address. */
  subject: "identity" | "address";
  /** `<title>: <subject> <did> <n> <things> between …`. */
  did: string;
  things: string;
  /** The word before the named values. */
  list: string;
  mitre: string[];
  /** Why the row is Low; "" for a kind no ordinary client lowers. */
  lowReason: string;
  /** What else looks like this, so the row is read as a lead and not as a verdict. */
  also: string;
}

const TERRAFORM_LOW =
  "Low because it takes calls whose user agent looks like Terraform to reach the limit; a user agent can be forged";

/** In the order the rows are reported: event ids are positional, so a new kind goes last. */
export const SWEEPS: Record<SweepKind, SweepWords> = {
  "refused-actions": {
    min: REFUSED_ACTIONS_MIN,
    windowMs: 10 * MINUTE_MS,
    title: "AWS refused-action sweep",
    subject: "identity",
    did: "was refused",
    things: "different actions",
    list: "actions",
    mitre: ["T1580", "T1526"],
    lowReason:
      "Low because it takes calls from the AWS web console to reach the limit, and one console page asks for many things at once",
    also: "an approved security scanner, or a tool missing its permissions, can look the same",
  },
  "identity-checks": {
    min: CHECKED_IDENTITIES_MIN,
    windowMs: 10 * MINUTE_MS,
    title: "AWS identity-check sweep",
    subject: "address",
    did: 'asked AWS "who am I" as',
    things: "different identities",
    list: "identities",
    mitre: ["T1078.004", "T1087.004"],
    lowReason:
      "Low because it takes calls whose user agent looks like Terraform or an EKS or Vault login check to reach the limit; a user agent can be forged",
    also: "a build server, or an office behind one address, can look the same",
  },
  "role-guessing": {
    min: GUESSED_ROLES_MIN,
    windowMs: 10 * MINUTE_MS,
    title: "AWS role-guessing sweep",
    subject: "identity",
    did: "was refused",
    things: "different roles",
    list: "roles",
    mitre: ["T1078.004", "T1087.004"],
    lowReason: "",
    also: "an approved security scanner, or a script missing its permissions, can look the same",
  },
  "startup-data": {
    min: STARTUP_SERVERS_MIN,
    windowMs: 10 * MINUTE_MS,
    title: "AWS startup-data sweep",
    subject: "identity",
    did: "read the startup data of",
    things: "different servers",
    list: "servers",
    mitre: ["T1580", "T1552"],
    lowReason: TERRAFORM_LOW,
    also: "startup data often holds passwords; an approved security scanner or an inventory script can look the same",
  },
  "secret-reads": {
    min: READ_SECRETS_MIN,
    windowMs: 60 * MINUTE_MS,
    title: "AWS secret-read sweep",
    subject: "identity",
    did: "read",
    things: "different secrets",
    list: "secrets",
    mitre: ["T1555.006"],
    lowReason: TERRAFORM_LOW,
    also: "a deployment, or a program that copies secrets to another system, can look the same",
  },
};

export const SWEEP_KINDS = Object.keys(SWEEPS) as SweepKind[];
