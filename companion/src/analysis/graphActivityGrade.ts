// What one Microsoft Graph request did, and how much it matters on its own (#3689).
//
// Graded by the ENDPOINT and the method together, never by "not a GET": most POSTs in a real tenant
// are read-like functions (getMemberGroups, getByIds, estimateAccess, runHuntingQuery, $batch) and a
// write-everything-up rule would flood the forensic timeline. Every read is Info — it reaches the
// super-timeline only, where an analyst can search it. The wording claims only what the request
// shows: a successful roleAssignmentScheduleRequests POST is a request that was accepted, not a role
// that is active; a mailboxSettings PATCH is a settings update, not "forwarding enabled".
//
// MITRE mirrors what the Entra audit importer gives the same action (entraAppChange.ts): a credential
// added to an app is T1098.001, an app role (application permission) granted is T1098.003, a
// delegated grant / consent is T1528. Pure.

import type { Severity } from "./stateTypes.js";
import { statusClass } from "./graphActivityRecord.js";

export interface GraphGrade {
  /** A short label of what the request did ("credential added to application"). */
  op: string;
  severity: Severity;
  mitre: string[];
  /** The request reads (or is a read-like function); never graded above Info. */
  read: boolean;
}

interface Rule {
  methods: RegExp;
  path: RegExp;
  op: string;
  severity: Severity;
  mitre: string[];
}

const WRITE = /^(?:POST|PATCH|PUT|DELETE)$/;
const CREATE_OR_UPDATE = /^(?:POST|PATCH|PUT)$/;
const ANY_CHANGE = WRITE;
const ADD = /^(?:POST|PUT)$/;
const DEL = /^DELETE$/;
const USERISH = "(?:/me|/users/[^/]+|/users\\(\\{id\\}\\))";

// Order matters: the first matching rule wins.
const RULES: readonly Rule[] = [
  // App / service principal credentials (T1098.001).
  {
    methods: /^POST$/,
    path: /^\/(?:applications|serviceprincipals)(?:\/\{id\}|\(\{id\}\))\/(?:microsoft\.graph\.)?(?:addpassword|addkey|addtokensigningcertificate)$/,
    op: "credential added to application or service principal",
    severity: "High",
    mitre: ["T1098.001"],
  },
  {
    methods: ANY_CHANGE,
    path: /^\/applications(?:\/\{id\}|\(\{id\}\))\/federatedidentitycredentials(?:\/\{id\})?$/,
    op: "federated identity credential changed on application",
    severity: "High",
    mitre: ["T1098.001"],
  },
  // Directory role assignment (T1098.003).
  {
    methods: ANY_CHANGE,
    path: /^\/rolemanagement\/directory\/(?:roleassignments|roleassignmentschedulerequests|roleeligibilityschedulerequests)(?:\/\{id\})?$/,
    op: "directory role assignment request",
    severity: "High",
    mitre: ["T1098.003"],
  },
  {
    methods: /^(?:POST|DELETE)$/,
    path: /^\/directoryroles(?:\/\{id\}|\(\{id\}\)|\/roletemplateid=\{id\})\/members(?:\/\{id\})?\/\$ref$/,
    op: "directory role membership changed",
    severity: "High",
    mitre: ["T1098.003"],
  },
  {
    methods: ANY_CHANGE,
    path: /^\/rolemanagement\/directory\/roledefinitions(?:\/\{id\})?$/,
    op: "directory role definition changed",
    severity: "High",
    mitre: ["T1098.003"],
  },
  // OAuth grants and consent.
  {
    methods: /^(?:POST|PATCH)$/,
    path: /^\/(?:oauth2permissiongrants(?:\/\{id\})?|directory\/consenttoapp)$/,
    op: "delegated permission grant (consent)",
    severity: "High",
    mitre: ["T1528"],
  },
  {
    methods: ADD,
    path: new RegExp(
      `^(?:/serviceprincipals(?:/\\{id\\}|\\(\\{id\\}\\))/(?:approleassignedto|approleassignments)|${USERISH}/approleassignments|/groups/\\{id\\}/approleassignments)$`,
    ),
    op: "app role (application permission) assigned",
    severity: "High",
    mitre: ["T1098.003"],
  },
  // Conditional Access (T1556.009), including the internal endpoints the Entra portal calls.
  {
    methods: ANY_CHANGE,
    path: /^\/(?:identity\/conditionalaccess\/(?:policies|namedlocations|authenticationstrength\/policies)|internal\/policies\/(?:multiconditionalaccesspolicies|namedlocationspolicies))(?:\/\{id\})?$/,
    op: "Conditional Access policy or named location changed",
    severity: "High",
    mitre: ["T1556.009"],
  },
  // Domain federation (T1484.002).
  {
    methods: ANY_CHANGE,
    path: /^\/(?:domains\/\{id\}\/federationconfiguration(?:\/\{id\})?|domains\/[^/]+\/federationconfiguration(?:\/\{id\})?|directory\/federationconfigurations(?:\/.*)?|domains\/[^/]+\/(?:microsoft\.graph\.)?(?:promote|verify))$/,
    op: "domain federation or trust changed",
    severity: "High",
    mitre: ["T1484.002"],
  },
  // Mailbox rules (T1564.008).
  {
    methods: ANY_CHANGE,
    path: new RegExp(`^${USERISH}/mailfolders/[^/]+/messagerules(?:/\\{id\\})?$`),
    op: "mailbox message rule changed",
    severity: "High",
    mitre: ["T1564.008"],
  },
  // Temporary Access Pass — a sign-in credential for the user.
  {
    methods: /^POST$/,
    path: new RegExp(`^${USERISH}/authentication/temporaryaccesspassmethods$`),
    op: "temporary access pass created",
    severity: "High",
    mitre: ["T1098"],
  },
  // Other authentication methods (T1098.005: registering an MFA device on an account).
  {
    methods: ANY_CHANGE,
    path: new RegExp(`^${USERISH}/authentication/(?:[a-z0-9]+methods)(?:/\\{id\\})?(?:/resetpassword)?$`),
    op: "authentication method changed",
    severity: "Medium",
    mitre: ["T1098.005"],
  },
  {
    methods: /^PATCH$/,
    path: /^\/users(?:\/\{id\}|\(\{id\}\))\/strongauthenticationdetail(?:\/.*)?$/,
    op: "MFA details changed",
    severity: "Medium",
    mitre: ["T1098.005"],
  },
  // Mailbox settings (automatic replies, forwarding…): a settings update, nothing more is claimed.
  {
    methods: /^PATCH$/,
    path: new RegExp(`^${USERISH}/mailboxsettings$`),
    op: "mailbox settings updated",
    severity: "Medium",
    mitre: [],
  },
  // Accounts.
  {
    methods: /^POST$/,
    path: /^\/users$/,
    op: "user created",
    severity: "Medium",
    mitre: ["T1136.003"],
  },
  { methods: /^POST$/, path: /^\/invitations$/, op: "guest invited", severity: "Low", mitre: [] },
  {
    methods: DEL,
    path: /^\/(?:users|groups|applications|serviceprincipals)(?:\/\{id\}|\(\{id\}\))$/,
    op: "directory object deleted",
    severity: "Medium",
    mitre: ["T1531"],
  },
  {
    methods: /^(?:POST|DELETE)$/,
    path: /^\/groups(?:\/\{id\}|\(\{id\}\))\/(?:members|owners)(?:\/\{id\})?\/\$ref$/,
    op: "group membership or ownership changed",
    severity: "Medium",
    mitre: ["T1098"],
  },
  {
    methods: /^POST$/,
    path: /^\/(?:applications|serviceprincipals)$/,
    op: "application or service principal created",
    severity: "Medium",
    mitre: [],
  },
  {
    methods: CREATE_OR_UPDATE,
    path: /^\/(?:applications|serviceprincipals)(?:\/\{id\}|\(\{id\}\))(?:\/owners\/\$ref)?$/,
    op: "application or service principal updated",
    severity: "Medium",
    mitre: [],
  },
  {
    methods: /^POST$/,
    path: /^\/identityprotection\/riskyusers\/(?:microsoft\.graph\.)?dismiss$/,
    op: "user risk dismissed",
    severity: "Medium",
    mitre: ["T1562"],
  },
  {
    methods: /^POST$/,
    path: new RegExp(`^${USERISH}/(?:microsoft\\.graph\\.)?sendmail$`),
    op: "mail sent",
    severity: "Low",
    mitre: [],
  },
];

// Functions invoked with POST that only READ (or evaluate) — Info, like a GET.
const READ_FUNCTION =
  /\/(?:\$batch|(?:microsoft\.graph\.)?(?:getmembergroups|getmemberobjects|checkmembergroups|checkmemberobjects|getbyids|estimateaccess|checkaccess|isdirectoryfeatureenabled|getresourcetenants|evaluate|delta|runhuntingquery|getavailableextensionproperties|getuserownedobjects|query|validateproperties|findmeetingtimes|getschedule|reminderview|getbyusername))$/;

const LOWER: Record<Severity, Severity> = {
  Critical: "High",
  High: "Medium",
  Medium: "Low",
  Low: "Info",
  Info: "Info",
};

// A tenant repeats a few thousand endpoint shapes millions of times: the grade of each is memoised.
const MEMO_MAX = 20_000;
const memo = new Map<string, GraphGrade>();

/** Grade one request from its method, its path template and its status. */
export function gradeGraphRequest(method: string, template: string, status: number | null): GraphGrade {
  const key = `${method}\u0000${template}\u0000${statusClass(status)}`;
  const hit = memo.get(key);
  if (hit) return { ...hit, mitre: [...hit.mitre] };
  const grade = gradeUncached(method, template, status);
  if (memo.size >= MEMO_MAX) memo.clear();
  memo.set(key, grade);
  return { ...grade, mitre: [...grade.mitre] };
}

function gradeUncached(method: string, template: string, status: number | null): GraphGrade {
  const m = method.toUpperCase();
  if (!WRITE.test(m)) return { op: "read", severity: "Info", mitre: [], read: true };
  if (READ_FUNCTION.test(template)) return { op: "read function", severity: "Info", mitre: [], read: true };
  const rule = RULES.find((r) => r.methods.test(m) && r.path.test(template));
  const base: GraphGrade = rule
    ? { op: rule.op, severity: rule.severity, mitre: [...rule.mitre], read: false }
    : { op: "other change", severity: "Low", mitre: [], read: false };
  // A refused change did not happen: one step lower, and still visible above Info when it mattered.
  if (statusClass(status) === "fail") return { ...base, severity: LOWER[base.severity] };
  return base;
}
