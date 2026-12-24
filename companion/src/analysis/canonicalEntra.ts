// The envelope block an Entra privilege-path summary row carries (#931 item 1, second half —
// #973): the application the steps are joined through (by app id, never a name), the stages the
// export's records establish in order, each step's record locator, the window, and the export's
// own coverage the absence lines rest on. `basis` says the one thing every reader must keep: an
// action is CONSISTENT with a grant; the authorization a token carried is not in any record.
// Kept beside canonicalEvent.ts so the envelope schema stays within its size bound.

import { z } from "zod";
import { scopeBasisSchema } from "./summaryScope.js";

export const entraPathStepSchema = z.object({
  stage: z.enum(["credential", "grant", "sign-in", "action"]),
  time: z.string(),
  locator: z.string(),
  keyId: z.string().optional(),
  permission: z.string().optional(),
  /** sign-in: the credential key matched; action: the operation is consistent with a grant. */
  matched: z.boolean().optional(),
  initiatorIsApp: z.boolean().optional(),
});

const coverageSchema = z.object({
  records: z.number().int().nonnegative(),
  first: z.string(),
  last: z.string(),
});

export const entraPathBlockSchema = z.object({
  appId: z.string(),
  tenant: z.string().optional(),
  windowDays: z.number().int().positive(),
  stages: z.number().int().min(1).max(4),
  steps: z.array(entraPathStepSchema),
  outsideWindow: z.number().int().nonnegative(),
  otherEpisodes: z.number().int().nonnegative(),
  coverage: z.object({ signIns: coverageSchema.optional(), audits: coverageSchema.optional() }),
  // The file form, or its collection form (#2493) — summaryScope.ts.
  basis: scopeBasisSchema(
    "records of this export only; joined through the application id; consistency, not authorization",
  ),
});

export type EntraPathBlock = z.infer<typeof entraPathBlockSchema>;
export type EntraPathStep = z.infer<typeof entraPathStepSchema>;

// The new-credential sign-in join (#4008, entraAppCredentialSignIn.ts): the credential an Entra audit
// record adds to an application, and an application sign-in that could be the use of one.
export const entraCredentialAddBlockSchema = z.object({
  keyId: z.string(),
  /** The object the record says the credential was added to (service principal or application). */
  subjectId: z.string(),
  appId: z.string(),
  /** The credential's display name and who added it, for the reason text. */
  keyName: z.string(),
  by: z.string(),
});

export const entraAppSignInBlockSchema = z.object({
  spId: z.string(),
  appId: z.string(),
  ip: z.string(),
  /** The key id the sign-in names; "" when it names none. */
  keyId: z.string(),
  /** Old cases only (#4029): stamped at import when the address was labelled; the label sync takes it off. */
  attackerLabelled: z.boolean().optional(),
  /** The grade the join gave; absent while no credential add has matched. */
  raised: z.enum(["Medium", "High"]).optional(),
});

/** An application that read many mailboxes and file stores by itself (graphAppWideRead.ts). */
export const entraAppReadBlockSchema = z.object({
  spId: z.string(),
  appId: z.string(),
  /** Set by entraAppCredentialRead.ts, once a new credential of the application explains the row. */
  raised: z.boolean().optional(),
});

export type EntraAppReadBlock = z.infer<typeof entraAppReadBlockSchema>;
export type EntraCredentialAddBlock = z.infer<typeof entraCredentialAddBlockSchema>;
export type EntraAppSignInBlock = z.infer<typeof entraAppSignInBlockSchema>;

/** Every Entra block of the envelope, spread into it. */
export const entraEnvelopeBlocks = {
  entra: entraPathBlockSchema.optional(), // entraPrivilegePath.ts, #973
  entraCredentialAdd: entraCredentialAddBlockSchema.optional(), // #4008: a credential added to an application
  entraAppSignIn: entraAppSignInBlockSchema.optional(), // #4008: an app sign-in from a new address
  entraAppRead: entraAppReadBlockSchema.optional(), // an app that read many mailboxes and file stores
};
