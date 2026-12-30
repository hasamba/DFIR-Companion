import { getCI, str } from "./siemFieldPick.js";

// Device code sign-ins (Entra). The user types a short code on Microsoft's own page and another
// machine receives the session, so a phished code gives the attacker a session that passed MFA.
// Azure CLI and PowerShell use the same flow, so a success is a Medium lead, never a finding.
//
// Two fields, two meanings (Microsoft Graph signIn resource):
//   - authenticationProtocol = deviceCode: THIS sign-in used a device code;
//   - originalTransferMethod = deviceCodeFlow: the SESSION was started by one. Every later sign-in of
//     the session carries it, so it is a label and no grade.
// Only the Graph beta and log-pipeline exports carry them. A v1.0 export has neither field, so a row
// without the label does not prove that no device code was used.

export type DeviceCodeUse = "sign-in" | "session";

export const DEVICE_CODE_MARKER: Record<DeviceCodeUse, string> = {
  "sign-in": "[device code sign-in]",
  session: "[session started by device code]",
};

export function deviceCodeUse(rec: Record<string, unknown>): DeviceCodeUse | null {
  if (/^deviceCode$/i.test(str(getCI(rec, "authenticationProtocol")).trim())) return "sign-in";
  if (/^deviceCodeFlow$/i.test(str(getCI(rec, "originalTransferMethod")).trim())) return "session";
  return null;
}
