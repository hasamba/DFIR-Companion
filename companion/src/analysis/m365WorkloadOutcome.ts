// The outcome of a flat Log Analytics service principal / managed identity sign-in (#4023).
// Microsoft's table reference: ResultType "can be Success or Failure", ResultSignature "contains the
// error code, if any", ResultDescription "provides the error description". Issue #4023's rows carry
// the numeric code in ResultType instead, so both are read. The three fields (and a Status column, when a query adds one) are
// read separately: any failure report wins, and success needs ResultType "0" or exactly "Success"
// with nothing speaking against it. Everything else stays unknown.

import { getCI, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

// What the text columns hold when there is no error to report.
const NO_ERROR = /^(?:|0|none|success)$/i;

const numeric = (s: string): number | null => (/^\d+$/.test(s) ? Number(s) : null);
const text = (v: unknown): string => str(v).trim();

/**
 * The `status` the service principal mapper reads: `errorCode` 0 for a success, the numeric code for
 * a failure that names one, `failed` for a failure that names none, and neither when unknown.
 */
export function workloadSignInStatus(status: unknown, rec: Row): Row {
  const own = isObject(status) ? status : {};
  const statusCode = text(getCI(own, "errorCode"));
  const result = text(getCI(rec, "ResultType"));
  const signature = text(getCI(rec, "ResultSignature"));
  const description = text(getCI(rec, "ResultDescription"));
  const rest = Object.fromEntries(Object.entries(own).filter(([k]) => !/^(?:errorcode|failed)$/i.test(k)));

  const code = [statusCode, result, signature].map(numeric).find((n) => n !== null && n !== 0);
  if (code !== undefined && code !== null) return { ...rest, errorCode: code };
  if (result.toLowerCase() === "failure") return { ...rest, failed: true };

  const statusAgrees = statusCode === "" || numeric(statusCode) === 0;
  // The word "Success" is weaker evidence than a numeric 0: any unexplained text overrules it.
  const succeeded =
    numeric(result) === 0 || (result === "Success" && NO_ERROR.test(signature) && NO_ERROR.test(description));
  return succeeded && statusAgrees ? { ...rest, errorCode: 0 } : rest;
}
