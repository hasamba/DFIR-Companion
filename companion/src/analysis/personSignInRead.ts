// The successful person sign-ins one raw record states, per source (#4386). Read from the record
// itself, before the ledger gate and before aggregation. A failed sign-in yields nothing, so it can
// never make history or a lead. Not read: CloudTrail service calls, generic SIEM exports, endpoint
// logons. Pure.

import { awsPrincipal } from "./awsIocCandidates.js";
import { countryCentroid } from "./countryCentroids.js";
import { isExportCsvLocalTime } from "./m365ExportAdapters.js";
import { field } from "./mdeHuntingFields.js";
import { graphUserSignIn } from "./mdeHuntingSignIn.js";
import { mfaMarks } from "./mfaRegistration.js";
import { personSignIn, type PersonSignIn, type PersonSignInProvider } from "./personSignInRow.js";
import { getCI, getPath, isObject, str } from "./siemFieldPick.js";
import { cleanIp, normalizeTime } from "./siemImport.js";
import { isEntraSignIn, isUalLogon, readEntraSignIn, readUalLogon } from "./ualLogon.js";

type Row = Record<string, unknown>;

/** A time in any form the importers read, as ISO; "" for a local CSV time whose order is unknown. */
const time = (raw: string): string => (!raw || isExportCsvLocalTime(raw) ? "" : normalizeTime(raw));

const one = (s: PersonSignIn | undefined): PersonSignIn[] => (s ? [s] : []);

const at = (rec: Row, path: string): unknown => getPath(rec, path);

// Entra states `location` as an object; a diagnostic or CSV export may give a bare string such as
// "DE" or "Berlin, BE, DE".
function entraPlace(rec: Row): { country?: unknown; city?: unknown; lat?: unknown; lon?: unknown } {
  const location = getCI(rec, "location");
  if (typeof location === "string") {
    const last = location.split(",").pop()?.trim() ?? "";
    return countryCentroid(last) ? { country: last } : {};
  }
  if (!isObject(location)) return {};
  return {
    country: getCI(location, "countryOrRegion"),
    city: getCI(location, "city"),
    lat: at(location, "geoCoordinates.latitude"),
    lon: at(location, "geoCoordinates.longitude"),
  };
}

function entra(rec: Row, provider: PersonSignInProvider, place = entraPlace(rec)): PersonSignIn[] {
  if (!isEntraSignIn(rec)) return [];
  const s = readEntraSignIn(rec);
  if (!s.success) return [];
  return one(
    personSignIn({
      provider,
      time: time(s.observed),
      account: s.user,
      ip: s.ip,
      ...place,
      asn: getCI(rec, "autonomousSystemNumber"),
      interactive: s.interactive,
      app: s.appName,
      recordId: getCI(rec, "id"),
    }),
  );
}

function ual(rec: Row): PersonSignIn[] {
  const l = readUalLogon(rec);
  if (!l.established) return [];
  const observed = l.observed || str(getCI(rec, "CreationDate") ?? getCI(rec, "TimeGenerated")).trim();
  return one(
    personSignIn({
      provider: "m365-ual",
      time: time(observed),
      account: l.user,
      ip: l.ip,
      recordId: l.recordId,
    }),
  );
}

/** One normalized Microsoft 365 record: a sign-in, a logon, or a mark an audit record leaves. */
export function m365PersonSignIns(rec: Row): PersonSignIn[] {
  if (isUalLogon(rec)) return ual(rec);
  if (isEntraSignIn(rec) && !getCI(rec, "Operation") && !getCI(rec, "Operations")) return entra(rec, "entra");
  return mfaMarks(rec);
}

/**
 * One Defender advanced-hunting sign-in row. Coordinates are read from the raw row, not added to the
 * Graph projection: the record ledger hashes that projection.
 */
export function mdePersonSignIns(row: Row): PersonSignIn[] {
  const graph = graphUserSignIn(row);
  return entra(graph, "mde", {
    ...entraPlace(graph),
    lat: field(row, "Latitude"),
    lon: field(row, "Longitude"),
  });
}

/** One Okta System Log event: a session that started successfully. */
export function oktaPersonSignIns(rec: Row): PersonSignIn[] {
  const actorType = str(at(rec, "actor.type"));
  if (str(getCI(rec, "eventType")) !== "user.session.start") return [];
  if (str(at(rec, "outcome.result")).toUpperCase() !== "SUCCESS") return [];
  if (actorType && actorType.toLowerCase() !== "user") return [];
  return one(
    personSignIn({
      provider: "okta",
      time: time(str(getCI(rec, "published"))),
      account: str(at(rec, "actor.alternateId")),
      ip: cleanIp(str(at(rec, "client.ipAddress"))),
      country: at(rec, "client.geographicalContext.country"),
      city: at(rec, "client.geographicalContext.city"),
      lat: at(rec, "client.geographicalContext.geolocation.lat"),
      lon: at(rec, "client.geographicalContext.geolocation.lon"),
      asn: at(rec, "securityContext.asNumber"),
      asOrg: at(rec, "securityContext.asOrg"),
      recordId: getCI(rec, "uuid"),
    }),
  );
}

/** One Google Workspace Reports activity of the `login` application. */
export function gwsPersonSignIns(rec: Row): PersonSignIn[] {
  const events = getCI(rec, "events");
  if (str(at(rec, "id.applicationName")).toLowerCase() !== "login" || !Array.isArray(events)) return [];
  if (!events.some((e) => isObject(e) && str(getCI(e, "name")) === "login_success")) return [];
  const caller = str(at(rec, "actor.callerType")).toUpperCase();
  if (caller === "APPLICATION" || caller === "KEY") return [];
  const asns = at(rec, "networkInfo.ipAsn");
  const observed = str(at(rec, "id.time"));
  return one(
    personSignIn({
      provider: "gws",
      time: time(observed),
      account: str(at(rec, "actor.email")),
      ip: cleanIp(str(getCI(rec, "ipAddress"))),
      country: at(rec, "networkInfo.regionCode"),
      asn: Array.isArray(asns) ? asns[0] : asns,
      recordId: str(at(rec, "id.uniqueQualifier")),
    }),
  );
}

/** One CloudTrail record: a console sign-in that succeeded, from a real address. */
export function awsPersonSignIns(rec: Row): PersonSignIn[] {
  if (str(getCI(rec, "eventName")) !== "ConsoleLogin") return [];
  if (str(at(rec, "responseElements.ConsoleLogin")) !== "Success") return [];
  const ip = cleanIp(str(getCI(rec, "sourceIPAddress")));
  if (!ip) return [];
  const who = awsPrincipal(getCI(rec, "userIdentity"));
  return one(
    personSignIn({
      provider: "aws",
      time: time(str(getCI(rec, "eventTime"))),
      account: who.arn || who.name,
      ip,
      recordId: getCI(rec, "eventID"),
    }),
  );
}
