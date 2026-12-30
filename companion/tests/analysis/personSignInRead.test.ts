// #4386 — what each source's record states as a successful person sign-in.
import { describe, it, expect } from "vitest";
import {
  awsPersonSignIns,
  gwsPersonSignIns,
  m365PersonSignIns,
  mdePersonSignIns,
  oktaPersonSignIns,
} from "../../src/analysis/personSignInRead.js";
import { personSignIn, personSignInId } from "../../src/analysis/personSignInRow.js";

const entra = (over: Record<string, unknown> = {}) => ({
  id: "r1",
  createdDateTime: "2026-12-06T10:00:00Z",
  userPrincipalName: "alice@acme.example",
  appDisplayName: "Office 365 Exchange Online",
  ipAddress: "203.0.113.20",
  status: { errorCode: 0 },
  autonomousSystemNumber: 64497,
  location: {
    city: "Berlin",
    countryOrRegion: "DE",
    geoCoordinates: { latitude: 52.52, longitude: 13.4 },
  },
  ...over,
});

describe("person sign-in readers (#4386)", () => {
  it("reads an Entra success with its country, network and coordinates", () => {
    expect(m365PersonSignIns(entra())).toEqual([
      {
        timestamp: "2026-12-06T10:00:00.000Z",
        provider: "entra",
        account: "alice@acme.example",
        ip: "203.0.113.20",
        country: "DE",
        city: "Berlin",
        lat: 52.52,
        lon: 13.4,
        asn: "AS64497",
        app: "Office 365 Exchange Online",
        recordId: "r1",
      },
    ]);
  });

  it("drops a failure, an MFA interrupt and a service principal", () => {
    expect(m365PersonSignIns(entra({ status: { errorCode: 50126 } }))).toEqual([]);
    expect(m365PersonSignIns(entra({ status: { errorCode: 50074 } }))).toEqual([]);
    expect(m365PersonSignIns(entra({ signInEventTypes: ["servicePrincipal"] }))).toEqual([]);
  });

  it("marks a non-interactive sign-in and accepts a bare location string", () => {
    const [row] = m365PersonSignIns(entra({ isInteractive: false, location: "Berlin, BE, DE" }));
    expect([row.interactive, row.country, row.lat]).toEqual([false, "DE", undefined]);
  });

  it("drops (0,0) and out-of-range coordinates and control characters", () => {
    const [zero] = m365PersonSignIns(
      entra({ location: { city: "A\u202eB", geoCoordinates: { latitude: 0, longitude: 0 } } }),
    );
    expect([zero.lat, zero.city]).toEqual([undefined, "A B"]);
    const [far] = m365PersonSignIns(entra({ location: { geoCoordinates: { latitude: 99, longitude: 1 } } }));
    expect(far.lat).toBeUndefined();
  });

  it("reads a Unified Audit Log logon with no place, and not a failed one", () => {
    const ual = {
      Id: "u1",
      Operation: "UserLoggedIn",
      CreationTime: "2026-12-06T10:00:00",
      UserId: "alice@acme.example",
      ClientIP: "192.0.2.10",
      ResultStatus: "Success",
      Workload: "AzureActiveDirectory",
    };
    expect(m365PersonSignIns(ual)).toEqual([
      {
        timestamp: "2026-12-06T10:00:00.000Z",
        provider: "m365-ual",
        account: "alice@acme.example",
        ip: "192.0.2.10",
        recordId: "u1",
      },
    ]);
    expect(m365PersonSignIns({ ...ual, Operation: "UserLoginFailed" })).toEqual([]);
  });

  it("reads Defender hunting coordinates from the raw row", () => {
    const [row] = mdePersonSignIns({
      Timestamp: "2026-12-06T10:00:00Z",
      AccountUpn: "alice@acme.example",
      IPAddress: "203.0.113.20",
      ErrorCode: 0,
      Country: "DE",
      Latitude: "52.52",
      Longitude: "13.4",
      ReportId: "m1",
    });
    expect([row.provider, row.country, row.lat, row.lon]).toEqual(["mde", "DE", 52.52, 13.4]);
  });

  it("reads an Okta session start and nothing else from Okta", () => {
    const okta = {
      uuid: "o1",
      published: "2026-12-06T10:00:00Z",
      eventType: "user.session.start",
      outcome: { result: "SUCCESS" },
      actor: { type: "User", alternateId: "alice@acme.example" },
      client: {
        ipAddress: "192.0.2.9",
        geographicalContext: { country: "Germany", geolocation: { lat: 52.5, lon: 13.4 } },
      },
      securityContext: { asNumber: 64497, asOrg: "Example Net" },
    };
    const [row] = oktaPersonSignIns(okta);
    expect([row.account, row.country, row.asn, row.asOrg, row.lat]).toEqual([
      "alice@acme.example",
      "Germany",
      "AS64497",
      "Example Net",
      52.5,
    ]);
    expect(oktaPersonSignIns({ ...okta, outcome: { result: "FAILURE" } })).toEqual([]);
    expect(oktaPersonSignIns({ ...okta, eventType: "user.authentication.sso" })).toEqual([]);
  });

  it("reads a Google Workspace login_success of a user", () => {
    const gws = {
      id: { time: "2026-12-06T10:00:00Z", applicationName: "login", uniqueQualifier: "g1" },
      actor: { email: "alice@acme.example" },
      ipAddress: "192.0.2.10",
      networkInfo: { regionCode: "DE", ipAsn: [64497] },
      events: [{ type: "login", name: "login_success" }],
    };
    const [row] = gwsPersonSignIns(gws);
    expect([row.provider, row.country, row.asn]).toEqual(["gws", "DE", "AS64497"]);
    expect(gwsPersonSignIns({ ...gws, events: [{ name: "login_failure" }] })).toEqual([]);
  });

  it("reads a successful console sign-in from a real address only", () => {
    const aws = {
      eventID: "a1",
      eventTime: "2026-12-06T10:00:00Z",
      eventName: "ConsoleLogin",
      sourceIPAddress: "192.0.2.11",
      userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/alice" },
      responseElements: { ConsoleLogin: "Success" },
    };
    expect(awsPersonSignIns(aws)[0].account).toBe("arn:aws:iam::111122223333:user/alice");
    expect(awsPersonSignIns({ ...aws, responseElements: { ConsoleLogin: "Failure" } })).toEqual([]);
    expect(awsPersonSignIns({ ...aws, sourceIPAddress: "signin.amazonaws.com" })).toEqual([]);
  });

  it("bounds strings, and identifies a row by its record so a re-import adds nothing", () => {
    const base = { provider: "okta" as const, time: "2026-12-06T10:00:00Z", account: "a".repeat(400) };
    const row = personSignIn({ ...base, city: "c".repeat(200) })!;
    expect([row.account.length, row.city!.length]).toEqual([254, 80]);
    expect(personSignIn({ ...base, account: "" })).toBeUndefined();
    expect(personSignIn({ ...base, time: "not a time" })).toBeUndefined();
    expect(personSignInId({ ...row, recordId: "r" })).toBe(
      personSignInId({ ...row, recordId: "r", ip: "x" }),
    );
    expect(personSignInId(row)).not.toBe(personSignInId({ ...row, ip: "192.0.2.1" }));
  });
});
