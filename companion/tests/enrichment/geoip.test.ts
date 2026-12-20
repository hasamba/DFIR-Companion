import { describe, it, expect } from "vitest";
import { GeoIpProvider } from "../../src/enrichment/geoip.js";

function mockFetch(body: unknown) {
  return async () =>
    new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

describe("GeoIpProvider coordinates (#133)", () => {
  it("parses ipinfo loc 'lat,lon' and country/city", async () => {
    const p = new GeoIpProvider({
      fetchFn: mockFetch({
        city: "Mountain View",
        region: "California",
        country: "US",
        loc: "37.3860,-122.0838",
        org: "AS15169 Google LLC",
      }),
    });
    const r = await p.lookup("ip", "8.8.8.8");
    expect(r).not.toBeNull();
    expect(r!.lat).toBeCloseTo(37.386, 2);
    expect(r!.lon).toBeCloseTo(-122.0838, 3);
    expect(r!.city).toBe("Mountain View");
    expect(r!.country).toBe("US");
  });

  it("parses ip-api numeric lat/lon", async () => {
    const p = new GeoIpProvider({
      fetchFn: mockFetch({
        status: "success",
        country: "Germany",
        countryCode: "DE",
        city: "Berlin",
        lat: 52.52,
        lon: 13.405,
        as: "AS3320 Deutsche Telekom AG",
      }),
    });
    const r = await p.lookup("ip", "1.2.3.4");
    expect(r!.lat).toBeCloseTo(52.52, 2);
    expect(r!.lon).toBeCloseTo(13.405, 3);
    expect(r!.country).toBe("Germany");
    expect(r!.city).toBe("Berlin");
  });

  it("parses ipwho.is latitude/longitude", async () => {
    const p = new GeoIpProvider({
      fetchFn: mockFetch({
        success: true,
        country: "Japan",
        country_code: "JP",
        city: "Tokyo",
        latitude: 35.6895,
        longitude: 139.6917,
        connection: { asn: 2497, org: "IIJ" },
      }),
    });
    const r = await p.lookup("ip", "5.6.7.8");
    expect(r!.lat).toBeCloseTo(35.6895, 3);
    expect(r!.lon).toBeCloseTo(139.6917, 3);
  });

  it("rejects out-of-range / null-island coordinates", async () => {
    const p = new GeoIpProvider({ fetchFn: mockFetch({ country: "US", loc: "0,0" }) });
    const r = await p.lookup("ip", "9.9.9.9");
    expect(r!.lat).toBeUndefined();
    expect(r!.lon).toBeUndefined();
  });

  it("rejects out-of-range coordinates", async () => {
    const p = new GeoIpProvider({ fetchFn: mockFetch({ country: "US", loc: "200,1" }) });
    const r = await p.lookup("ip", "9.9.9.9");
    expect(r!.lat).toBeUndefined();
    expect(r!.lon).toBeUndefined();
  });

  it("rejects a partial loc string (no bogus lon=0)", async () => {
    const p = new GeoIpProvider({ fetchFn: mockFetch({ country: "US", loc: "37.4," }) });
    const r = await p.lookup("ip", "9.9.9.9");
    expect(r!.lat).toBeUndefined();
    expect(r!.lon).toBeUndefined();
  });
});

describe("GeoIpProvider IP2Location.io support", () => {
  it("parses IP2Location.io response fields, numeric string ASN, and org", async () => {
    const p = new GeoIpProvider({
      baseUrl: "https://api.ip2location.io",
      fetchFn: mockFetch({
        ip: "8.8.8.8",
        country_code: "US",
        country_name: "United States of America",
        region_name: "California",
        city_name: "Mountain View",
        latitude: 37.38605,
        longitude: -122.08385,
        zip_code: "94043",
        time_zone: "-08:00",
        asn: "15169",
        as: "Google LLC",
        is_proxy: false,
      }),
    });
    const r = await p.lookup("ip", "8.8.8.8");
    expect(r).not.toBeNull();
    expect(r!.country).toBe("United States of America");
    expect(r!.city).toBe("Mountain View");
    expect(r!.lat).toBeCloseTo(37.38605, 4);
    expect(r!.lon).toBeCloseTo(-122.08385, 4);
    expect(r!.tags).toEqual(["US", "Mountain View", "AS15169", "Google LLC"]);
    expect(r!.score).toBe("United States of America (US) · AS15169 Google LLC");
  });

  it("tags proxy when is_proxy is true and ignores '-' placeholders", async () => {
    const p = new GeoIpProvider({
      baseUrl: "https://api.ip2location.io",
      fetchFn: mockFetch({
        country_code: "DE",
        country_name: "Germany",
        region_name: "-",
        city_name: "-",
        asn: "-",
        as: "-",
        is_proxy: true,
      }),
    });
    const r = await p.lookup("ip", "203.0.113.10");
    expect(r).not.toBeNull();
    expect(r!.country).toBe("Germany");
    expect(r!.city).toBeUndefined();
    expect(r!.tags).toEqual(["DE", "proxy"]);
  });

  it("builds api.ip2location.io URL with ip and optional key query params", async () => {
    const seen: string[] = [];
    const fetchFn = async (input: string | URL | Request) => {
      seen.push(typeof input === "string" ? input : input.toString());
      return new Response(JSON.stringify({ country_code: "US", country_name: "United States of America" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };
    const keyless = new GeoIpProvider({ baseUrl: "https://api.ip2location.io", fetchFn });
    await keyless.lookup("ip", "8.8.8.8");
    const keyed = new GeoIpProvider({
      baseUrl: "https://api.ip2location.io",
      apiKey: "test-key",
      fetchFn,
    });
    await keyed.lookup("ip", "8.8.8.8");
    expect(seen).toEqual([
      "https://api.ip2location.io/?ip=8.8.8.8",
      "https://api.ip2location.io/?ip=8.8.8.8&key=test-key",
    ]);
  });

  it("returns null on IP2Location.io error payload", async () => {
    const p = new GeoIpProvider({
      baseUrl: "https://api.ip2location.io",
      fetchFn: mockFetch({ error: { error_code: 10000, error_message: "Invalid API key." } }),
    });
    expect(await p.lookup("ip", "8.8.8.8")).toBeNull();
  });
});
