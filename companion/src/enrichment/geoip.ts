import {
  RateLimitError,
  parseRetryAfterMs,
  type EnrichmentProvider,
  type EnrichmentResult,
  type FetchFn,
  type IocKind,
} from "./provider.js";
import { readBoundedJson, RESPONSE_SIZE_LIMITS } from "../providers/boundedResponse.js";

// Geo-IP lookup for an IP IOC — "what country (and city / ASN / hosting org) did this address
// come from?". Answers the analyst's first question about any external IP. Pure geo/network
// CONTEXT, not a reputation verdict, so the result is always `unknown`; country leads the
// `score`, with city/ASN/org in `tags`.
//
// Default backend is ipinfo.io — keyless, HTTPS, and (unlike ipwho.is / ipapi.co, which bot-
// block Node's fetch) it answers reliably from a server-side client. The endpoint is a URL
// TEMPLATE (DFIR_GEOIP_URL): a `{ip}` placeholder is substituted, otherwise the IP is appended
// as `/{ip}`. An optional DFIR_GEOIP_KEY is substituted for a `{key}` placeholder, else appended
// as `?token=` (ipinfo's param). The parser is tolerant of the common keyless backends
// (ipinfo.io, ip-api.com, ipwho.is, api.ip2location.io field names) so swapping the URL usually "just works".
// Injectable fetchFn so tests never hit the network.
export interface GeoIpOptions {
  baseUrl?: string; // default https://ipinfo.io/{ip}/json
  apiKey?: string; // optional; substituted for {key} or appended as ?token=
  fetchFn?: FetchFn;
  timeoutMs?: number;
}

// Union of the fields the supported keyless backends use (ipinfo.io + ip-api.com + ipwho.is + ip2location.io).
interface GeoResponse {
  success?: boolean; // ipwho.is: false on a reserved/invalid IP (still HTTP 200)
  status?: string; // ip-api.com: "success" | "fail"
  error?: unknown; // ipinfo: { error: {...} } on a bogon/error
  message?: string;
  country?: string; // ipwho.is: name; ip-api: name; ipinfo: 2-letter code
  country_name?: string;
  country_code?: string; // ipwho.is
  countryCode?: string; // ip-api.com
  region?: string; // ipwho.is / ipinfo
  regionName?: string; // ip-api.com
  region_name?: string; // ip2location.io
  city?: string;
  city_name?: string; // ip2location.io
  connection?: { asn?: number; org?: string; isp?: string; domain?: string }; // ipwho.is
  asn?: number | string; // ipwho.is (number) | ip2location.io (numeric string)
  as?: string; // ip-api.com ("AS15169 Google LLC") | ip2location.io ("Google LLC")
  is_proxy?: boolean; // ip2location.io
  org?: string; // ip-api ("Google Public DNS") | ipinfo ("AS15169 Google LLC")
  isp?: string;
  loc?: string; // ipinfo: "lat,lon"
  lat?: number; // ip-api.com
  lon?: number; // ip-api.com
  latitude?: number; // ipwho.is
  longitude?: number; // ipwho.is
}

function firstStr(...vals: Array<string | undefined>): string | undefined {
  for (const v of vals) {
    if (typeof v === "string") {
      const t = v.trim();
      if (t && t !== "-") return t;
    }
  }
  return undefined;
}

function asNum(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

// Coordinates from whichever backend shape is present (ipinfo `loc`, ip-api `lat`/`lon`,
// ipwho.is `latitude`/`longitude`). Returns undefined for missing/out-of-range/null-island.
function parseGeoCoords(json: GeoResponse): { lat: number; lon: number } | undefined {
  let lat: number | undefined;
  let lon: number | undefined;
  if (typeof json.loc === "string" && json.loc.includes(",")) {
    const [sa, sb] = json.loc.split(",", 2).map((s) => s.trim());
    const a = Number(sa);
    const b = Number(sb);
    if (sa !== "" && Number.isFinite(a)) lat = a;
    if (sb !== "" && Number.isFinite(b)) lon = b;
  }
  if (lat === undefined) lat = asNum(json.lat) ?? asNum(json.latitude);
  if (lon === undefined) lon = asNum(json.lon) ?? asNum(json.longitude);
  if (lat === undefined || lon === undefined) return undefined;
  if (lat < -90 || lat > 90 || lon < -180 || lon > 180) return undefined;
  if (lat === 0 && lon === 0) return undefined; // null island = unknown
  return { lat, lon };
}

const DEFAULT_URL = "https://ipinfo.io/{ip}/json";

export class GeoIpProvider implements EnrichmentProvider {
  readonly name = "GeoIP";
  readonly scope = "external" as const;
  private readonly template: string;
  private readonly fetchFn: FetchFn;
  constructor(private readonly opts: GeoIpOptions = {}) {
    this.template = opts.baseUrl?.trim() || DEFAULT_URL;
    this.fetchFn = opts.fetchFn ?? fetch;
  }

  supports(kind: IocKind): boolean {
    return kind === "ip";
  }

  // True when the template's host is api.ip2location.io. Checked on the parsed hostname, so the
  // vendor's domain in another backend's path or query does not count. Placeholders are replaced
  // first so a template like "https://{ip}.example/" still parses.
  private isIp2Location(): boolean {
    try {
      const probe = this.template.replaceAll("{ip}", "ip").replaceAll("{key}", "key");
      return new URL(probe).hostname === "api.ip2location.io";
    } catch {
      return false;
    }
  }

  // Build the request URL from the template + the optional key.
  private buildUrl(value: string): string {
    const ip = encodeURIComponent(value);
    const key = this.opts.apiKey;
    if (this.isIp2Location()) return this.buildIp2LocationUrl(value, ip, key);
    let url = this.template.includes("{ip}")
      ? this.template.replace("{ip}", ip)
      : `${this.template.replace(/\/+$/, "")}/${ip}`;
    if (key) {
      if (url.includes("{key}")) url = url.replace("{key}", encodeURIComponent(key));
      else url += `${url.includes("?") ? "&" : "?"}token=${encodeURIComponent(key)}`;
    }
    return url;
  }

  // IP2Location.io: explicit {ip} / {key} placeholders are substituted; otherwise ip and the
  // optional key are added as query parameters (?ip=, &key=) via URLSearchParams.
  private buildIp2LocationUrl(value: string, ip: string, key: string | undefined): string {
    let raw = this.template;
    const hasIp = raw.includes("{ip}");
    const hasKey = raw.includes("{key}");
    if (hasIp) raw = raw.replace("{ip}", ip);
    if (key && hasKey) raw = raw.replace("{key}", encodeURIComponent(key));
    const url = new URL(raw);
    if (!hasIp) url.searchParams.set("ip", value);
    if (key && !hasKey) url.searchParams.set("key", key);
    return url.toString();
  }

  async lookup(kind: IocKind, value: string): Promise<EnrichmentResult | null> {
    if (kind !== "ip") return null;
    const res = await this.fetchFn(this.buildUrl(value), {
      headers: { Accept: "application/json", "User-Agent": "DFIR-Companion" },
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 20_000),
    });
    if (res.status === 401 || res.status === 403)
      throw new Error("GeoIP auth failed / blocked (set DFIR_GEOIP_URL or DFIR_GEOIP_KEY)");
    if (res.status === 429)
      throw new RateLimitError("GeoIP rate limit", parseRetryAfterMs(res.headers.get("retry-after")));
    if (!res.ok) throw new Error(`GeoIP HTTP ${res.status}`);

    const json = await readBoundedJson<GeoResponse>(res, {
      maxBytes: RESPONSE_SIZE_LIMITS.json,
      context: "GeoIP",
    });
    // Reserved / private / invalid IPs come back as a non-success body (HTTP 200) → miss.
    if (json.success === false || json.status === "fail" || json.error) return null;

    let country = firstStr(json.country_name, json.country);
    let code = firstStr(json.country_code, json.countryCode);
    // ipinfo returns `country` as a 2-letter code with no separate code field.
    if (!code && country && /^[A-Za-z]{2}$/.test(country)) {
      code = country.toUpperCase();
      country = undefined;
    }

    // ASN: a numeric field (ipwho.is), or the leading "AS\d+" of an "AS15169 Google LLC"
    // string (ip-api `as`, ipinfo `org`).
    const asString = firstStr(json.as, json.org);
    let asn: string | undefined;
    if (typeof json.connection?.asn === "number") asn = `AS${json.connection.asn}`;
    else if (typeof json.asn === "number") asn = `AS${json.asn}`;
    else if (typeof json.asn === "string" && /^\d+$/.test(json.asn.trim())) asn = `AS${json.asn.trim()}`;
    else {
      const m = /^(AS\d+)/i.exec(asString ?? "");
      if (m) asn = m[1].toUpperCase();
    }

    // Org name: prefer an explicit org/isp; strip a leading "AS\d+ " prefix (ipinfo bakes it in).
    let org = firstStr(json.connection?.org, json.connection?.isp, json.org, json.isp, json.as);
    if (org) org = org.replace(/^AS\d+\s+/i, "").trim() || undefined;
    // An "as" value that is only an ASN (e.g. "AS15169") is not an org name.
    if (org && /^AS\d+$/i.test(org)) org = undefined;

    const place = firstStr(json.city, json.city_name, json.region, json.regionName, json.region_name);
    if (!country && !code && !asn && !org) return null;

    const tags: string[] = [];
    if (code) tags.push(code);
    if (place) tags.push(place);
    if (asn) tags.push(asn);
    if (org) tags.push(org);
    if (json.is_proxy === true) tags.push("proxy");

    const countryLabel = country ? (code ? `${country} (${code})` : country) : code;
    const scoreParts = [countryLabel, asn && org ? `${asn} ${org}` : (asn ?? org)].filter(Boolean);
    const coords = parseGeoCoords(json);
    const cityName = firstStr(json.city, json.city_name);
    const countryField = country ?? code; // human name if present, else 2-letter code
    return {
      source: this.name,
      verdict: "unknown",
      score: scoreParts.length ? scoreParts.join(" · ") : undefined,
      tags,
      ...(coords ? { lat: coords.lat, lon: coords.lon } : {}),
      ...(countryField ? { country: countryField } : {}),
      ...(cityName ? { city: cityName } : {}),
    };
  }
}
