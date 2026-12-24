// Full catalogue of every known enrichment provider — shown in the picker regardless of whether
// the key is configured, so analysts can see what's available and what env var to add.
export const ALL_KNOWN_PROVIDERS: Array<{ name: string; scope: "local" | "external"; keyHint: string }> = [
  { name: "VirusTotal", scope: "external", keyHint: "DFIR_VT_KEY" },
  { name: "Hunting.ch", scope: "external", keyHint: "DFIR_HUNTINGCH_KEY" },
  { name: "AbuseIPDB", scope: "external", keyHint: "DFIR_ABUSEIPDB_KEY" },
  { name: "CrowdStrike", scope: "external", keyHint: "DFIR_CROWDSTRIKE_CLIENT_ID + _SECRET" },
  { name: "RockyRaccoon", scope: "external", keyHint: "DFIR_ROCKYRACCOON_KEY" },
  { name: "Shodan", scope: "external", keyHint: "DFIR_SHODAN_KEY" },
  { name: "Hashlookup", scope: "external", keyHint: "" },
  { name: "NetAPI", scope: "external", keyHint: "" },
  { name: "VPNDetection", scope: "external", keyHint: "DFIR_VPNDETECTION_KEY" },
  { name: "Reverse DNS", scope: "external", keyHint: "" },
  { name: "WHOIS", scope: "external", keyHint: "" },
  { name: "GeoIP", scope: "external", keyHint: "" },
  { name: "MISP", scope: "local", keyHint: "DFIR_MISP_URL + DFIR_MISP_KEY" },
  { name: "YETI", scope: "local", keyHint: "DFIR_YETI_URL + DFIR_YETI_KEY" },
  { name: "OpenCTI", scope: "local", keyHint: "DFIR_OPENCTI_URL + DFIR_OPENCTI_KEY" },
];
