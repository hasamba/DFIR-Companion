// Curated product fingerprints for KEV entry-point candidates (#3598).
//
// The CISA KEV feed has no behaviour data, so an exploitation-shaped event (a web-server worker
// spawning a shell, a webshell written into a web root) reaches KEV only through the PRODUCT behind
// it. This table says how a product shows itself on such an event, and how it is spelled in KEV.
//
// Evidence is read only from what describes the SERVER, never from what the attacker typed:
//   • parentExecutable — the web-server worker's own image path (structured, Sysmon ParentImage);
//   • parentCommandLine — the worker's own command line (an IIS app pool name lives here);
//   • writtenPath — the file a webshell-write event created (only on T1505.003 rows).
// A child command line, and the image path of a renamed shell, are never evidence.
//
// Each entry needs a real on-disk fingerprint that the companion's exploitation rules can reach, and
// positive + negative examples in tests/analysis/kevEntryCandidates.test.ts. A bare w3wp.exe,
// tomcat9.exe or java.exe is NOT a product: with no product path behind it, nothing is listed.
//
// KEPT DEPENDENCY-FREE: the weekly KEV coverage check (#3606) loads this file under plain
// `node --experimental-strip-types` to learn which KEV products are covered, through the same
// kevFingerprintMatches the panel uses. Server products that are not covered yet are listed in
// companion/data/kev-product-coverage.json.

export type FingerprintField = "parentExecutable" | "parentCommandLine" | "writtenPath";

export interface KevProductFingerprint {
  id: string;
  /** How the analyst reads it: "Microsoft Exchange Server". */
  label: string;
  /** KEV `vendorProject`, compared case-insensitively. */
  kevVendor: string;
  /** Matches KEV `product` spellings for this product. */
  kevProduct: RegExp;
  /** Any one match on its field is product evidence. */
  evidence: readonly { field: FingerprintField; pattern: RegExp }[];
}

export const KEV_PRODUCT_FINGERPRINTS: readonly KevProductFingerprint[] = [
  {
    id: "ms-exchange",
    label: "Microsoft Exchange Server",
    kevVendor: "Microsoft",
    kevProduct: /^exchange(?: server)?$/i, // CISA files one (CVE-2021-42321) as plain "Exchange"
    evidence: [
      // IIS worker started for an Exchange app pool: w3wp.exe -ap "MSExchangeOWAAppPool" …
      { field: "parentCommandLine", pattern: /(?:^|\s)-ap\s+"?MSExchange\w*AppPool\b/i },
      { field: "parentExecutable", pattern: /[\\/]Exchange Server[\\/]V1[45][\\/]/i },
      // ProxyLogon/ProxyShell drops: OWA/ECP folders of the Exchange front end.
      {
        field: "writtenPath",
        pattern: /[\\/](?:FrontEnd[\\/]HttpProxy[\\/](?:owa|ecp)|ClientAccess[\\/](?:ecp|owa))[\\/]/i,
      },
    ],
  },
  {
    id: "atlassian-confluence",
    label: "Atlassian Confluence",
    kevVendor: "Atlassian",
    kevProduct: /confluence/i,
    evidence: [{ field: "parentExecutable", pattern: /[\\/]Atlassian[\\/]Confluence[\\/]/i }],
  },
  {
    id: "progress-moveit-transfer",
    label: "Progress MOVEit Transfer",
    kevVendor: "Progress",
    kevProduct: /^moveit transfer$/i,
    evidence: [{ field: "writtenPath", pattern: /[\\/]MOVEitTransfer[\\/]/i }],
  },
  {
    // #3603: a page created in LAYOUTS (ToolShell's spinstall0.aspx), in both path spellings. The
    // tagger grades only the suspicious shapes of that write with T1505.003. The IIS app-pool name is
    // NOT used: SharePoint pools are named by the admin, so a prefix would match unrelated pools.
    id: "ms-sharepoint",
    label: "Microsoft SharePoint Server",
    kevVendor: "Microsoft",
    kevProduct: /^sharepoint(?: server)?$/i,
    evidence: [
      {
        field: "writtenPath",
        // Anchored at the install root, like the tagger rules: a copied tree is not a live server.
        pattern:
          /^(?:[a-z]:|\.)?[\\/](?:Program Files|PROGRA~\d)[\\/](?:Common Files|COMMON~\d)[\\/](?:Microsoft Shared|MICROS~\d)[\\/](?:Web Server Extensions|WEBSER~\d)[\\/]1[56][\\/]TEMPLATE[\\/]LAYOUTS[\\/]/i,
      },
    ],
  },
];

/** True when a KEV entry's vendor + product is this fingerprint's product (the panel and #3606 share it). */
export function kevFingerprintMatches(
  fp: KevProductFingerprint,
  vendorProject: string,
  product: string,
): boolean {
  return (
    vendorProject.trim().toLowerCase() === fp.kevVendor.toLowerCase() && fp.kevProduct.test(product.trim())
  );
}
