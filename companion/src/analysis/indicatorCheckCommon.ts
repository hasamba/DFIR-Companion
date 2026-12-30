// Why a found value is "common" (#4385): a private address, a public DNS server or a very frequent
// value must not hide the useful hits. A common value is tagged and listed last, never hidden.

import type { IndicatorValue } from "./indicatorList.js";
import { isInternalTarget } from "./iocValue.js";
import { vendorForIp } from "./ipHygiene.js";
import { matchIocToWhitelist, type IocWhitelistRule } from "./iocWhitelist.js";
import { addressForms } from "./indicatorAddresses.js";

/** Frequent means more than this many rows, and more than FREQUENT_SHARE of the rows searched. */
export const FREQUENT_ROWS = 1_000;
export const FREQUENT_SHARE = 0.01;

export const PUBLIC_DNS_SERVERS = [
  "8.8.8.8",
  "8.8.4.4",
  "1.1.1.1",
  "1.0.0.1",
  "9.9.9.9",
  "149.112.112.112",
  "208.67.222.222",
  "208.67.220.220",
  "4.2.2.1",
  "4.2.2.2",
  "94.140.14.14",
  "2001:4860:4860::8888",
  "2001:4860:4860::8844",
  "2606:4700:4700::1111",
  "2606:4700:4700::1001",
  "2620:fe::fe",
];
const keyOf = (address: string): string => {
  const form = addressForms(address.toLowerCase())[0];
  return form ? `${form.family}:${form.value}` : "";
};
const DNS_KEYS: ReadonlySet<string> = new Set(PUBLIC_DNS_SERVERS.map(keyOf));

function addressReasons(value: IndicatorValue): string[] {
  const address = value.value.split("/")[0];
  const out: string[] = [];
  if (isInternalTarget(value.type === "url" ? value.value : address, value.type))
    out.push("private or internal address");
  if (value.type !== "ip") return out;
  if (DNS_KEYS.has(keyOf(address))) out.push("public DNS server");
  const vendor = vendorForIp(address);
  if (vendor) out.push(`${vendor.vendor} address range`);
  return out;
}

export function commonReasons(
  value: IndicatorValue,
  rows: number,
  rowsSearched: number,
  whitelist: readonly IocWhitelistRule[],
): string[] {
  const out = addressReasons(value);
  const type = value.type === "range" ? "ip" : value.type;
  if (matchIocToWhitelist({ type, value: value.value }, whitelist)) out.push("on the IOC whitelist");
  if (rows > Math.max(FREQUENT_ROWS, rowsSearched * FREQUENT_SHARE)) out.push("very frequent");
  return out;
}
