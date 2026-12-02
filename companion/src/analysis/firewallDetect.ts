import { looksLikeFortigate } from "./fortigateImport.js";
import { looksLikePanos } from "./panosImport.js";

// FortiGate key=value and PAN-OS syslog CSV / CSV export (#3237). Asked after Cisco ASA (whose
// `%ASA-` lines carry neither signature) and before every generic fallback — plain syslog, YARA,
// the CSV sniff and the AI log triage — which would otherwise take these files. Each signature is
// the vendor's own fields: FortiOS's 10-digit `logid=` with `type=` and `devname=`/`devid=`, and
// PAN-OS's `FUTURE_USE,receive time,serial,TYPE,` record prefix or its export header row.
export function firewallKind(text: string): "fortigate" | "panos" | null {
  if (looksLikeFortigate(text)) return "fortigate";
  if (looksLikePanos(text)) return "panos";
  return null;
}
