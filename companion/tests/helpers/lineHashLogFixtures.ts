// Synthetic records for the #3361 part C ledger tests (Snort, combined access log, sysdig/Falco, SRUM).
// Documentation addresses (RFC 5737), example.test names and made-up SIDs only.

const pad = (n: number) => String(n).padStart(2, "0");

/** One Snort fast alert, 198.51.100.7 -> 192.0.2.10:22, `second` seconds into 12:26. */
export function snortLine(second: number): string {
  return (
    `03/01-12:26:${pad(second)}.000000 [**] [1:2001219:20] ET SCAN Potential SSH Scan [**] ` +
    `[Classification: Attempted Information Leak] [Priority: 2] {TCP} 198.51.100.7:50000 -> 192.0.2.10:22`
  );
}

export const snortExport = (from: number, to: number): string =>
  Array.from({ length: to - from }, (_, k) => snortLine(from + k)).join("\n");

/** One `GET /login 401` from 198.51.100.7, `second` seconds into 11:00. */
export function accessLine(second: number): string {
  return `198.51.100.7 - - [01/Mar/2026:11:00:${pad(second)} +0000] "GET /login HTTP/1.1" 401 512 "-" "Mozilla/5.0 (X11; Linux x86_64)"`;
}

export const accessExport = (from: number, to: number): string =>
  Array.from({ length: to - from }, (_, k) => accessLine(from + k)).join("\n");

/** One Falco "Terminal shell in container" hit, `second` seconds into 11:00. */
export function falcoRecord(second: number): string {
  return JSON.stringify({
    time: `2026-03-01T11:00:${pad(second)}.123456789Z`,
    rule: "Terminal shell in container",
    priority: "Notice",
    output: "A shell was spawned in a container with an attached terminal (user=root shell=bash)",
    hostname: "node1.example.test",
    output_fields: { "proc.name": "bash", "user.name": "root" },
  });
}

/** One sysdig `execve` syscall event, `second` seconds into 11:00. */
export function sysdigRecord(second: number): string {
  return JSON.stringify({
    "evt.num": 1000 + second,
    "evt.datetime": `2026-03-01 11:00:${pad(second)}.000000000`,
    "evt.type": "execve",
    "evt.dir": "<",
    "proc.name": "curl",
  });
}

export const falcoExport = (from: number, to: number): string =>
  Array.from({ length: to - from }, (_, k) => falcoRecord(from + k)).join("\n");

export const SRUM_HEADER = "Id,Timestamp,AppId,ExeInfo,UserName,Sid,InterfaceLuid,BytesSent,BytesReceived";

/** One hourly SrumECmd NetworkUsages row for curl.exe as alice, `hour` hours after 2026-03-01 00:00 UTC. */
export function srumRow(hour: number, sent: number): string {
  const at = new Date(Date.UTC(2026, 2, 1, hour)).toISOString().slice(0, 19).replace("T", " ");
  return `${hour + 1},${at},1,\\Device\\HarddiskVolume3\\Tools\\curl.exe,alice,S-1-5-21-1000-1000-1000-1001,1,${sent},500`;
}

export const srumExport = (from: number, to: number, sent: number): string =>
  [SRUM_HEADER, ...Array.from({ length: to - from }, (_, k) => srumRow(from + k, sent))].join("\n");
