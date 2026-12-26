// Fake secrets for the printed-secret tests (#4162), built at run time so that no secret-shaped value
// stands in the repo. Only the first bytes are real; the rest is counted filler.

const b64 = (bytes: readonly number[]): string => Buffer.from(bytes).toString("base64");
const filler = (n: number, seed: number): number[] =>
  Array.from({ length: n }, (_, i) => (i * 37 + seed * 101 + (i >> 3)) & 0xff);
const DASHES = "-".repeat(5);
const url = (s: string): string => Buffer.from(s, "utf8").toString("base64url");

/** A three-part signed token. */
export const fakeToken = (n = 1): string =>
  [
    url('{"alg":"RS256","typ":"JWT"}'),
    url(`{"aud":"https://api.example.com","n":${n}}`),
    url(`fake-signature-${n}-`.repeat(3)),
  ].join(".");

/** An Entra application secret: 3 characters, a digit, `Q~`, then `tail` more. */
export const fakeAppSecret = (n = 1, tail = 34): string =>
  ["aB", "c", "8", "Q", "~", `Fake${n}_Value-ForTests.Only~`.repeat(3).slice(0, tail - 1), "z"].join("");

/** A PFX as .NET and OpenSSL write it: SEQUENCE (definite length), version 3. */
export const fakePfxDer = (n = 1): string =>
  b64([0x30, 0x82, 0x09, 0x40 + n, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0x00, ...filler(300, n)]);
/** A PFX as Azure and Windows write it: indefinite length. */
export const fakePfxBer = (n = 1): string =>
  b64([0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, ...filler(300, n)]);

/** A Kerberos ticket file (KRB-CRED) in base64. */
export const fakeTicket = (n = 1): string => {
  const head = [0x76, 0x82, 0x05, 0x10 + n, 0x30, 0x82, 0x05, 0x0c + n];
  return b64([...head, 0xa0, 0x03, 0x02, 0x01, 0x05, 0xa1, 0x03, 0x02, 0x01, 0x16, ...filler(300, n)]);
};

/** PEM text of any kind, in base64: `RSA PRIVATE KEY`, `CERTIFICATE`, … */
export const fakePemBase64 = (what: string, n = 1): string =>
  Buffer.from(
    `${DASHES}BEGIN ${what}${DASHES}\n${b64(filler(200, n))}\n${DASHES}END ${what}${DASHES}\n`,
  ).toString("base64");

/** A DER certificate: SEQUENCE, SEQUENCE, version [0]. */
export const fakeCertDer = (): string =>
  b64([0x30, 0x82, 0x03, 0x40, 0x30, 0x82, 0x02, 0x28, 0xa0, 0x03, 0x02, 0x01, 0x02, ...filler(300, 5)]);

export const ordinaryBase64 = (): string => b64(filler(400, 9));

/** `text` cut into lines of `width`, as `Format-Custom` or `certutil` prints it. */
export const wrap = (text: string, width: number): string[] =>
  text.match(new RegExp(`.{1,${width}}`, "g")) ?? [];
