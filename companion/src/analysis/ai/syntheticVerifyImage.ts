/**
 * The built-in test image `npm run verify:ai` sends to check the vision model connection (#3114).
 * Generated in memory from fixed synthetic text, so a connection check never reads or sends a
 * case screenshot. Every value below is made up: a reserved test host name, an RFC 5737
 * documentation IP and a reserved example domain.
 */
import sharp from "sharp";

const WIDTH = 640;
const HEIGHT = 200;

const LINES: readonly string[] = [
  "SYNTHETIC TEST IMAGE - NOT EVIDENCE",
  "2000-01-01 00:00:00Z  host TEST-HOST-01",
  "process: powershell.exe -NoProfile -Command Get-Date",
  "network: 192.0.2.10 -> update.example.com:443",
];

function svg(): string {
  const text = LINES.map(
    (line, i) =>
      `<text x="16" y="${40 + i * 40}" font-family="monospace" font-size="18" fill="#000">${line}</text>`,
  ).join("");
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${WIDTH}" height="${HEIGHT}">` +
    `<rect width="100%" height="100%" fill="#fff"/>${text}</svg>`
  );
}

export interface SyntheticImage {
  base64: string;
  mimeType: "image/png";
}

export async function syntheticVerifyImage(): Promise<SyntheticImage> {
  const png = await sharp(Buffer.from(svg())).png().toBuffer();
  return { base64: png.toString("base64"), mimeType: "image/png" };
}
