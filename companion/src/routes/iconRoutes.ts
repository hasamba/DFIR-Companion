/**
 * The logo + favicons from public/ (the dashboard <head> links these). Whitelisted filenames only;
 * browsers that auto-request /favicon.ico get the crisp 32px PNG. Registered by startServer through
 * AppOptions.registerServerRoutes, so it lands before the JSON 404 fallback (#3781).
 */
import type { Express } from "express";
import { readPublicAsset } from "../serverAssets.js";

const ICON_FILES: Readonly<Record<string, string>> = {
  "/dfir-companion-logo.jpg": "image/jpeg",
  "/favicon-16.png": "image/png",
  "/favicon-32.png": "image/png",
  "/apple-touch-icon.png": "image/png",
  "/favicon.ico": "image/png", // alias → favicon-32.png
};

export function registerIconRoutes(app: Express): void {
  for (const [route, type] of Object.entries(ICON_FILES)) {
    app.get(route, async (_req, res) => {
      const file = route === "/favicon.ico" ? "/favicon-32.png" : route;
      try {
        const buf = await readPublicAsset(file);
        res.type(type).set("Cache-Control", "public, max-age=86400").send(buf);
      } catch {
        res.status(404).end();
      }
    });
  }
}
