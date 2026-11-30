/**
 * Screenshots for the README, the docs and the site page.
 *
 * Run against the demo dev server:
 *   npx vite demo --port 4173 --strictPort &
 *   node scripts/screenshots.mjs
 *
 * The script drives the real UI: it clicks "Run the protocol" and waits for the
 * page to finish, so every image is a real state of the protocol, not a mockup.
 */

import { mkdir } from "node:fs/promises";
import { chromium } from "playwright";

const BASE = process.env.DEMO_URL ?? "http://localhost:4173/";
const OUT = "demo/shots";

const panels = ["login", "chains", "relay", "share", "server"];

await mkdir(OUT, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({
  viewport: { width: 1440, height: 900 },
  deviceScaleFactor: 2,
  colorScheme: "light",
});

await page.goto(BASE, { waitUntil: "networkidle" });
await page.screenshot({ path: `${OUT}/00-idle.png` });

await page.click("#run");
await page.waitForSelector('body[data-ready="1"]', { timeout: 120_000 });
await page.waitForTimeout(600);

await page.screenshot({ path: `${OUT}/01-hero.png` });
await page.screenshot({ path: `${OUT}/02-full.png`, fullPage: true });

for (const panel of panels) {
  const element = page.locator(`[data-panel="${panel}"]`);
  await element.scrollIntoViewIfNeeded();
  await page.waitForTimeout(120);
  await element.screenshot({ path: `${OUT}/panel-${panel}.png` });
}

// Dark variant of the hero, for the video and social cards.
await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
await page.waitForTimeout(300);
await page.evaluate(() => window.scrollTo({ top: 0 }));
await page.waitForTimeout(200);
await page.screenshot({ path: `${OUT}/10-hero-dark.png` });
await page.screenshot({ path: `${OUT}/11-full-dark.png`, fullPage: true });

// Mobile.
const mobile = await browser.newPage({
  viewport: { width: 420, height: 900 },
  deviceScaleFactor: 2,
});
await mobile.goto(BASE, { waitUntil: "networkidle" });
await mobile.click("#run");
await mobile.waitForSelector('body[data-ready="1"]', { timeout: 120_000 });
await mobile.waitForTimeout(400);
await mobile.screenshot({ path: `${OUT}/20-mobile.png`, fullPage: true });

await browser.close();
console.log(`screenshots written to ${OUT}`);
