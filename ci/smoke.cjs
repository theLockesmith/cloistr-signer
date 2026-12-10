'use strict';
// Loads the signer's built page in Chromium and fails if it does not start.
// Run by the smoke-test job (.gitlab-ci.yml), which extends the shared
// .smoke-test template; the template's before_script provides playwright and
// waits for the server.
//
// It replaces the template's own browser script for two reasons, both measured
// against the signer image on 2026-12-10:
//   - The template passes a silently blank page: it accepts any <body> over 50
//     characters, and ours holds a comment and the /config.js tag.
//   - The template fails a healthy page: signed out, the UI asks
//     /api/v1/users/me who is signed in, and the browser logs that 401 as a
//     console error. Only that URL with that status is allowed here.
const { chromium } = require('playwright');

const url = process.env.SMOKE_URL;
const timeout = Number(process.env.SMOKE_TIMEOUT || 30000);
const HEADING = 'Welcome to Cloistr Signer'; // the signed-out home page

function isSignedOutCheck(msg) {
  return msg.location().url === new URL('/api/v1/users/me', url).href
    && msg.text().includes('status of 401');
}

async function main() {
  const failures = [];
  // Production is HTTPS; treat the job's plain-HTTP origin as secure too, so
  // secure-context browser APIs (crypto.subtle, randomUUID) exist as they do there.
  const browser = await chromium.launch({
    args: ['--no-sandbox', `--unsafely-treat-insecure-origin-as-secure=${new URL(url).origin}`],
  });
  try {
    const page = await browser.newPage();
    page.on('pageerror', (err) => failures.push(`uncaught error: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() === 'error' && !isSignedOutCheck(msg)) {
        failures.push(`console error: ${msg.text()} (${msg.location().url})`);
      }
    });
    await page.goto(url, { waitUntil: 'load', timeout });
    try {
      await page.locator('#root').getByRole('heading', { name: HEADING }).waitFor({ timeout });
    } catch {
      const text = await page.evaluate(() => document.querySelector('#root')?.innerText ?? '(no #root)');
      failures.push(`heading "${HEADING}" never appeared; #root text: ${JSON.stringify(text.slice(0, 500))}`);
    }
    await page.waitForTimeout(3000); // errors thrown after the first render
  } finally {
    await browser.close();
  }
  if (failures.length > 0) {
    failures.forEach((f) => console.error(`[smoke] FAIL: ${f}`));
    process.exit(1);
  }
  console.log('[smoke] PASS: home page rendered, no console or page errors');
}

main().catch((err) => {
  console.error(`[smoke] FAIL: ${err.message}`);
  process.exit(1);
});
