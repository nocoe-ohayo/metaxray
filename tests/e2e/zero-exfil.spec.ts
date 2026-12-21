import { test, expect } from '@playwright/test';

// Invariant I1: zero outbound requests across load -> sample -> sanitize -> export.
test('zero exfiltration', async ({ page }) => {
  const outbound: string[] = [];
  const isLocal = (u: string): boolean =>
    u.startsWith('http://127.0.0.1') || u.startsWith('blob:') || u.startsWith('data:');
  page.on('request', (r) => {
    if (!isLocal(r.url())) outbound.push(r.url());
  });
  page.on('websocket', (ws) => {
    if (!isLocal(ws.url())) outbound.push(ws.url());
  });
  const cspViolations: string[] = [];
  page.on('console', (msg) => {
    if (msg.text().includes('Content Security Policy')) cspViolations.push(msg.text());
  });

  await page.goto('http://127.0.0.1:5173/');
  // The strict CSP must actually be present in the served document.
  const csp = await page.getAttribute('meta[http-equiv="Content-Security-Policy"]', 'content');
  expect(csp).toContain("connect-src 'none'");

  await page.click('#sample');
  await expect(page.locator('#results')).toContainText('META-GPS-001');
  await page.click('#sanitize');
  await expect(page.locator('#results')).toContainText('High-risk cleared: true');
  expect(outbound).toEqual([]);
  expect(cspViolations).toEqual([]);
});
