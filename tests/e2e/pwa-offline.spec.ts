import { test, expect } from '@playwright/test';

// PWA: after one online visit the whole thing must work offline —
// shell, hashed assets, sample audit. No network at all on reload.
test('works offline after first visit', async ({ page, context }) => {
  await page.goto('http://127.0.0.1:5173/');
  await page.evaluate(async () => {
    await navigator.serviceWorker.ready;
    // wait until install precache (shell + assets) actually landed
    for (let i = 0; i < 50; i++) {
      const keys = await caches.keys();
      if (keys.length) {
        const cache = await caches.open(keys[0]!);
        const urls = (await cache.keys()).map((r) => r.url);
        if (urls.some((u) => u.endsWith('.js')) && urls.some((u) => u.endsWith('.css'))) return;
      }
      await new Promise((r) => setTimeout(r, 200));
    }
    throw new Error('precache never completed');
  });

  await context.setOffline(true);
  await page.reload();
  await page.click('#sample');
  await expect(page.locator('#results')).toContainText('META-GPS-001');
  await page.click('#sanitize');
  await expect(page.locator('#results')).toContainText('High-risk cleared: true');
});
