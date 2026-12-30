import { test as base, expect as baseExpect } from '@playwright/test';

// cfw API key used by the backend (default admin key from cmd/cfwd MemoryStore)
const API_KEY = 'admin';

// Extend base test with an authenticated page that sets the X-API-Key header
// on all API requests made by the page.
export const test = base.extend<{ authenticatedPage: import('@playwright/test').Page }>({
  authenticatedPage: async ({ page }, use) => {
    await page.route('**/api/v1/*', (route) => {
      const headers = {
        ...route.request().headers(),
        'X-API-Key': API_KEY,
      };
      return route.continue({ headers });
    });

    await page.goto('/');
    await expect(page).toHaveTitle(/cfw/);
    await use(page);
  },
});

export const expect = baseExpect;
