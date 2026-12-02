// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { test, expect } from '@playwright/test';

// The universal platform bar renders immediately from the bundled menu, before any
// ATT&CK data loads, so these tests do not mock the data layer. They cover the desktop
// hover + two levels of fly-out (bookmarks: category > subsection > leaf), the keyboard
// path, external-leaf attributes, and the mobile three-level accordion.

test.describe('platform bar', () => {
  test.beforeEach(async ({ page }) => {
    // Skip the first-visit onboarding overlay so it cannot intercept hovers.
    await page.addInitScript(() => localStorage.setItem('onboarding-completed', '1'));
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.goto('/#/matrix');
    await expect(page.locator('nav.tsw-bar')).toBeVisible();
  });

  test('a top-level menu opens on hover', async ({ page }) => {
    await page.getByRole('link', { name: 'Bookmarks', exact: true }).hover();
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();
  });

  test('a category flies out, and its subsection flies out again (three levels)', async ({ page }) => {
    await page.getByRole('link', { name: 'Bookmarks', exact: true }).hover();
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();

    // Category index 1 ("Vulnerability Management") nests subsections.
    await page.locator('#tsw-panel-bookmarks .tsw-bar__entry-row').filter({ hasText: 'Vulnerability Management' }).hover();
    const catFly = page.locator('#tsw-flyout-bookmarks-1');
    await expect(catFly).toBeVisible();

    // Its first subsection flies out a further level into the leaves.
    await catFly.locator('.tsw-bar__entry-row').filter({ hasText: 'CVE & Vuln Databases' }).hover();
    const subFly = page.locator('#tsw-flyout-bookmarks-1-0');
    await expect(subFly).toBeVisible();
    await expect(subFly.locator('.tsw-bar__menu-link--ext').first()).toBeVisible();
  });

  test('an external leaf carries target, rel and the new-tab note', async ({ page }) => {
    await page.getByRole('link', { name: 'Bookmarks', exact: true }).hover();
    // Daily Driver (category 0) is a leaves-only category of external links.
    await page.locator('#tsw-panel-bookmarks .tsw-bar__entry-row').filter({ hasText: 'Daily Driver' }).hover();
    const fly = page.locator('#tsw-flyout-bookmarks-0');
    await expect(fly).toBeVisible();
    const ext = fly.locator('.tsw-bar__menu-link--ext').first();
    await expect(ext).toHaveAttribute('target', '_blank');
    await expect(ext).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(ext).toContainText('opens in a new tab on an external site');
    await expect(ext.locator('.tsw-bar__ext')).toHaveAttribute('aria-hidden', 'true');
  });

  test('the caret opens the menu for keyboard; ArrowRight enters a fly-out, Escape walks back', async ({ page }) => {
    await page.getByRole('button', { name: 'Bookmarks menu' }).focus();
    await page.keyboard.press('ArrowDown'); // opens the panel, focuses the first category
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();

    const firstEntry = page.locator('#tsw-panel-bookmarks .tsw-bar__entry-label').first();
    await expect(firstEntry).toBeFocused();

    await page.keyboard.press('ArrowDown'); // move to "Vulnerability Management"
    const opener = page.locator('#tsw-panel-bookmarks .tsw-bar__entry-label').nth(1);
    await expect(opener).toBeFocused();

    await page.keyboard.press('ArrowRight'); // open its fly-out and enter it
    await expect(page.locator('#tsw-flyout-bookmarks-1')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Vulnerability Management submenu' })).toHaveAttribute('aria-expanded', 'true');

    // Escape closes the deepest open level and returns here.
    await page.keyboard.press('Escape');
    await expect(page.locator('#tsw-flyout-bookmarks-1')).toBeHidden();
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();
  });

  test('Escape closes one open level per press from the carets, deepest first, focus following', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    // Open three levels by clicking each caret in place (focus lands on the caret, the way a real
    // click leaves it; a programmatic click avoids the pointer move that would also hover-open).
    const open = async (name: string) => {
      await page.getByRole('button', { name }).evaluate((el: HTMLElement) => { el.focus(); el.click(); });
    };
    await open('Bookmarks menu');
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();
    await open('Vulnerability Management submenu');
    await expect(page.locator('#tsw-flyout-bookmarks-1')).toBeVisible();
    await open('CVE & Vuln Databases submenu');
    await expect(page.locator('#tsw-flyout-bookmarks-1-0')).toBeVisible();
    await expect(page.getByRole('button', { name: 'CVE & Vuln Databases submenu' })).toBeFocused();

    // Escape 1: only the deepest fly-out closes; the category and panel stay; focus stays on its caret.
    await page.keyboard.press('Escape');
    await expect(page.locator('#tsw-flyout-bookmarks-1-0')).toBeHidden();
    await expect(page.locator('#tsw-flyout-bookmarks-1')).toBeVisible();
    await expect(page.getByRole('button', { name: 'CVE & Vuln Databases submenu' })).toBeFocused();

    // Escape 2: the category fly-out closes; the panel stays; focus returns to its caret.
    await page.keyboard.press('Escape');
    await expect(page.locator('#tsw-flyout-bookmarks-1')).toBeHidden();
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Vulnerability Management submenu' })).toBeFocused();

    // Escape 3: the whole menu closes; focus returns to the top caret.
    await page.keyboard.press('Escape');
    await expect(page.locator('#tsw-panel-bookmarks')).toBeHidden();
    await expect(page.getByRole('button', { name: 'Bookmarks menu' })).toBeFocused();
  });

  test('a deep fly-out stays within the viewport at 1000x600 (no overflow above the top)', async ({ page }) => {
    await page.setViewportSize({ width: 1000, height: 600 });
    // Open bookmarks > a category with subsections > its longest subsection by HOVER (the
    // desktop path; a click would race the hover-open and toggle the fly-out shut again). The
    // deepest leaf list is where the Hub overflowed.
    await page.getByRole('link', { name: 'Bookmarks', exact: true }).hover();
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();
    await page.locator('#tsw-panel-bookmarks .tsw-bar__entry-row').filter({ hasText: 'Vulnerability Management' }).hover();
    await expect(page.locator('#tsw-flyout-bookmarks-1')).toBeVisible();
    await page.locator('#tsw-flyout-bookmarks-1 .tsw-bar__entry-row').filter({ hasText: 'CVE & Vuln Databases' }).hover();
    const deep = page.locator('#tsw-flyout-bookmarks-1-0');
    await expect(deep).toBeVisible();
    // After the component measures and places the fly-out it is fully on screen: never above
    // the top edge, never past the right or bottom (or it scrolls inside itself to fit).
    await expect
      .poll(async () => {
        const b = await deep.boundingBox();
        if (!b) return false;
        return b.y >= -1 && b.x >= -1 && b.x + b.width <= 1001 && b.y + b.height <= 601;
      }, { timeout: 5000 })
      .toBe(true);
  });

  test('a third-level fly-out that flips left still paints above the rows it lands on (1000x600)', async ({ page }) => {
    // A flipped leaf fly-out lands back over the category/subsection list; if it paints UNDER
    // those rows its links are not really reachable. A bounding box inside the viewport is not
    // proof — a clipped/covered element still has one — so probe document.elementFromPoint.
    await page.setViewportSize({ width: 1000, height: 600 });
    await page.getByRole('link', { name: 'Bookmarks', exact: true }).hover();
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();
    // Threat Intelligence > CTI Platforms is a third-level fly-out that flips left at this size.
    await page.locator('#tsw-panel-bookmarks .tsw-bar__entry-row').filter({ hasText: 'Threat Intelligence' }).hover();
    await expect(page.locator('#tsw-flyout-bookmarks-3')).toBeVisible();
    await page.locator('#tsw-flyout-bookmarks-3 .tsw-bar__entry-row').filter({ hasText: 'CTI Platforms' }).hover();
    const leaf = page.locator('#tsw-flyout-bookmarks-3-4');
    await expect(leaf).toBeVisible();

    // The first and last link must be the top-most element at their own centre point.
    const reachable = await leaf.evaluate((fly) => {
      const links = Array.from(fly.querySelectorAll(':scope > ul > li > a.tsw-bar__menu-link--ext'));
      const hits = (el: Element) => {
        const r = el.getBoundingClientRect();
        const at = document.elementFromPoint(Math.round(r.left + 12), Math.round(r.top + r.height / 2));
        return !!at && (at === el || el.contains(at));
      };
      return links.length >= 2 && hits(links[0]) && hits(links[links.length - 1]);
    });
    expect(reachable, 'first and last CTI Platforms links reachable (painted above the rows)').toBe(true);
  });

  test('Home is the brand wolf mark linking home: labelled svg, no text label, no menu', async ({ page }) => {
    // Version 9: the Home item renders as the wolf insignia (a labelled svg using #tsw-wolf),
    // linking to the front page with the accessible name "TeamStarWolf home" — no caret, no panel.
    // Scope to the platform bar: "Library" etc. also name nav-rail workspace links.
    const bar = page.locator('nav.tsw-bar');
    const home = bar.getByRole('link', { name: 'TeamStarWolf home' });
    await expect(home).toBeVisible();
    await expect(home).toHaveAttribute('href', 'https://teamstarwolf.com/');
    await expect(home.locator('svg[role="img"]')).toHaveAttribute('aria-label', 'TeamStarWolf wolf insignia');
    await expect(home.locator('svg use')).toHaveAttribute('href', '#tsw-wolf');
    await expect(home).not.toHaveAttribute('aria-expanded');
    await expect(home).not.toHaveAttribute('aria-controls');
    // It is not a text label, and it owns no menu.
    await expect(bar.getByRole('link', { name: 'Home', exact: true })).toHaveCount(0);
    await expect(bar.getByRole('button', { name: 'Home menu' })).toHaveCount(0);

    // Opening another menu, then moving onto the mark, closes it (and the mark opens nothing).
    await bar.getByRole('link', { name: 'Library', exact: true }).hover();
    await expect(page.locator('#tsw-panel-library')).toBeVisible();
    await home.hover();
    await expect(page.locator('#tsw-panel-library')).toBeHidden();
    await expect(page.locator('#tsw-panel-home')).toHaveCount(0);
  });

  test('its own class names keep the app toolbar selectors unique', async ({ page }) => {
    await expect(page.locator('.theme-btn')).toHaveCount(1);
    await expect(page.locator('nav.tsw-bar .theme-btn')).toHaveCount(0);
    await expect(page.locator('nav.tsw-bar .brand-link')).toHaveCount(0);
  });

  test('under 760px the menu button opens a three-level inline accordion', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 });
    const burger = page.getByRole('button', { name: 'Open platform menu' });
    await expect(burger).toBeVisible();
    await burger.click();

    // Each level is a real link plus a separate caret button.
    await expect(page.getByRole('link', { name: 'Bookmarks', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Bookmarks section' }).click();
    // Level 2: the categories drop inline.
    await expect(page.getByRole('link', { name: 'Vulnerability Management', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Vulnerability Management section' }).click();
    // Level 3: the subsections drop inline.
    await expect(page.getByRole('link', { name: 'CVE & Vuln Databases', exact: true })).toBeVisible();
    // No "Open X" row anywhere.
    await expect(page.locator('#tsw-bar-mobile')).not.toContainText('Open Bookmarks');
  });

  test('a short, wide viewport (844x390) uses the compact layout and every link is reachable', async ({ page }) => {
    // The desktop dropdown would fall below a 390px-tall, non-scrolling app shell, stranding the
    // lower Bookmarks categories. The bar drops to the burger + accordion by viewport HEIGHT too.
    await page.setViewportSize({ width: 844, height: 390 });
    await expect(page.locator('.tsw-bar__row')).toBeHidden();
    const burger = page.getByRole('button', { name: 'Open platform menu' });
    await expect(burger).toBeVisible();
    await burger.click();
    await page.getByRole('button', { name: 'Bookmarks section' }).click();
    await page.getByRole('button', { name: 'Vulnerability Management section' }).click();
    await page.getByRole('button', { name: 'CVE & Vuln Databases section' }).click();

    // Reachability, the strict way: a clipped element still reports a bounding box, so scroll the
    // link into the overlay and confirm document.elementFromPoint at its own position hits it.
    // A plain string name is an accessible-name substring match, so it matches the full
    // "<label> (opens in a new tab on an external site)" name without any regex building.
    const overlay = page.locator('#tsw-bar-mobile');
    for (const name of ['NVD (NIST)', 'cvecrowd (trending CVEs)']) {
      const link = overlay.getByRole('link', { name });
      await link.scrollIntoViewIfNeeded();
      const hit = await link.evaluate((el) => {
        const r = el.getBoundingClientRect();
        const x = Math.round(r.left + Math.min(10, r.width / 2));
        const y = Math.round(r.top + r.height / 2);
        const at = document.elementFromPoint(x, y);
        return !!at && (at === el || el.contains(at));
      });
      expect(hit, `${name} should be reachable (not clipped) at 844x390`).toBe(true);
    }
  });
});

// A coarse-pointer context at desktop width: Chromium then reports `(hover: none)`, so the
// component's hover paths stay off and the menu is carried entirely by taps (Chromium only).
test.describe('platform bar — touch at desktop width', () => {
  test.use({ hasTouch: true, isMobile: true, viewport: { width: 1024, height: 768 } });

  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('onboarding-completed', '1'));
    await page.goto('/#/matrix');
    await expect(page.locator('nav.tsw-bar')).toBeVisible();
  });

  test('taps carry the menu: button opens it, chevron opens a fly-out, label navigates', async ({ page }) => {
    // Tap the top-level button → the menu opens.
    await page.getByRole('button', { name: 'Bookmarks menu' }).tap();
    await expect(page.locator('#tsw-panel-bookmarks')).toBeVisible();

    // Tap a category chevron → its fly-out opens (hover did not already open it).
    await page.getByRole('button', { name: 'Vulnerability Management submenu' }).tap();
    await expect(page.locator('#tsw-flyout-bookmarks-1')).toBeVisible();

    // Tap a category label → it follows its link (stub the destination so we stay local).
    await page.route('**/LINKS.md**', (r) =>
      r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>links</title>' }),
    );
    await Promise.all([
      page.waitForURL('**/LINKS.md**'),
      page.locator('#tsw-panel-bookmarks .tsw-bar__entry-label').first().tap(),
    ]);
  });
});
