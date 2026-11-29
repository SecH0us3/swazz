// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { test, expect, type Page } from '@playwright/test';
import { registerAndLogin, TIMEOUTS } from './helpers';

// The dashboard keeps the project, tab and settings section in the URL
// (/projects/:projectId/:tab, /projects/:projectId/settings/:section, /settings/:section).

const projectSelector = (page: Page) => page.locator('.sidebar-project-selector button.btn-ghost');
const workspaceTab = (page: Page, name: string) => page.locator('button.tab-bar-btn', { hasText: name }).first();

async function currentProjectId(page: Page): Promise<string> {
  await expect(page).toHaveURL(/\/projects\/[A-Za-z0-9_-]+\/[a-z-]+/, { timeout: TIMEOUTS.LOAD });
  const match = new URL(page.url()).pathname.match(/^\/projects\/([A-Za-z0-9_-]+)\//);
  expect(match).not.toBeNull();
  return match![1];
}

test.describe('Dashboard URL state', () => {
  test('tab and project survive reload, Back/Forward and a fresh sign-in', async ({ page }) => {
    const username = await registerAndLogin(page, 'url', false);
    await expect(projectSelector(page)).toContainText('Default Project', { timeout: TIMEOUTS.LOAD });

    // `/` is normalized to the active project's default tab without a history entry
    const defaultProjectId = await currentProjectId(page);
    await expect(page).toHaveURL(new RegExp(`/projects/${defaultProjectId}/heatmap$`));

    // Picking tabs pushes entries
    await workspaceTab(page, 'Logs').click();
    await expect(page).toHaveURL(new RegExp(`/projects/${defaultProjectId}/logs$`));
    await workspaceTab(page, 'History').click();
    await expect(page).toHaveURL(new RegExp(`/projects/${defaultProjectId}/history$`));

    // Reload keeps the tab
    await page.reload();
    await expect(page.locator('.app-layout')).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await expect(workspaceTab(page, 'History')).toHaveClass(/active/, { timeout: TIMEOUTS.LOAD });
    await expect(page).toHaveURL(new RegExp(`/projects/${defaultProjectId}/history$`));

    // Back / Forward move between tabs
    await page.goBack();
    await expect(page).toHaveURL(new RegExp(`/projects/${defaultProjectId}/logs$`));
    await expect(workspaceTab(page, 'Logs')).toHaveClass(/active/);
    await page.goForward();
    await expect(page).toHaveURL(new RegExp(`/projects/${defaultProjectId}/history$`));
    await expect(workspaceTab(page, 'History')).toHaveClass(/active/);

    // Switching project is navigation too: Back returns to the previous project
    await projectSelector(page).click();
    page.once('dialog', dialog => dialog.accept('URL State Project'));
    await page.locator('button.dropdown-item', { hasText: 'Create New Project' }).click();
    await expect(projectSelector(page)).toContainText('URL State Project');
    const secondProjectId = await currentProjectId(page);
    expect(secondProjectId).not.toBe(defaultProjectId);
    await expect(page).toHaveURL(new RegExp(`/projects/${secondProjectId}/history$`));

    await page.goBack();
    await expect(projectSelector(page)).toContainText('Default Project');
    await expect(page).toHaveURL(new RegExp(`/projects/${defaultProjectId}/history$`));

    // A deep link to a Project Settings section opens it, and survives reload
    await page.goto(`/projects/${secondProjectId}/settings/api-specs`);
    await expect(page.locator('.app-layout')).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await expect(page.locator('button.tab-bar-btn.active', { hasText: 'API Specifications' })).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await page.reload();
    await expect(page.locator('button.tab-bar-btn.active', { hasText: 'API Specifications' })).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await expect(page).toHaveURL(new RegExp(`/projects/${secondProjectId}/settings/api-specs$`));

    // Signed out, the link is kept on the sign-in screen and opened after signing in
    await page.evaluate(() => localStorage.removeItem('swazz_token'));
    await page.goto(`/projects/${secondProjectId}/logs`);
    const signInBtn = page.getByRole('button', { name: 'Sign In' }).first();
    await expect(signInBtn).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await expect(page).toHaveURL(new RegExp(`/projects/${secondProjectId}/logs$`));
    await signInBtn.click();
    await page.locator('#username').fill(username);
    await page.locator('#password').fill('Password123!');
    await page.locator('#password').press('Enter');
    await expect(page.locator('.app-layout')).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await expect(projectSelector(page)).toContainText('URL State Project', { timeout: TIMEOUTS.LOAD });
    await expect(workspaceTab(page, 'Logs')).toHaveClass(/active/);
    await expect(page).toHaveURL(new RegExp(`/projects/${secondProjectId}/logs$`));
  });

  test('invalid links fall back to what the UI can show', async ({ page }) => {
    await registerAndLogin(page, 'urlx', false);
    await expect(projectSelector(page)).toContainText('Default Project', { timeout: TIMEOUTS.LOAD });
    const projectId = await currentProjectId(page);

    // Unknown tab: the project's default tab, URL rewritten in place
    await page.goto(`/projects/${projectId}/no-such-tab`);
    await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/heatmap$`), { timeout: TIMEOUTS.LOAD });

    // A project the user cannot see: their own project, same tab, and a notice
    await page.goto('/projects/00000000-0000-0000-0000-000000000000/logs');
    await expect(page.getByText(/The project in this link is not available/)).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/logs$`));
    await expect(workspaceTab(page, 'Logs')).toHaveClass(/active/);

    // Compare needs two scans picked in Scan History: a bare link opens Scan History
    await page.goto(`/projects/${projectId}/compare`);
    await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/history$`), { timeout: TIMEOUTS.LOAD });

    // A paid section without a license shows General, as clicking the locked tab does
    await page.goto(`/projects/${projectId}/settings/schedule`);
    await expect(page.locator('button.tab-bar-btn.active', { hasText: 'General' })).toBeVisible({ timeout: TIMEOUTS.LOAD });
    await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/settings/general$`), { timeout: TIMEOUTS.LOAD });

    // Nothing from the URL is rendered
    await page.goto('/projects/%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E/logs');
    await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/heatmap$`), { timeout: TIMEOUTS.LOAD });
    await expect(page.locator('img[src="x"]')).toHaveCount(0);
  });
});
