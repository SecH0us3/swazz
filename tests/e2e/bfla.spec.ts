// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { test, expect } from '@playwright/test';
import { TIMEOUTS } from './helpers';

async function expandSection(page: any, sectionTitle: string) {
  const sectionHeader = page.locator(`.sidebar-section:has-text("${sectionTitle}") >> .sidebar-section-header`).first();
  await expect(sectionHeader).toBeVisible();
  if (await sectionHeader.getAttribute('aria-expanded') === 'false') {
    await sectionHeader.click();
  }
}

async function fillKVRow(row: any, key: string, value: string) {
  const keyInput = row.locator('input[placeholder="Header"], input[placeholder="Name"], input[placeholder="Key"]');
  await keyInput.fill(key);
  await keyInput.press('Tab');
  await expect(keyInput).toHaveValue(key);
  const valInput = row.locator('input[placeholder="Value"]');
  await valInput.fill(value);
  await valInput.press('Tab');
  await expect(valInput).toHaveValue(value);
}

// The demo API's /api/admin/users only checks that the caller is signed in (BFLA), while
// /api/admin/audit-log refuses everyone but the admin account (user1-token).
test.describe('BFLA / function-level access control E2E', () => {
  test('reports a regular user reaching an admin function and shows it in the access matrix', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: 'Sign In' }).click();
    await page.getByRole('button', { name: 'Create an account' }).click();
    const uniqueUsername = `u${Date.now().toString().slice(-6)}_${Math.floor(Math.random() * 1000)}`;
    await page.locator('#username').fill(uniqueUsername);
    await page.locator('#password').fill('Password123!');
    await page.locator('#password').press('Enter');
    await page.waitForFunction(() => {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && k.startsWith('swazz:config:')) return true;
      }
      return false;
    }, { timeout: TIMEOUTS.LOAD });

    // Keep the scan small: one iteration, RANDOM profile only.
    await page.locator('button:has-text("More Project Settings")').click();
    await page.locator('button.tab-bar-btn:has-text("Fuzzing & Performance")').click();
    await page.locator('button.performance-subtab-btn:has-text("Fuzzing & Intensity")').click();
    await page.locator('label:has-text("Fuzzing Intensity") + input').fill('1');
    await page.locator('button:has-text("Back to Dashboard")').click();

    const profilesSection = page.locator('.sidebar-section:has-text("Profiles")');
    await profilesSection.locator('.profile-toggle.boundary').evaluate((node: HTMLElement) => node.click());
    await profilesSection.locator('.profile-toggle.malicious').click();

    // User A: the admin account.
    await expandSection(page, 'Headers (User A / Primary Session)');
    const userASection = page.locator('.sidebar-section:has-text("Headers (User A / Primary Session)")');
    await userASection.locator('.kv-add').click();
    await fillKVRow(userASection.locator('.kv-row').last(), 'Authorization', 'Bearer user1-token');

    // User B: a regular account.
    await expandSection(page, 'BOLA / Multi-Identity');
    const bolaSection = page.locator('.sidebar-section:has-text("BOLA / Multi-Identity")');
    await bolaSection.locator('label:has-text("Enable BOLA Checking") >> input[type="checkbox"]').check();
    await page.locator('.bola-identity-card >> button:has-text("+ Add Header")').click();
    await fillKVRow(page.locator('.bola-identity-card >> .kv-row').last(), 'Authorization', 'Bearer user2-token');

    // Roles, set in Project Settings → Anomalies & Security.
    await page.locator('button:has-text("More Project Settings")').click();
    await page.locator('button.tab-bar-btn:has-text("Anomalies & Security")').click();
    const editor = page.getByTestId('access-roles-editor');
    await expect(editor).toBeVisible();
    await editor.getByLabel('Main credentials role').selectOption('admin');
    await editor.getByLabel('User B role').selectOption('user');
    await page.locator('button:has-text("Back to Dashboard")').click();

    const demoSpecUrl = 'http://127.0.0.1:8788/swagger.json';
    await page.locator('input[placeholder="https://api.com/swagger.json or /graphql"]').fill(demoSpecUrl);
    await page.locator('button.btn-primary:has-text("Add")').click();
    await expect(page.locator('.swagger-url-text')).toHaveText(demoSpecUrl);
    await expect(page.locator('.tree-leaf-row').first()).toBeVisible({ timeout: TIMEOUTS.LOAD });

    const startBtn = page.locator('#btn-start');
    await startBtn.click();
    await expect(page.locator('button.btn-danger[title="Stop"]')).toBeVisible({ timeout: TIMEOUTS.DEFAULT });
    await expect(startBtn).toBeVisible({ timeout: TIMEOUTS.SCAN_RUN });

    // OWASP → Access Matrix.
    await page.locator('button.tab-bar-btn:has-text("OWASP")').click();
    await page.locator('.owasp-tab-btn', { hasText: 'Access Matrix' }).click();
    const matrix = page.getByTestId('access-matrix');
    await expect(matrix).toBeVisible({ timeout: TIMEOUTS.DEFAULT });

    const usersRow = matrix.locator('tr', { hasText: '/api/admin/users' });
    await expect(usersRow).toBeVisible();
    await expect(usersRow.locator('.access-matrix-cell--bfla')).toContainText('BFLA');

    const auditRow = matrix.locator('tr', { hasText: '/api/admin/audit-log' });
    await expect(auditRow).toBeVisible();
    await expect(auditRow.locator('.access-matrix-cell--bfla')).toHaveCount(0);
    await expect(auditRow).toContainText('403');

    // The finding opens in the request inspector.
    await usersRow.locator('.access-matrix-cell--bfla button').click();
    await expect(page.locator('button[aria-label="Close"]')).toBeVisible({ timeout: TIMEOUTS.DEFAULT });
  });
});
