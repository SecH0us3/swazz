// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// Path-based open redirect (swazz/open-redirect) against the vulnerable demo API on :8788, whose
// trailing-slash normaliser answers GET /%2fevil.com with "Location: //evil.com/".
//
// The CLI tests run the engine binary (`swazz-engine start`) the way a CI pipeline would and read
// its JSON report; they need only the demo API. The dashboard test needs the full stack that
// run-e2e.sh starts (coordinator, web UI, runner agent).

import { test, expect } from '@playwright/test';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { callWebMcpTool, mockEnterpriseLicense, registerAndLogin, switchDashboardTab, TIMEOUTS } from './helpers';

const DEMO_ORIGIN = 'http://127.0.0.1:8788';
const DEMO_SPEC = `${DEMO_ORIGIN}/swagger.json`;
const ENGINE_DIR = path.join(process.cwd(), 'packages/container');
const ENGINE_BIN = path.join(ENGINE_DIR, process.platform === 'win32' ? 'swazz-engine.exe' : 'swazz-engine');

interface ReportFinding {
  ruleId: string;
  level: string;
  endpoint: string;
  method: string;
  status: number;
  profile: string;
  error?: string;
  cweIds?: string[];
}

/** Runs `swazz-engine start` against the demo API with the given profiles; returns the exit code and JSON report findings. */
function runCli(profiles: string[], extraArgs: string[] = []): { code: number | null; findings: ReportFinding[]; log: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swazz-cli-'));
  const configPath = path.join(dir, 'swazz.config.json');
  const reportPath = path.join(dir, 'report.json');
  fs.writeFileSync(configPath, JSON.stringify({
    swagger_urls: [DEMO_SPEC],
    base_url: DEMO_ORIGIN,
    settings: {
      profiles,
      iterations_per_profile: 1,
      concurrency: 5,
      waf_check_enabled: false,
    },
  }));
  try {
    const res = spawnSync(ENGINE_BIN, [
      'start', '--config', configPath, '--allow-private-ips', '--json', reportPath, ...extraArgs,
    ], { encoding: 'utf8', timeout: TIMEOUTS.SCAN_RUN });
    const log = `${res.stdout ?? ''}${res.stderr ?? ''}`;
    expect(fs.existsSync(reportPath), `no JSON report was written:\n${log}`).toBe(true);
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    return { code: res.status, findings: report.findings ?? [], log };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test.describe('Open redirect (swazz/open-redirect)', () => {
  test.beforeAll(async () => {
    // run-e2e.sh builds the engine; build it here too so the spec also runs on its own.
    if (!fs.existsSync(ENGINE_BIN)) {
      const build = spawnSync('go', ['build', '-o', ENGINE_BIN, '.'], { cwd: ENGINE_DIR, encoding: 'utf8' });
      expect(build.status, build.stderr).toBe(0);
    }
    const probe = await fetch(`${DEMO_ORIGIN}/%2fevil.com`, { redirect: 'manual' });
    expect(probe.status, 'the demo API must be running on :8788 and vulnerable').toBe(301);
    expect(probe.headers.get('location')).toBe('//evil.com/');
  });

  test('CLI: MALICIOUS scan reports the /%2fevil.com redirect and fails the CI gate', () => {
    test.setTimeout(TIMEOUTS.SCAN_RUN + 30000);
    const { code, findings, log } = runCli(['MALICIOUS'], ['--fail-on-severity', 'error']);

    const redirects = findings.filter(f => f.ruleId === 'swazz/open-redirect');
    expect(redirects, log).toHaveLength(1);
    const [f] = redirects;
    expect(f).toMatchObject({ level: 'error', method: 'GET', status: 301, profile: 'OPEN-REDIRECT', endpoint: '/%2fevil.com' });
    expect(f.cweIds).toContain('CWE-601');
    expect(f.error).toContain('Location: //evil.com/');
    expect(code, 'an error-level finding must fail --fail-on-severity error').toBe(2);
  });

  test('CLI: without the MALICIOUS profile no open-redirect probe is sent', () => {
    test.setTimeout(TIMEOUTS.SCAN_RUN + 30000);
    const { findings, log } = runCli(['RANDOM']);
    expect(findings.filter(f => f.ruleId === 'swazz/open-redirect'), log).toHaveLength(0);
    expect(log).not.toContain('OPEN-REDIRECT');
  });

  test('Dashboard: a MALICIOUS scan shows the Open Redirect finding group', async ({ page }) => {
    test.setTimeout(TIMEOUTS.SCAN_RUN + 120000);
    await mockEnterpriseLicense(page);
    await registerAndLogin(page);

    const specUrlInput = page.locator('input[placeholder="https://api.com/swagger.json or /graphql"]');
    await expect(specUrlInput).toBeVisible();
    await specUrlInput.fill(DEMO_SPEC);
    await page.locator('button.btn-primary:has-text("Add")').click();
    await expect(page.locator('.tree-leaf-row').first()).toBeVisible({ timeout: TIMEOUTS.LOAD });

    // MALICIOUS only: the open-redirect phase belongs to it, and it keeps the run short.
    const configured = await callWebMcpTool(page, 'swazz_ui_configure_scan', { profiles: ['MALICIOUS'] });
    if (!configured) {
      for (const profile of ['random', 'boundary']) {
        const toggle = page.locator(`.profile-toggle.${profile}`);
        if (await toggle.isVisible() && await toggle.evaluate(n => n.classList.contains('active'))) {
          await toggle.click();
          await expect(toggle).not.toHaveClass(/active/);
        }
      }
    }

    const startBtn = page.locator('#btn-start');
    await startBtn.click();
    await expect(page.locator('button.btn-danger[title="Stop"]')).toBeVisible({ timeout: TIMEOUTS.DEFAULT });
    // The phase runs after the fuzzing phases: let the run finish rather than stopping it.
    await expect(startBtn).toBeVisible({ timeout: TIMEOUTS.SCAN_RUN });

    await switchDashboardTab(page, 'Findings');
    await expect(page.getByText('Open Redirect').first()).toBeVisible({ timeout: TIMEOUTS.LOAD });
  });
});
