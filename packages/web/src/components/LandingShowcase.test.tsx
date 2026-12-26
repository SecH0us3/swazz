// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { render, screen, waitFor, fireEvent, act } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import React from 'react';
import { LandingShowcase } from './LandingShowcase.js';
import { DOCS } from '../utils/docsLinks.js';

describe('LandingShowcase Component', () => {
    beforeEach(() => {
        global.fetch = vi.fn().mockImplementation((url: string) => {
            if (url.includes('/api/waitlist')) {
                return Promise.resolve({
                    ok: true,
                    json: () => Promise.resolve({ success: true })
                });
            }
            return Promise.resolve({
                ok: true,
                json: () => Promise.resolve({ total: 1000000 })
            });
        });
        let frameTime = 0;
        vi.stubGlobal('requestAnimationFrame', (cb: any) => {
            frameTime += 2000;
            return setTimeout(() => cb(frameTime), 0);
        });
        vi.stubGlobal('cancelAnimationFrame', (id: any) => {
            clearTimeout(id);
        });
        Object.assign(navigator, {
            clipboard: {
                writeText: vi.fn().mockResolvedValue(undefined)
            }
        });
    });

    afterEach(() => {
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });

    it('hides scan counter item when telemetry fetch fails (no fake counter displayed)', async () => {
        (global.fetch as any).mockImplementationOnce(() => Promise.reject(new Error('Network error')));
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.queryByText(/Scans Run/)).toBeNull();
        });
        // Other trust badges should still be present
        expect(screen.getByText(/PCI-DSS 6.6 Audit Support/i)).toBeDefined();
    });

    it('renders the fetched total count and formats it when telemetry succeeds', async () => {
        (global.fetch as any).mockImplementationOnce(() =>
            Promise.resolve({
                ok: true,
                json: () => Promise.resolve({ total: 1234567 })
            })
        );
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.getByText(/1,234,567\+ Scans Run/)).toBeDefined();
        });
    });

    it('renders PCI-DSS 6.6 Audit Support, OWASP API Top 10, and BSL 1.1 badges', async () => {
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.getByText(/1,000,000\+ Scans Run/)).toBeDefined();
        });
        expect(screen.getByText(/PCI-DSS 6.6 Audit Support/i)).toBeDefined();
        expect(screen.getAllByText(/OWASP API Top 10/i).length).toBeGreaterThan(0);
        expect(screen.getByText(/Source-Available \(BSL 1.1\)/i)).toBeDefined();
    });

    it('renders Live Fuzzing Simulator and allows switching scenarios', async () => {
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.getByText(/1,000,000\+ Scans Run/)).toBeDefined();
        });

        // Default scenario: BOLA
        expect(screen.getByText('BOLA / IDOR Exploit')).toBeDefined();
        expect(screen.getByText('/api/v1/users/{id}/billing')).toBeDefined();
        expect(screen.getByText(/Broken Object Level Authorization Detected/i)).toBeDefined();

        // Switch to SQLi scenario
        const sqliTab = screen.getByText('JSON SQL Injection');
        act(() => {
            fireEvent.click(sqliTab);
        });

        await waitFor(() => {
            expect(screen.getByText('/api/v2/orders/search')).toBeDefined();
            expect(screen.getByText(/Unescaped SQL Query Execution/i)).toBeDefined();
        });

        // Switch to SSRF scenario
        const ssrfTab = screen.getByText('SSRF via Webhook URL');
        act(() => {
            fireEvent.click(ssrfTab);
        });

        await waitFor(() => {
            expect(screen.getByText('/api/v1/integrations/webhook')).toBeDefined();
            expect(screen.getByText(/Server-Side Request Forgery \(SSRF\) to Cloud Metadata/i)).toBeDefined();
        });

        // Switch to Mass Assignment scenario
        const massAssignTab = screen.getByText('Mass Assignment Privilege Escalation');
        act(() => {
            fireEvent.click(massAssignTab);
        });

        await waitFor(() => {
            expect(screen.getByText('/api/v1/users/profile')).toBeDefined();
            expect(screen.getByText(/Privilege Escalation via Unrestricted Parameter Binding/i)).toBeDefined();
        });

        // Test running mutation button
        const runBtn = screen.getByRole('button', { name: /Replay Attack|Fuzzing AST/i });
        act(() => {
            fireEvent.click(runBtn);
        });
        expect(screen.getAllByText(/Fuzzing AST|Validating contract/i).length).toBeGreaterThan(0);

        // Simulator CTA
        expect(screen.getByText(/Try Swazz Free on Your API|Run this scan against your API/i)).toBeDefined();
    });

    it('renders Technical Benchmarks comparison matrix and methodology disclaimer', async () => {
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.getByText(/1,000,000\+ Scans Run/)).toBeDefined();
        });

        expect(screen.getByText('How Swazz Outperforms Legacy Scanners')).toBeDefined();
        expect(screen.getByText('Traditional DAST')).toBeDefined();
        expect(screen.getByText('Generic Fuzzers')).toBeDefined();
        expect(screen.getByText(/Deep AST parsing & smart mutation/i)).toBeDefined();
        expect(screen.getByText(/Benchmark metrics based on controlled microservice test suites/i)).toBeDefined();
    });

    it('allows switching quickstart deployment tabs and copying commands', async () => {
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.getByText(/1,000,000\+ Scans Run/)).toBeDefined();
        });

        expect(screen.getByText(/Install Native Go Scanner & Run Instant Scan/i)).toBeDefined();

        // Switch to Docker tab
        const dockerTab = screen.getByText('Docker');
        act(() => {
            fireEvent.click(dockerTab);
        });

        expect(screen.getByText(/Option A: Run Standalone Scanner \(CLI\)/i)).toBeDefined();

        // Click copy button
        const copyBtns = screen.getAllByText('Copy');
        expect(copyBtns.length).toBeGreaterThan(0);
        act(() => {
            fireEvent.click(copyBtns[0]);
        });

        await waitFor(() => {
            expect(navigator.clipboard.writeText).toHaveBeenCalled();
        });
    });

    it('renders Browser Extension bento card and opens feature detail modal', async () => {
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.getByText(/1,000,000\+ Scans Run/)).toBeDefined();
        });
        
        const bentoCard = screen.getByText('Browser Extension');
        expect(bentoCard).toBeDefined();
        act(() => {
            fireEvent.click(bentoCard);
        });

        await waitFor(() => {
            expect(screen.getByText(/Swazz's browser extension streams live traffic/i)).toBeDefined();
        });

        // Close modal via escape
        act(() => {
            fireEvent.keyDown(window, { key: 'Escape' });
        });

        await waitFor(() => {
            expect(screen.queryByText(/Swazz's browser extension streams live traffic/i)).toBeNull();
        });
    });

    it('opens, submits, and dispatches POST /api/waitlist for enterprise access modal', async () => {
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.getByText(/1,000,000\+ Scans Run/)).toBeDefined();
        });
        
        const requestBtn = screen.getByText('Request Enterprise License');
        expect(requestBtn).toBeDefined();
        act(() => {
            fireEvent.click(requestBtn);
        });

        await waitFor(() => {
            expect(screen.getByText('Swazz Enterprise Access')).toBeDefined();
        });

        const nameInput = screen.getByPlaceholderText('Alex Smith');
        const emailInput = screen.getByPlaceholderText('alex@company.com');
        const companyInput = screen.getByPlaceholderText('Acme Security Inc.');
        const submitBtn = screen.getByText('Submit Enterprise Access Request');

        await act(async () => {
            fireEvent.change(nameInput, { target: { value: 'Jane Doe' } });
            fireEvent.change(emailInput, { target: { value: 'jane@enterprise.com' } });
            fireEvent.change(companyInput, { target: { value: 'Enterprise Security LLC' } });
            fireEvent.click(submitBtn);
        });

        await waitFor(() => {
            expect(global.fetch).toHaveBeenCalledWith(
                expect.stringContaining('/api/waitlist'),
                expect.objectContaining({
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        email: 'jane@enterprise.com',
                        name: 'Jane Doe',
                        company: 'Enterprise Security LLC'
                    })
                })
            );
            expect(screen.getByText('Request Received!')).toBeDefined();
            expect(screen.getByText(/jane@enterprise.com/)).toBeDefined();
        });
    });

    it('renders all 7 enterprise feature bento cards and fair pricing tiers', async () => {
        render(<LandingShowcase />);
        expect(screen.getByText('Intelligent AST Fuzzing')).toBeDefined();
        expect(screen.getByText('Browser Extension')).toBeDefined();
        expect(screen.getByText('Zero-Setup HAR')).toBeDefined();
        expect(screen.getByText('CI/CD Integration')).toBeDefined();
        expect(screen.getByText('OWASP Top 10 Mapping')).toBeDefined();
        expect(screen.getByText('Response Deduplication')).toBeDefined();
        expect(screen.getByText('SARIF & Jira Exports')).toBeDefined();
        expect(screen.getByText('Transparent Security Pricing')).toBeDefined();
    });

    it('handles onActionClick and custom actionText in hero and simulator CTA', async () => {
        const onActionClick = vi.fn();
        render(<LandingShowcase onActionClick={onActionClick} actionText="Launch Playground" />);

        const heroBtn = screen.getByText('Launch Playground');
        fireEvent.click(heroBtn);
        expect(onActionClick).toHaveBeenCalledTimes(1);

        const simCta = screen.getByText('Run this scan against your API →');
        fireEvent.click(simCta);
        expect(onActionClick).toHaveBeenCalledTimes(2);
    });

    it('navigates simulator scenarios using keyboard arrows (ArrowRight, ArrowLeft, ArrowDown, ArrowUp)', async () => {
        render(<LandingShowcase />);
        const bolaTab = screen.getByRole('tab', { name: /BOLA \/ IDOR Exploit/i });
        bolaTab.focus();

        // ArrowRight -> next scenario (JSON SQL Injection)
        fireEvent.keyDown(bolaTab, { key: 'ArrowRight' });
        expect(screen.getByText('/api/v2/orders/search')).toBeDefined();

        // ArrowDown -> next scenario (SSRF)
        const sqliTab = screen.getByRole('tab', { name: /JSON SQL Injection/i });
        fireEvent.keyDown(sqliTab, { key: 'ArrowDown' });
        expect(screen.getByText('/api/v1/integrations/webhook')).toBeDefined();

        // ArrowLeft -> previous scenario (back to SQLi)
        const ssrfTab = screen.getByRole('tab', { name: /SSRF via Webhook URL/i });
        fireEvent.keyDown(ssrfTab, { key: 'ArrowLeft' });
        expect(screen.getByText('/api/v2/orders/search')).toBeDefined();

        // ArrowUp -> previous scenario (back to BOLA)
        fireEvent.keyDown(sqliTab, { key: 'ArrowUp' });
        expect(screen.getByText('/api/v1/users/{id}/billing')).toBeDefined();
    });

    it('switches to Local (No Docker) and Cloudflare Worker deployment tabs and copies commands', async () => {
        render(<LandingShowcase />);

        // Local tab
        const localTab = screen.getByText('Local (No Docker)');
        fireEvent.click(localTab);
        expect(screen.getByText('Run the Full Stack Locally (Without Docker)')).toBeDefined();

        const copyLocal = screen.getByText('Copy');
        fireEvent.click(copyLocal);
        expect(navigator.clipboard.writeText).toHaveBeenCalled();

        // Worker tab
        const workerTab = screen.getByText('Cloudflare Worker');
        fireEvent.click(workerTab);
        expect(screen.getByText(/Bind to your own Cloudflare account/i)).toBeDefined();

        const copyWorker = screen.getByText('Copy');
        fireEvent.click(copyWorker);
        expect(navigator.clipboard.writeText).toHaveBeenCalled();
    });

    it('opens feature detail modal, zooms into fullscreen screenshot, and dismisses modals', async () => {
        render(<LandingShowcase />);

        // Click Intelligent AST Fuzzing card
        const card = screen.getByText('Intelligent AST Fuzzing');
        fireEvent.click(card);

        // Feature modal should appear
        expect(screen.getByText('What it is')).toBeDefined();
        const screenshot = screen.getByAltText(/Discover Zero-Days/i);
        expect(screenshot).toBeDefined();

        // Click image to trigger fullscreen
        fireEvent.click(screenshot);
        expect(screen.getByAltText('Fullscreen View')).toBeDefined();

        // Dismiss fullscreen via Escape
        fireEvent.keyDown(window, { key: 'Escape' });
        expect(screen.queryByAltText('Fullscreen View')).toBeNull();

        // Dismiss feature modal via close button
        const closeBtn = screen.getByRole('button', { name: /Close modal/i });
        fireEvent.click(closeBtn);
        expect(screen.queryByText('What it is')).toBeNull();
    });

    it('handles waitlist form failure and dismissals via backdrop and close button', async () => {
        (global.fetch as any).mockImplementation((url: string) => {
            if (url.includes('/api/waitlist')) {
                return Promise.resolve({ ok: false, status: 500 });
            }
            return Promise.resolve({ ok: true, json: () => Promise.resolve({ total: 100 }) });
        });

        render(<LandingShowcase />);
        const requestBtn = screen.getByText('Request Enterprise License');
        fireEvent.click(requestBtn);

        expect(screen.getByText('Swazz Enterprise Access')).toBeDefined();

        // Fill form and submit
        const nameInput = screen.getByPlaceholderText('Alex Smith');
        const emailInput = screen.getByPlaceholderText('alex@company.com');
        const companyInput = screen.getByPlaceholderText('Acme Security Inc.');
        const submitBtn = screen.getByText('Submit Enterprise Access Request');

        await act(async () => {
            fireEvent.change(nameInput, { target: { value: 'Jane Error' } });
            fireEvent.change(emailInput, { target: { value: 'err@corp.com' } });
            fireEvent.change(companyInput, { target: { value: 'Fail Corp' } });
            fireEvent.click(submitBtn);
        });

        await waitFor(() => {
            expect(screen.getByText('Request Received!')).toBeDefined();
        });

        // Close after success
        fireEvent.click(screen.getByText('Close'));
        expect(screen.queryByText('Swazz Enterprise Access')).toBeNull();

        // Re-open and dismiss via Escape
        fireEvent.click(requestBtn);
        expect(screen.getByText('Swazz Enterprise Access')).toBeDefined();
        fireEvent.keyDown(window, { key: 'Escape' });
        expect(screen.queryByText('Swazz Enterprise Access')).toBeNull();
    });

    it('hides ScanCounter when total is 0 or non-number', async () => {
        (global.fetch as any).mockImplementationOnce(() =>
            Promise.resolve({ ok: true, json: () => Promise.resolve({ total: 0 }) })
        );
        render(<LandingShowcase />);
        await waitFor(() => {
            expect(screen.queryByText(/Scans Run/)).toBeNull();
        });
    });

    it('renders the #mcp section with install steps, prompts, all 7 client badges, and docs link', async () => {
        render(<LandingShowcase />);

        const mcpSection = document.getElementById('mcp');
        expect(mcpSection).not.toBeNull();
        expect(screen.getByText('Scan APIs Directly From Your AI Assistant')).toBeDefined();
        expect(screen.getByText(/100% free \(Community Edition\)/i)).toBeDefined();
        expect(screen.getByText(/~\/\.swazz\/mcp-runs\.db/)).toBeDefined();
        expect(mcpSection?.textContent).toContain('brew tap SecH0us3/swazz https://github.com/SecH0us3/swazz');
        expect(mcpSection?.textContent).toContain('brew trust --formula sech0us3/swazz/swazz');
        expect(mcpSection?.textContent).toContain('brew install swazz');
        expect(mcpSection?.textContent).toContain('brew trust sech0us3/swazz');
        expect(mcpSection?.textContent).toContain('swazz-engine mcp install');
        expect(mcpSection?.textContent).toContain('swazz-engine mcp install --allow-private-ips');
        expect(mcpSection?.textContent).toContain('disables SSRF protection for localhost, private LAN, and cloud metadata ranges');
        expect(mcpSection?.textContent).toContain('Restart your AI client (if already running) to pick up the new MCP server.');
        expect(mcpSection?.textContent).toContain('in Claude Desktop, pass an absolute file path instead.');
        expect(screen.getByText(/--dry-run/)).toBeDefined();
        expect(screen.getByText(/swazz-engine mcp status/)).toBeDefined();
        expect(screen.getByText(/swazz-engine mcp uninstall/)).toBeDefined();

        const installGuideLink = screen.getByRole('link', { name: 'Installation Guide' });
        expect(installGuideLink).toHaveAttribute('href', DOCS.installation);
        expect(installGuideLink).toHaveAttribute('target', '_blank');
        expect(installGuideLink).toHaveAttribute('rel', 'noopener noreferrer');

        expect(screen.getByText(/Scan my API using \.\/openapi\.yaml and summarize critical findings\./i)).toBeDefined();
        expect(screen.getByText(/Test POST \/api\/orders and GET \/api\/users on http:\/\/localhost:8080\./i)).toBeDefined();
        expect(screen.getByText(/Re-run the scan and diff it against the previous run to verify my fixes\./i)).toBeDefined();

        for (const client of ['Claude Code', 'Claude Desktop', 'Cursor', 'Antigravity', 'Codex CLI', 'Windsurf', 'VS Code']) {
            expect(screen.getByText(client)).toBeDefined();
        }

        const guideLink = screen.getByRole('link', { name: /Read Full MCP Guide/i });
        expect(guideLink).toHaveAttribute('href', DOCS.mcp);
        expect(guideLink).toHaveAttribute('target', '_blank');
        expect(guideLink).toHaveAttribute('rel', 'noopener noreferrer');

        const footerMcpLink = screen.getByRole('link', { name: 'MCP Guide' });
        expect(footerMcpLink).toHaveAttribute('href', DOCS.mcp);
        expect(footerMcpLink).toHaveAttribute('target', '_blank');
        expect(footerMcpLink).toHaveAttribute('rel', 'noopener noreferrer');

        const brewInstallCopyBtn = screen.getByRole('button', { name: 'Copy command' });
        fireEvent.click(brewInstallCopyBtn);
        expect(navigator.clipboard.writeText).toHaveBeenLastCalledWith(
            'brew tap SecH0us3/swazz https://github.com/SecH0us3/swazz\nbrew trust --formula sech0us3/swazz/swazz\nbrew install swazz'
        );

        const defaultInstallCopyBtn = screen.getByRole('button', { name: 'Copy default MCP install command' });
        fireEvent.click(defaultInstallCopyBtn);
        expect(navigator.clipboard.writeText).toHaveBeenLastCalledWith('swazz-engine mcp install');

        const privateInstallCopyBtn = screen.getByRole('button', { name: 'Copy local-network MCP install command' });
        fireEvent.click(privateInstallCopyBtn);
        expect(navigator.clipboard.writeText).toHaveBeenLastCalledWith('swazz-engine mcp install --allow-private-ips');

        const copyPromptBtns = screen.getAllByRole('button', { name: 'Copy prompt' });
        expect(copyPromptBtns.length).toBe(3);
        fireEvent.click(copyPromptBtns[0]);
        expect(navigator.clipboard.writeText).toHaveBeenLastCalledWith(
            'Scan my API using ./openapi.yaml and summarize critical findings.'
        );
    });

    it('renders working Homebrew and swazz-engine commands in default CLI Quickstart tab', () => {
        render(<LandingShowcase />);

        expect(screen.getByText(/Install Native Go Scanner & Run Instant Scan/i)).toBeDefined();
        const solutionsSection = document.getElementById('solutions');
        expect(solutionsSection?.textContent).toContain('brew tap SecH0us3/swazz https://github.com/SecH0us3/swazz && brew trust --formula sech0us3/swazz/swazz && brew install swazz');
        expect(solutionsSection?.textContent).toContain('swazz-engine wizard');
        expect(solutionsSection?.textContent).toContain('swazz-engine start --config swazz.config.json');
        expect(solutionsSection?.textContent).not.toContain('install.sh');
        expect(solutionsSection?.textContent).not.toContain('swazz scan');

        fireEvent.click(screen.getByText('Copy'));
        expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
            'brew tap SecH0us3/swazz https://github.com/SecH0us3/swazz && brew trust --formula sech0us3/swazz/swazz && brew install swazz\nswazz-engine wizard\nswazz-engine start --config swazz.config.json'
        );
    });

    it('switches to MCP (AI Assistants) deployment tab, copies commands, and lists MCP in Community Edition pricing', () => {
        render(<LandingShowcase />);

        expect(screen.getByText(/Free Local MCP Server \(swazz-engine mcp\) & SQLite History/i)).toBeDefined();

        const mcpTab = screen.getByRole('tab', { name: 'MCP (AI Assistants)' });
        fireEvent.click(mcpTab);

        expect(screen.getByText(/Connect AI Assistants via Local MCP \(Free, No API Key\)/i)).toBeDefined();
        expect(screen.getByText('Copy')).toBeDefined();

        fireEvent.click(screen.getByText('Copy'));
        expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
            'brew tap SecH0us3/swazz https://github.com/SecH0us3/swazz\nbrew trust --formula sech0us3/swazz/swazz\nbrew install swazz\nswazz-engine mcp install\nswazz-engine mcp status'
        );
        expect(navigator.clipboard.writeText).not.toHaveBeenCalledWith(
            expect.stringContaining('--allow-private-ips')
        );
    });

    it('opens Free Local MCP Server modal from Bento card without an image element and with DOCS.mcp link', () => {
        render(<LandingShowcase />);

        const mcpCard = screen.getByRole('button', { name: /Native MCP Server \(AI Assistants\)/i });
        fireEvent.click(mcpCard);

        expect(screen.getByRole('heading', { name: 'Free Local MCP Server' })).toBeDefined();
        const modal = document.querySelector('.feature-modal-split');
        expect(modal).not.toBeNull();
        expect(modal?.querySelector('img')).toBeNull();

        const modalLink = modal?.querySelector('a.feature-modal-docs-link');
        expect(modalLink).not.toBeNull();
        expect(modalLink).toHaveAttribute('href', DOCS.mcp);
        expect(modalLink).toHaveAttribute('target', '_blank');
        expect(modalLink).toHaveAttribute('rel', 'noopener noreferrer');
    });
});
