// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import React from 'react';
import { McpTab } from './McpTab.js';
import { useAppStore } from '../../store/appStore.js';
import { DOCS } from '../../utils/docsLinks.js';

describe('McpTab Component', () => {
    beforeEach(() => {
        useAppStore.setState({
            userProfile: {
                username: 'alice_sec',
                apiKey: 'swazz_live_full_test_key_12345',
                twoFactorEnabled: false
            }
        });
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    it('renders setup guides for Claude Desktop and Google Antigravity', () => {
        render(<McpTab />);

        expect(screen.getByText(/Model Context Protocol \(MCP\) Integration/i)).toBeTruthy();
        expect(screen.getByText(/1\. Claude Desktop Setup/i)).toBeTruthy();
        expect(screen.getByText(/2\. Google Antigravity \(AGY\) Setup/i)).toBeTruthy();
        expect(screen.getByDisplayValue('swazz_live_full_test_key_12345')).toBeTruthy();
    });

    it('allows copying plain-text API key', () => {
        const writeTextMock = vi.fn();
        Object.assign(navigator, {
            clipboard: { writeText: writeTextMock }
        });

        render(<McpTab />);

        const copyBtn = screen.getByRole('button', { name: 'Copy' });
        expect(copyBtn).not.toBeDisabled();
        fireEvent.click(copyBtn);

        expect(writeTextMock).toHaveBeenCalledWith('swazz_live_full_test_key_12345');
        expect(screen.getByText('✓ Copied')).toBeTruthy();
    });

    it('disables copy button when API key is masked with dots', () => {
        useAppStore.setState({
            userProfile: {
                username: 'alice_sec',
                apiKey: 'swazz_live_••••••••••••••••••••••••',
                twoFactorEnabled: false
            }
        });

        render(<McpTab />);

        const copyBtn = screen.getByRole('button', { name: 'Copy' });
        expect(copyBtn).toBeDisabled();
        expect(screen.getByText(/API keys are masked for security/i)).toBeTruthy();
    });

    it('renders local engine MCP block with copyable install commands and docs link', () => {
        const writeTextMock = vi.fn();
        Object.assign(navigator, {
            clipboard: { writeText: writeTextMock }
        });

        render(<McpTab />);

        expect(screen.getByText(/Local Engine MCP \(Free, Offline-Capable — No API Key Needed\)/i)).toBeTruthy();
        expect(screen.getByText('swazz-engine mcp install')).toBeTruthy();
        expect(screen.getByText('swazz-engine mcp install --allow-private-ips')).toBeTruthy();
        expect(screen.getByText(/disables SSRF protection for localhost, private LAN, and cloud metadata ranges/i)).toBeTruthy();
        expect(screen.getByText(/Restart your AI client \(if already running\) to pick up the new MCP server\./i)).toBeTruthy();

        const docsLink = screen.getByRole('link', { name: /Read Full MCP Guide/i });
        expect(docsLink).toHaveAttribute('href', DOCS.mcp);
        expect(docsLink).toHaveAttribute('target', '_blank');
        expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');

        fireEvent.click(screen.getByRole('button', { name: 'Copy local MCP install command' }));
        expect(writeTextMock).toHaveBeenCalledWith('swazz-engine mcp install');

        fireEvent.click(screen.getByRole('button', { name: 'Copy local MCP install command with private IPs' }));
        expect(writeTextMock).toHaveBeenCalledWith('swazz-engine mcp install --allow-private-ips');
    });
});
