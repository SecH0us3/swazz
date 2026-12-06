// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import React from 'react';
import { RequestDetail } from './RequestDetail.js';

const result: any = {
    id: 'r1', endpoint: '/admin/users', resolvedPath: '/admin/users', method: 'GET', profile: 'RETEST',
    status: 200, duration: 5, payloadSize: 0, timestamp: 1, retries: 0, identity: 'User B',
    analyzerFindings: [{ ruleId: 'swazz/bfla', level: 'warning', message: 'User B reached an admin endpoint' }],
};
const config: any = { base_url: 'https://api.example.com', global_headers: {}, cookies: {}, settings: {}, endpoints: [] };

const renderDetail = (r = result) => render(
    <RequestDetail result={r} baseUrl="https://api.example.com" onClose={vi.fn()} globalHeaders={{}} globalCookies={{}} config={config} />
);

describe('Retest in the request inspector', () => {
    afterEach(() => vi.unstubAllGlobals());

    it('shows each finding\'s verdict, escaped', async () => {
        const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({
            status: 403, durationMs: 9,
            verdicts: [{ ruleId: 'swazz/bfla', verdict: 'not_reproduced', reason: 'the identity is now refused (403) <img src=x onerror=alert(1)>' }],
        }), { status: 200 }));
        vi.stubGlobal('fetch', fetchMock);
        const { container } = renderDetail();
        fireEvent.click(screen.getByTestId('btn-retest'));
        await waitFor(() => expect(screen.getByTestId('retest-verdict-not_reproduced')).toBeTruthy());
        expect(screen.getByText('Not reproduced')).toBeTruthy();
        expect(screen.getByText(/HTTP 403/)).toBeTruthy();
        expect(container.querySelector('img')).toBeNull();
        const sent = JSON.parse(fetchMock.mock.calls[0][1].body);
        expect(sent.request.identity).toBe('User B');
    });

    it('shows the coordinator error', async () => {
        vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'No runner is connected to retest on.' }), { status: 503 })));
        renderDetail();
        fireEvent.click(screen.getByTestId('btn-retest'));
        await waitFor(() => expect(screen.getByText('No runner is connected to retest on.')).toBeTruthy());
    });

    it('disables the button with the reason when the body was not kept', () => {
        renderDetail({ ...result, method: 'POST', payloadSize: 100, replayPayloadOmitted: true });
        const btn = screen.getByTestId('btn-retest') as HTMLButtonElement;
        expect(btn.disabled).toBe(true);
        expect(btn.title).toMatch(/64 KB/);
    });

    it('is not offered for a result without findings', () => {
        renderDetail({ ...result, analyzerFindings: [] });
        expect(screen.queryByTestId('btn-retest')).toBeNull();
    });
});
