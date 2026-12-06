// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, vi, afterEach } from 'vitest';
import { buildRetestRequest, retestBlocker, retestPath, retestResult } from './retestService.js';
import type { FuzzResult, SwazzConfig } from '../types.js';

const finding = (ruleId: string) => ({ ruleId, level: 'error', message: 'x' }) as any;

const base = (over: Partial<FuzzResult> = {}): FuzzResult => ({
    id: 'r1', endpoint: '/users/{id}', resolvedPath: '/users/7', requestUri: '/v1/users/7?sort=name%27',
    method: 'POST', profile: 'MALICIOUS' as any, status: 500, duration: 10, payload: '{"name":"x\'...', payloadSize: 20,
    timestamp: 1, retries: 0, identity: 'User B', requestHeaders: { 'X-Trace': '1' },
    analyzerFindings: [finding('swazz/sql-error-leak'), finding('swazz/sql-error-leak'), finding('swazz/stack-trace-leak')],
    replayPayload: { name: "x' OR 1=1" },
    ...over,
});

const config = {
    base_url: 'https://api.example.com/v1', global_headers: { Authorization: 'Bearer a' }, cookies: { theme: 'dark' },
    settings: { timeout_ms: 5000 } as any, dictionaries: { huge: ['…'] } as any, endpoints: [{ path: '/huge' }] as any,
    auth_identities: { userB: { headers: { Authorization: 'Bearer b' } } } as any,
    security: { allow_private_ips: false },
} as SwazzConfig;

describe('retestService', () => {
    afterEach(() => vi.unstubAllGlobals());

    it('rebuilds the path from the resolved path and the query sent, not the base path in requestUri', () => {
        expect(retestPath(base())).toBe("/users/7?sort=name%27");
        expect(retestPath(base({ requestUri: undefined }))).toBe('/users/7');
        expect(retestPath(base({ resolvedPath: '/a?x=1', requestUri: '/a?x=1' }))).toBe('/a?x=1');
    });

    it('sends only what one request needs, with the full body and each rule once', () => {
        const body = buildRetestRequest(base(), config);
        expect(body.request).toEqual({
            method: 'POST', endpoint: '/users/{id}', path: "/users/7?sort=name%27",
            payload: { name: "x' OR 1=1" }, headers: { 'X-Trace': '1' }, identity: 'User B',
            ruleIds: ['swazz/sql-error-leak', 'swazz/stack-trace-leak'],
        });
        expect(body.config).not.toHaveProperty('endpoints');
        expect(body.config).not.toHaveProperty('dictionaries');
        expect(body.config.auth_identities).toEqual(config.auth_identities);
    });

    it('says why a result cannot be retested', () => {
        expect(retestBlocker(base())).toBeNull();
        expect(retestBlocker(base({ analyzerFindings: [] }))).toMatch(/findings/);
        expect(retestBlocker(base({ method: 'CALL' }))).toMatch(/HTTP/);
        expect(retestBlocker(base({ replayPayload: undefined, replayPayloadOmitted: true }))).toMatch(/64 KB/);
        expect(retestBlocker(base({ replayPayload: undefined }))).toMatch(/older|before/);
        expect(retestBlocker(base({ method: 'GET', replayPayload: undefined, payloadSize: 0 }))).toBeNull();
    });

    it('returns the verdicts and drops malformed ones', async () => {
        const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({
            status: 200, durationMs: 12,
            verdicts: [{ ruleId: 'swazz/bfla', verdict: 'reproduced', reason: 'still 200' }, { ruleId: 'x', verdict: '<img>', reason: '' }],
        }), { status: 200 }));
        vi.stubGlobal('fetch', fetchMock);
        const out = await retestResult(base(), config);
        expect(out.verdicts).toEqual([{ ruleId: 'swazz/bfla', verdict: 'reproduced', reason: 'still 200' }]);
        expect(fetchMock.mock.calls[0][0]).toMatch(/\/api\/retest$/);
    });

    it('turns an error answer into an error', async () => {
        vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'No runner is connected' }), { status: 503 })));
        await expect(retestResult(base(), config)).rejects.toThrow('No runner is connected');
        vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('<html>', { status: 502 })));
        await expect(retestResult(base(), config)).rejects.toThrow('HTTP 502');
    });
});
