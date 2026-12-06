/*
 * Copyright (c) 2026 Swazz Authors
 * This file is part of Swazz
 * Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
 * See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details
 */

import { describe, expect, it } from 'vitest';
import type { ResultSummary } from '../hooks/useRunner';
import { buildAccessMatrix, cellTone } from './accessMatrix';

let seq = 0;
function row(p: Partial<ResultSummary>): ResultSummary {
    seq += 1;
    return {
        id: `r${seq}`, timestamp: seq, method: 'GET', endpoint: '/x', resolvedPath: '/x', status: 200,
        profile: 'BOLA', duration: 1, payloadSize: 0, retries: 0, payloadPreview: '', responsePreview: '',
        responseSize: 0, ...p,
    } as ResultSummary;
}

describe('buildAccessMatrix', () => {
    it('uses only the access-control probes that name an identity', () => {
        const m = buildAccessMatrix([
            row({ profile: 'RANDOM', identity: undefined }),
            row({ identity: undefined }),
            row({ identity: 'User B' }),
        ]);
        expect(m.identities).toEqual(['User B']);
        expect(m.rows).toHaveLength(1);
    });

    it('keeps the most telling outcome per cell: finding, then 2xx, then other statuses', () => {
        const m = buildAccessMatrix([
            row({ endpoint: '/admin/users', identity: 'User B', status: 403 }),
            row({ endpoint: '/admin/users', identity: 'User B', status: 200 }),
            row({ endpoint: '/admin/users', identity: 'User B', status: 200, analyzerFindings: [{ ruleId: 'swazz/bfla', level: 'warning', message: '', evidence: '' } as any] }),
            row({ endpoint: '/admin/users', identity: 'User B', status: 0 }),
            row({ endpoint: '/items/{id}', identity: 'User B', status: 0 }),
            row({ endpoint: '/items/{id}', identity: 'User B', status: 404 }),
        ]);
        const admin = m.rows.find(r => r.endpoint === '/admin/users')!;
        expect(admin.cells['User B'].ruleId).toBe('swazz/bfla');
        expect(cellTone(admin.cells['User B'])).toBe('bfla');
        const items = m.rows.find(r => r.endpoint === '/items/{id}')!;
        expect(items.cells['User B'].status).toBe(404);
        expect(cellTone(items.cells['User B'])).toBe('denied');
    });

    it('puts rows with findings first and Anonymous last', () => {
        const m = buildAccessMatrix([
            row({ endpoint: '/a', identity: 'Anonymous', status: 401 }),
            row({ endpoint: '/a', identity: 'User B', status: 403 }),
            row({ endpoint: '/z', identity: 'User B', status: 200, analyzerFindings: [{ ruleId: 'swazz/bola-idor' } as any] }),
            row({ endpoint: '/m', identity: 'Admin 2', status: 200, analyzerFindings: [{ ruleId: 'swazz/bfla' } as any] }),
        ]);
        expect(m.identities).toEqual(['Admin 2', 'User B', 'Anonymous']);
        expect(m.rows.map(r => r.endpoint)).toEqual(['/m', '/z', '/a']);
    });

    it('ignores findings that are not about access control', () => {
        const m = buildAccessMatrix([row({ identity: 'User B', status: 200, analyzerFindings: [{ ruleId: 'swazz/cors-misconfig' } as any] })]);
        expect(m.rows[0].cells['User B'].ruleId).toBeUndefined();
        expect(cellTone(m.rows[0].cells['User B'])).toBe('allowed');
        expect(cellTone(undefined)).toBe('none');
    });
});
