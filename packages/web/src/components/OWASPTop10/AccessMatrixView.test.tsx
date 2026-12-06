// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';
import { AccessMatrixView } from './AccessMatrixView.js';
import type { ResultSummary } from '../../hooks/useRunner.js';

function probe(p: Partial<ResultSummary>): ResultSummary {
    return {
        id: p.id ?? Math.random().toString(36), timestamp: 1, method: 'GET', endpoint: '/x', resolvedPath: '/x',
        status: 200, profile: 'BOLA', duration: 1, payloadSize: 0, retries: 0, payloadPreview: '',
        responsePreview: '', responseSize: 0, ...p,
    } as ResultSummary;
}

describe('AccessMatrixView', () => {
    it('asks only for the access-control probes and renders who reached what', async () => {
        const rows = [
            probe({ id: 'b1', endpoint: '/admin/users', identity: 'User B', status: 200, analyzerFindings: [{ ruleId: 'swazz/bfla', level: 'warning', message: '', evidence: '' } as any] }),
            probe({ id: 'a1', endpoint: '/admin/users', identity: 'Anonymous', status: 401 }),
        ];
        const queryResults = vi.fn().mockResolvedValue({ rows, total: rows.length });
        const onSelect = vi.fn();
        render(<AccessMatrixView runId="run-1" queryResults={queryResults} onSelectResult={onSelect} />);

        expect(await screen.findByTestId('access-matrix')).toBeTruthy();
        expect(queryResults).toHaveBeenCalledWith(expect.objectContaining({ runId: 'run-1', profileFilter: 'BOLA' }));
        expect(screen.getByText('User B')).toBeTruthy();
        expect(screen.getByText('Anonymous')).toBeTruthy();
        expect(screen.getByText('BFLA')).toBeTruthy();

        fireEvent.click(screen.getByText('BFLA').closest('button')!);
        expect(onSelect).toHaveBeenCalledWith(rows[0]);
    });

    it('explains how to get a matrix when the scan had no access-control probes', async () => {
        const queryResults = vi.fn().mockResolvedValue({ rows: [], total: 0 });
        render(<AccessMatrixView runId="run-1" queryResults={queryResults} onSelectResult={() => {}} />);
        expect(await screen.findByTestId('access-matrix-empty')).toBeTruthy();
    });
});
