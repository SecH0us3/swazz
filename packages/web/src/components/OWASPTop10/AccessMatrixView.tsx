/*
 * Copyright (c) 2026 Swazz Authors
 * This file is part of Swazz
 * Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
 * See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details
 */

import React, { useEffect, useMemo, useState } from 'react';
import type { QueryOptions } from '../../hooks/useDb.js';
import type { ResultSummary } from '../../hooks/useRunner.js';
import { buildAccessMatrix, cellTone } from '../../utils/accessMatrix.js';
import { docsUrl } from '../../utils/docsLinks.js';

/** The access-control phase sends a few probes per function; this bounds what the matrix reads. */
const MATRIX_ROW_LIMIT = 5000;

interface Props {
    runId: string | null;
    queryResults: (opts: QueryOptions) => Promise<{ rows: ResultSummary[]; total: number }>;
    isRunning?: boolean;
    onSelectResult: (row: ResultSummary) => void;
}

const RULE_LABEL: Record<string, string> = {
    'swazz/bfla': 'BFLA',
    'swazz/bola-idor': 'BOLA',
    'swazz/unauthorized-access': 'No auth',
    'swazz/tenant-isolation-bypass': 'Tenant',
};

/** Endpoint × identity view of the access-control phase: who got into which function. */
export const AccessMatrixView: React.FC<Props> = ({ runId, queryResults, isRunning = false, onSelectResult }) => {
    const [rows, setRows] = useState<ResultSummary[]>([]);
    const [total, setTotal] = useState(0);
    const [loading, setLoading] = useState(false);

    useEffect(() => {
        if (!runId) { setRows([]); setTotal(0); return; }
        let cancelled = false;
        const load = () => {
            setLoading(true);
            queryResults({ runId, profileFilter: 'BOLA', statusFilter: 'all', identityFilter: 'all', search: '', limit: MATRIX_ROW_LIMIT })
                .then(res => { if (!cancelled) { setRows(res.rows); setTotal(res.total); } })
                .catch(() => {})
                .finally(() => { if (!cancelled) setLoading(false); });
        };
        load();
        const id = isRunning ? setInterval(load, 3000) : null;
        return () => { cancelled = true; if (id) clearInterval(id); };
    }, [runId, queryResults, isRunning]);

    const matrix = useMemo(() => buildAccessMatrix(rows), [rows]);
    const byId = useMemo(() => new Map(rows.map(r => [r.id, r])), [rows]);

    if (loading && rows.length === 0) {
        return <div className="owasp-loading-state"><div className="loading-spinner" /><span>Loading access matrix...</span></div>;
    }
    if (matrix.rows.length === 0) {
        return (
            <div className="owasp-empty-state" data-testid="access-matrix-empty">
                <p>No access-control probes in this scan. Turn on BOLA checking and add a second identity in
                    Project Settings → Anomalies to see which identity reaches which function.{' '}
                    <a href={docsUrl('usage', 'bfla')} target="_blank" rel="noreferrer">How it works</a></p>
            </div>
        );
    }

    return (
        <div className="access-matrix" data-testid="access-matrix">
            <p className="access-matrix-hint">
                Each row is a function the main credentials were replayed from. A cell is the best outcome that
                identity got there; click it to open the request.
                {total > rows.length && <> Showing the first {rows.length} of {total} probes.</>}
            </p>
            <div className="access-matrix-scroll">
                <table className="access-matrix-table">
                    <thead>
                        <tr>
                            <th>Function</th>
                            {matrix.identities.map(id => <th key={id}>{id}</th>)}
                        </tr>
                    </thead>
                    <tbody>
                        {matrix.rows.map(r => (
                            <tr key={`${r.method} ${r.endpoint}`}>
                                <td className="access-matrix-fn">
                                    <span className="access-matrix-method">{r.method}</span> {r.endpoint}
                                </td>
                                {matrix.identities.map(id => {
                                    const cell = r.cells[id];
                                    const tone = cellTone(cell);
                                    if (!cell) return <td key={id} className="access-matrix-cell access-matrix-cell--none">—</td>;
                                    const source = byId.get(cell.resultId);
                                    return (
                                        <td key={id} className={`access-matrix-cell access-matrix-cell--${tone}`}>
                                            <button
                                                type="button"
                                                className="access-matrix-cell-btn"
                                                onClick={() => source && onSelectResult(source)}
                                                title={cell.ruleId ? `${cell.ruleId} (HTTP ${cell.status})` : `HTTP ${cell.status || 'error'}`}
                                            >
                                                {cell.status || 'ERR'}
                                                {cell.ruleId && <span className="access-matrix-badge">{RULE_LABEL[cell.ruleId] ?? cell.ruleId}</span>}
                                            </button>
                                        </td>
                                    );
                                })}
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    );
};
