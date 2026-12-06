/*
 * Copyright (c) 2026 Swazz Authors
 * This file is part of Swazz
 * Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
 * See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details
 */

import type { ResultSummary } from '../hooks/useRunner.js';

/** One identity's outcome on one function: the status that matters most, and its finding. */
export interface AccessCell {
    status: number;
    /** The most severe access-control rule this identity triggered here, if any. */
    ruleId?: string;
    resultId: string;
}

export interface AccessRow {
    method: string;
    endpoint: string;
    cells: Record<string, AccessCell>;
}

export interface AccessMatrix {
    identities: string[];
    rows: AccessRow[];
}

const ACCESS_RULES = ['swazz/bfla', 'swazz/bola-idor', 'swazz/unauthorized-access', 'swazz/tenant-isolation-bypass'];

/** Lower is more severe; rules outside ACCESS_RULES are not shown in the matrix. */
function ruleRank(ruleId: string | undefined): number {
    const i = ruleId ? ACCESS_RULES.indexOf(ruleId) : -1;
    return i === -1 ? ACCESS_RULES.length : i;
}

/** A 2xx outranks every other status, an error (0) ranks last: the cell shows the identity got in if it ever did. */
function statusRank(status: number): number {
    if (status >= 200 && status < 300) return 0;
    if (status === 0) return 2;
    return 1;
}

function accessRule(r: ResultSummary): string | undefined {
    let best: string | undefined;
    for (const f of r.analyzerFindings || []) {
        if (ruleRank(f.ruleId) < ruleRank(best)) best = f.ruleId;
    }
    return best;
}

/**
 * Builds the endpoint × identity matrix from the access-control phase's probes (profile BOLA).
 * Each row is a function the main credentials were replayed from; each cell keeps the identity's
 * most telling outcome: a finding first, then a 2xx, then any other status.
 */
export function buildAccessMatrix(rows: ResultSummary[]): AccessMatrix {
    const byKey = new Map<string, AccessRow>();
    const identities = new Set<string>();

    for (const r of rows) {
        if (r.profile !== 'BOLA' || !r.identity) continue;
        identities.add(r.identity);
        const key = `${r.method} ${r.endpoint}`;
        let row = byKey.get(key);
        if (!row) {
            row = { method: r.method, endpoint: r.endpoint, cells: {} };
            byKey.set(key, row);
        }
        const candidate: AccessCell = { status: r.status, ruleId: accessRule(r), resultId: r.id };
        const current = row.cells[r.identity];
        if (!current || better(candidate, current)) row.cells[r.identity] = candidate;
    }

    const ordered = [...identities].sort((a, b) => (a === 'Anonymous' ? 1 : b === 'Anonymous' ? -1 : a.localeCompare(b)));
    const sortedRows = [...byKey.values()].sort((a, b) => {
        const sa = Math.min(...Object.values(a.cells).map(c => ruleRank(c.ruleId)));
        const sb = Math.min(...Object.values(b.cells).map(c => ruleRank(c.ruleId)));
        return sa - sb || a.endpoint.localeCompare(b.endpoint) || a.method.localeCompare(b.method);
    });
    return { identities: ordered, rows: sortedRows };
}

function better(a: AccessCell, b: AccessCell): boolean {
    const ra = ruleRank(a.ruleId), rb = ruleRank(b.ruleId);
    if (ra !== rb) return ra < rb;
    return statusRank(a.status) < statusRank(b.status);
}

/** CSS modifier for a cell: the finding's kind, or whether the identity got in. */
export function cellTone(cell: AccessCell | undefined): 'none' | 'bfla' | 'finding' | 'allowed' | 'denied' | 'error' {
    if (!cell) return 'none';
    if (cell.ruleId === 'swazz/bfla') return 'bfla';
    if (cell.ruleId) return 'finding';
    if (cell.status >= 200 && cell.status < 300) return 'allowed';
    if (cell.status === 0) return 'error';
    return 'denied';
}
