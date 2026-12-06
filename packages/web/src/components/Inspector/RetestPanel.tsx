// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { useCallback, useEffect, useRef, useState } from 'react';
import type { FuzzResult, SwazzConfig } from '../../types.js';
import { DOCS } from '../../utils/docsLinks.js';
import { DocsLink } from '../Shared/DocsLink.js';
import { retestBlocker, retestResult, VERDICT_LABELS, type RetestOutcome } from '../../services/retestService.js';

export interface RetestState {
    blocker: string | null;
    running: boolean;
    outcome: RetestOutcome | null;
    error: string | null;
    run: () => Promise<void>;
    dismiss: () => void;
}

/** Retest state for the result shown; it starts over when another result is selected. */
export function useRetest(result: FuzzResult, config: SwazzConfig | undefined): RetestState {
    const [running, setRunning] = useState(false);
    const [outcome, setOutcome] = useState<RetestOutcome | null>(null);
    const [error, setError] = useState<string | null>(null);
    const current = useRef(result.id);

    useEffect(() => {
        current.current = result.id;
        setRunning(false);
        setOutcome(null);
        setError(null);
    }, [result.id]);

    const blocker = config ? retestBlocker(result) : 'No project configuration is loaded.';

    const run = useCallback(async () => {
        if (!config || blocker) return;
        const id = result.id;
        setRunning(true);
        setError(null);
        setOutcome(null);
        try {
            const out = await retestResult(result, config);
            if (current.current === id) setOutcome(out);
        } catch (err) {
            if (current.current === id) setError(err instanceof Error ? err.message : String(err));
        } finally {
            if (current.current === id) setRunning(false);
        }
    }, [result, config, blocker]);

    const dismiss = useCallback(() => {
        setOutcome(null);
        setError(null);
    }, []);

    return { blocker, running, outcome, error, run, dismiss };
}

export function RetestButton({ retest }: { retest: RetestState }) {
    return (
        <button
            className="btn btn-ghost btn-sm retest-button"
            onClick={retest.run}
            disabled={retest.running || !!retest.blocker}
            title={retest.blocker || 'Send this request again through your runner, with the project\'s current credentials, and check each finding'}
            data-testid="btn-retest"
        >
            {retest.running ? '⟳ Retesting…' : '⟳ Retest'}
        </button>
    );
}

/** The retest's verdict per finding, under the request header. */
export function RetestResults({ retest }: { retest: RetestState }) {
    const { outcome, error } = retest;
    if (!outcome && !error) return null;
    return (
        <div className="retest-results" data-testid="retest-results" role="status">
            <div className="retest-results-header">
                <span className="retest-results-title">Retest</span>
                {outcome && (
                    <span className="retest-results-meta">
                        HTTP {outcome.status || '—'} · {outcome.durationMs} ms
                    </span>
                )}
                <DocsLink href={DOCS.retest} title="How retests decide" />
                <button className="btn btn-icon btn-sm retest-results-close" onClick={retest.dismiss} aria-label="Dismiss retest result">✕</button>
            </div>
            {error && <div className="retest-results-error">{error}</div>}
            {outcome && (
                <ul className="retest-verdicts">
                    {outcome.verdicts.map(v => (
                        <li key={v.ruleId} className={`retest-verdict retest-verdict-${v.verdict}`} data-testid={`retest-verdict-${v.verdict}`}>
                            <span className="retest-verdict-badge">{VERDICT_LABELS[v.verdict]}</span>
                            <code className="retest-verdict-rule">{v.ruleId}</code>
                            <span className="retest-verdict-reason">{v.reason}</span>
                        </li>
                    ))}
                </ul>
            )}
        </div>
    );
}
