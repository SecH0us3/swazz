// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { useAppStore } from '../store/appStore.js';
import type { AnalysisFinding, FuzzResult, SwazzConfig } from '../types.js';

const PROXY_URL = (import.meta.env.VITE_PROXY_URL || '').replace(/\/$/, '');

export type RetestVerdictKind = 'reproduced' | 'not_reproduced' | 'inconclusive' | 'not_retestable';

export interface RetestVerdict {
    ruleId: string;
    verdict: RetestVerdictKind;
    reason: string;
}

export interface RetestOutcome {
    status: number;
    durationMs: number;
    error?: string;
    responsePreview?: string;
    findings?: AnalysisFinding[];
    verdicts: RetestVerdict[];
}

/** Protocols whose results a runner cannot send again. */
const NON_HTTP = /^(CALL|GRPC|WS|WEBSOCKET|SUBSCRIBE|MCP)/i;

/**
 * Why a result cannot be retested, or null when it can. The runner sends the request exactly as
 * the scan did, so a result whose body the scan did not keep, or a non-HTTP one, is not offered.
 */
export function retestBlocker(result: FuzzResult): string | null {
    if (!result.analyzerFindings || result.analyzerFindings.length === 0) {
        return 'Only results with findings can be retested.';
    }
    if (NON_HTTP.test(result.method || '')) {
        return 'Only HTTP requests can be retested.';
    }
    if (result.replayPayloadOmitted) {
        return 'The request body was binary or over 64 KB, so the scan did not keep it.';
    }
    // payloadSize counts the body only, so a body the result does not carry is from an older scan.
    if (result.replayPayload === undefined && (result.payloadSize ?? 0) > 0) {
        return 'This result is from a scan made before retests were possible; run the scan again.';
    }
    return null;
}

/** The path as sent, relative to the base URL: the resolved path plus the query actually sent. */
export function retestPath(result: FuzzResult): string {
    const path = (result.resolvedPath || result.endpoint || '/').split('?')[0] || '/';
    const uri = result.requestUri || '';
    const q = uri.indexOf('?');
    return q >= 0 ? `${path}${uri.slice(q)}` : path;
}

/**
 * The body of POST /api/retest. Only the parts of the project config a single request needs go to
 * the runner: target, credentials, auth flows and settings; not endpoints or wordlists.
 */
export function buildRetestRequest(result: FuzzResult, config: SwazzConfig) {
    const ruleIds = Array.from(new Set((result.analyzerFindings || []).map(f => f.ruleId).filter(Boolean)));
    return {
        config: {
            base_url: config.base_url,
            global_headers: config.global_headers || {},
            cookies: config.cookies || {},
            settings: config.settings,
            auth_sequence: config.auth_sequence || [],
            auth_identities: config.auth_identities || {},
            security: config.security,
        },
        request: {
            method: result.method,
            endpoint: result.endpoint,
            path: retestPath(result),
            payload: result.replayPayload ?? null,
            headers: result.requestHeaders || {},
            identity: result.identity || '',
            ruleIds,
        },
    };
}

/** Asks the user's runner to send the result's request again and judge each finding. */
export async function retestResult(result: FuzzResult, config: SwazzConfig): Promise<RetestOutcome> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    const token = typeof localStorage !== 'undefined' && localStorage ? localStorage.getItem('swazz_token') : null;
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const csrfToken = useAppStore.getState().csrfToken;
    if (csrfToken) headers['X-CSRF-Token'] = csrfToken;

    const res = await fetch(`${PROXY_URL}/api/retest`, {
        method: 'POST',
        headers,
        credentials: 'include',
        body: JSON.stringify(buildRetestRequest(result, config)),
    });
    let data: any = null;
    try {
        data = await res.json();
    } catch {
        /* handled below */
    }
    if (!res.ok || !data || typeof data !== 'object' || data.error) {
        const msg = data && typeof data.error === 'string' ? data.error : `Retest failed (HTTP ${res.status})`;
        throw new Error(msg);
    }
    return {
        status: Number(data.status) || 0,
        durationMs: Number(data.durationMs) || 0,
        error: typeof data.error === 'string' ? data.error : undefined,
        responsePreview: typeof data.responsePreview === 'string' ? data.responsePreview : undefined,
        findings: Array.isArray(data.findings) ? data.findings : [],
        verdicts: Array.isArray(data.verdicts) ? data.verdicts.filter(isVerdict) : [],
    };
}

const KINDS: RetestVerdictKind[] = ['reproduced', 'not_reproduced', 'inconclusive', 'not_retestable'];

function isVerdict(v: any): v is RetestVerdict {
    return v && typeof v.ruleId === 'string' && KINDS.includes(v.verdict) && typeof v.reason === 'string';
}

export const VERDICT_LABELS: Record<RetestVerdictKind, string> = {
    reproduced: 'Still reproduces',
    not_reproduced: 'Not reproduced',
    inconclusive: 'Inconclusive',
    not_retestable: 'Needs a full scan',
};
