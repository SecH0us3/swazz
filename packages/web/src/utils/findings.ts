// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import type { AnalysisFinding } from '../types.js';
import { extractErrorSubtype, slugify } from './errors.js';

export interface FindingCategory {
    title: string;
    color: string;
    key: string;
}

export function categorizeFinding(f: AnalysisFinding, responsePreview?: string): FindingCategory {
    let title = 'Other Finding';
    let key = 'other';
    let color = 'var(--color-info)';

    if (f.ruleId === 'swazz/reflected-xss') {
        color = 'var(--color-error)';
        title = 'Reflected XSS';
        key = 'reflected_xss';
    } else if (f.ruleId === 'swazz/null-pointer-exception') {
        color = 'var(--color-error)';
        const langMatch = f.message?.match(/\(([^)]+)\)/);
        const lang = langMatch ? langMatch[1] : 'Generic';
        title = `Null Reference Exception: ${lang}`;
        key = `null_pointer_${slugify(lang)}`;
    } else if (f.ruleId === 'swazz/sql-error-leak') {
        color = 'var(--color-error)';
        const dbMatch = f.message?.match(/\(([^)]+)\)/);
        const dbName = dbMatch ? dbMatch[1] : 'Generic';
        title = `SQLi Error: ${dbName}`;
        key = `sqli_${dbName.toLowerCase()}`;
    } else if (f.ruleId === 'swazz/stack-trace-leak') {
        color = 'var(--color-warning)';
        
        if (responsePreview) {
            const subType = extractErrorSubtype(responsePreview);
            if (subType) {
                const isNPE = subType.key.includes('null_reference') || subType.key.includes('null_pointer');
                return {
                    title: subType.title,
                    key: `stack_sub_${subType.key}`,
                    color: isNPE ? 'var(--color-error)' : color,
                };
            }
        }

        const langMatch = f.message?.match(/\(([^)]+)\)/);
        const lang = langMatch ? langMatch[1] : 'Generic';
        title = `Stack Trace Leak: ${lang}`;
        key = `stack_${lang.toLowerCase()}`;
    } else if (f.ruleId === 'swazz/sensitive-data-leak') {
        color = 'var(--color-warning)';
        const catMatch = f.message?.match(/\(([^)]+)\)/);
        const catName = catMatch ? catMatch[1] : 'Sensitive Data';
        title = `Sensitive Data: ${catName}`;
        key = `sensitive_${slugify(catName)}`;
    } else if (f.ruleId === 'swazz/crlf-injection') {
        color = 'var(--color-error)';
        title = 'CRLF / Header Injection';
        key = 'crlf_injection';
    } else if (f.ruleId === 'swazz/open-redirect') {
        color = 'var(--color-error)';
        title = 'Open Redirect';
        key = 'open_redirect';
    } else if (f.ruleId === 'swazz/cors-misconfig' || f.ruleId === 'swazz/header-injection') {
        color = 'var(--color-warning)';
        title = 'CORS Misconfiguration';
        key = 'cors_misconfig';
    } else if (f.ruleId === 'swazz/response-size-anomaly') {
        color = 'var(--color-warning)';
        title = 'Response Size Anomaly';
        key = 'response_size_anomaly';
    } else if (f.ruleId === 'swazz/no-rate-limit') {
        color = 'var(--color-warning)';
        title = 'Missing Rate Limiting';
        key = 'no_rate_limit';
    } else if (f.ruleId === 'swazz/rate-limit-active') {
        color = 'var(--color-info)';
        title = 'Rate Limiting Enforced';
        key = 'rate_limit_active';
    } else if (f.ruleId === 'swazz/bola-idor') {
        color = 'var(--color-error)';
        title = 'BOLA / IDOR Vulnerability';
        key = 'bola_idor';
    } else if (f.ruleId === 'swazz/bfla') {
        color = 'var(--color-error)';
        title = 'Broken Function Level Authorization (BFLA)';
        key = 'bfla';
    } else if (f.ruleId === 'swazz/unauthorized-access') {
        color = 'var(--color-error)';
        title = 'Unauthenticated Access Bypass';
        key = 'unauthorized_access';
    } else if (f.ruleId === 'swazz/time-based-sqli') {
        color = 'var(--color-error)';
        title = 'Time-Based SQLi';
        key = 'time_based_sqli';
    } else if (f.ruleId === 'swazz/time-based-cmdi') {
        color = 'var(--color-error)';
        title = 'Time-Based Cmd Injection';
        key = 'time_based_cmdi';
    } else if (f.ruleId === 'swazz/path-traversal-leak') {
        color = 'var(--color-error)';
        title = 'Path Traversal / File Inclusion';
        key = 'path_traversal_leak';
    } else if (f.ruleId === 'swazz/cmdi-leak') {
        color = 'var(--color-error)';
        title = 'OS Command Injection';
        key = 'cmdi_leak';
    } else if (f.ruleId === 'swazz/ssti-leak') {
        color = 'var(--color-error)';
        title = 'Server-Side Template Injection (SSTI)';
        key = 'ssti_leak';
    } else if (f.ruleId === 'swazz/xxe-leak') {
        color = 'var(--color-error)';
        title = 'XML External Entity (XXE)';
        key = 'xxe_leak';
    } else if (f.ruleId === 'swazz/oob-interaction') {
        color = 'var(--color-error)';
        title = 'Out-of-Band Interaction (SSRF)';
        key = 'oob_interaction';
    } else if (f.ruleId === 'swazz/unvalidated-file-upload') {
        color = 'var(--color-error)';
        title = 'Unvalidated File Upload';
        key = 'unvalidated_file_upload';
    } else if (f.ruleId === 'swazz/file-parser-error') {
        color = 'var(--color-error)';
        title = 'File Parser Crash / Error Disclosure';
        key = 'file_parser_error';
    } else if (f.ruleId === 'swazz/weak-token') {
        color = 'var(--color-warning)';
        title = 'Weak Session Token';
        key = 'weak_token';
    } else if (f.ruleId === 'swazz/deprecated-api-leak') {
        title = 'Deprecated API Still Served';
        key = 'deprecated_api_leak';
    } else {
        title = f.message || 'Suspicious Anomaly';
        key = `other_${slugify(f.ruleId)}`;
    }

    return { title, color, key };
}

/**
 * Determines whether finding `f` matches the target finding based on unique ID (when available)
 * or ruleId (as fallback).
 */
export function matchesFinding(
    f: { id?: string; ruleId: string },
    target: { id?: string; ruleId: string }
): boolean {
    return target.id ? f.id === target.id : f.ruleId === target.ruleId;
}

export interface InfrastructureErrorClassification {
    groupKey: string;
    title: string;
    color: string;
    displayStatus: number;
    subtypeTitle?: string;
}

/**
 * Classifies a non-security error response into the exact infrastructure group
 * shown in the Findings Inspector UI. Returns null for non-error responses.
 */
export function classifyInfrastructureError(row: {
    method: string;
    endpoint: string;
    status: number;
    error?: string;
    responsePreview?: string;
}): InfrastructureErrorClassification | null {
    const isMcpErr =
        row.method === 'CALL' ||
        row.method === 'MCP' ||
        Boolean(row.endpoint && row.endpoint.startsWith('mcp://tool/'));
    const isErrorStatus = row.status >= 400 || (row.status === 0 && Boolean(row.error)) || isMcpErr;
    if (!isErrorStatus) return null;

    const displayStatus = isMcpErr ? (row.status === 200 ? 400 : row.status) : row.status;
    let title = `HTTP ${displayStatus} Error`;
    let groupKey = `status_${displayStatus}`;
    let color = displayStatus >= 500 ? 'var(--color-error)' : 'var(--color-warning)';
    let subtypeTitle: string | undefined;

    if (row.status === 0) {
        title = 'Network Timeout / Error';
        groupKey = 'status_0';
        color = 'var(--color-error)';
    } else {
        const subType = extractErrorSubtype(row.responsePreview);
        if (subType) {
            subtypeTitle = subType.title;
            if (subType.key.startsWith('mcp_')) {
                title = subType.title;
                groupKey = subType.key;
            } else {
                title = `${displayStatus} - ${subType.title}`;
                groupKey = `status_${displayStatus}_${subType.key}`;
            }
        }
    }

    return {
        groupKey,
        title,
        color,
        displayStatus,
        ...(subtypeTitle ? { subtypeTitle } : {}),
    };
}
