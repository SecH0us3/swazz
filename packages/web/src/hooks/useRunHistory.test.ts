// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useRunHistory, withFallbackNote, getOwaspApiCategories, getCweIds, getOwaspCategories } from './useRunHistory.js';
import type { ResultSummary } from './useRunner.js';

describe('useRunHistory', () => {
    const mockRuns = [
        {
            id: 'run-1',
            startedAt: 1718000000000,
            completedAt: 1718000005000,
            baseUrl: 'http://example.com',
            stats: {
                totalRequests: 10,
                progress: { totalEndpoints: 2 }
            }
        }
    ];

    const mockGetRunResults = vi.fn();
    const mockDeleteRun = vi.fn();
    const mockShowToast = vi.fn();
    const mockOnRunLoaded = vi.fn();
    const mockQueryResults = vi.fn();

    // Mock DOM API
    const mockClick = vi.fn();
    const mockAnchor = {
        href: '',
        download: '',
        click: mockClick
    };

    beforeEach(() => {
        vi.clearAllMocks();
        
        // Mock URL.createObjectURL and revokeObjectURL
        window.URL.createObjectURL = vi.fn(() => 'blob:mock-url');
        window.URL.revokeObjectURL = vi.fn();

        const originalCreateElement = Document.prototype.createElement;
        // Mock document.createElement
        vi.spyOn(document, 'createElement').mockImplementation((tagName) => {
            if (tagName === 'a') {
                return mockAnchor as any;
            }
            return originalCreateElement.call(document, tagName);
        });
    });

    it('loads a run correctly', async () => {
        const { result } = renderHook(() => useRunHistory({
            runs: mockRuns,
            queryResults: mockQueryResults,
            getRunResults: mockGetRunResults,
            deleteRun: mockDeleteRun,
            showToast: mockShowToast,
            onRunLoaded: mockOnRunLoaded
        }));

        await act(async () => {
            await result.current.handleLoadRun('run-1');
        });

        expect(mockOnRunLoaded).toHaveBeenCalled();
        expect(mockShowToast).toHaveBeenCalledWith('Loaded run from history', 'success');
    });

    it('deletes a run correctly', async () => {
        const { result } = renderHook(() => useRunHistory({
            runs: mockRuns,
            queryResults: mockQueryResults,
            getRunResults: mockGetRunResults,
            deleteRun: mockDeleteRun,
            showToast: mockShowToast,
            onRunLoaded: mockOnRunLoaded
        }));

        await act(async () => {
            await result.current.handleDeleteRun('run-1');
        });

        expect(mockDeleteRun).toHaveBeenCalledWith('run-1');
        expect(mockShowToast).toHaveBeenCalledWith('Run deleted', 'success');
    });

    it('exports JSON report correctly', async () => {
        const mockRows: ResultSummary[] = [
            {
                id: 'res-1',
                timestamp: 1718000000000,
                method: 'GET',
                endpoint: '/users',
                resolvedPath: 'http://example.com/users',
                status: 200,
                profile: 'RANDOM',
                duration: 50,
                payloadSize: 0,
                retries: 0,
                payloadPreview: '',
                responsePreview: '{}',
                responseSize: 2
            }
        ];
        mockGetRunResults.mockResolvedValueOnce(mockRows);

        const { result } = renderHook(() => useRunHistory({
            runs: mockRuns,
            queryResults: mockQueryResults,
            getRunResults: mockGetRunResults,
            deleteRun: mockDeleteRun,
            showToast: mockShowToast,
            onRunLoaded: mockOnRunLoaded
        }));

        await act(async () => {
            await result.current.handleExport('run-1', 'http://example.com');
        });

        expect(mockGetRunResults).toHaveBeenCalledWith('run-1');
        expect(window.URL.createObjectURL).toHaveBeenCalled();
        expect(mockClick).toHaveBeenCalled();
        expect(mockAnchor.download).toContain('swazz-results-');
        expect(mockAnchor.download).toContain('.json');
        expect(mockShowToast).toHaveBeenCalledWith('Exported 1 results', 'success');
    });

    it('exports HTML report client-side correctly', async () => {
        const mockRows: ResultSummary[] = [
            {
                id: 'res-1',
                timestamp: 1718000000000,
                method: 'GET',
                endpoint: '/users',
                resolvedPath: 'http://example.com/users',
                status: 500, // Error finding
                profile: 'RANDOM',
                duration: 120,
                payloadSize: 0,
                retries: 0,
                payloadPreview: '',
                responsePreview: 'Internal server error',
                responseSize: 21
            }
        ];
        mockGetRunResults.mockResolvedValueOnce(mockRows);

        const { result } = renderHook(() => useRunHistory({
            runs: mockRuns,
            queryResults: mockQueryResults,
            getRunResults: mockGetRunResults,
            deleteRun: mockDeleteRun,
            showToast: mockShowToast,
            onRunLoaded: mockOnRunLoaded
        }));

        let mockBlobConstructor = vi.spyOn(window, 'Blob');

        await act(async () => {
            await result.current.handleExportHTML('run-1');
        });

        expect(mockGetRunResults).toHaveBeenCalledWith('run-1');
        expect(mockBlobConstructor).toHaveBeenCalled();
        const htmlContent = mockBlobConstructor.mock.calls[0]?.[0]?.[0] || '';
        expect(htmlContent).toContain('<!DOCTYPE html>');
        expect(htmlContent).toContain('level-error');
        expect(htmlContent).toContain('HTTP 500');
        expect(htmlContent).toContain('profile-RANDOM');
        expect(htmlContent).toContain('/users');

        expect(window.URL.createObjectURL).toHaveBeenCalled();
        expect(mockClick).toHaveBeenCalled();
        expect(mockAnchor.download).toContain('swazz-report-');
        expect(mockAnchor.download).toContain('.html');
        expect(mockShowToast).toHaveBeenCalledWith('Report downloaded', 'success');
    });

    it('exports MD report client-side correctly', async () => {
        const mockRows: ResultSummary[] = [
            {
                id: 'res-1',
                timestamp: 1718000000000,
                method: 'GET',
                endpoint: '/users',
                resolvedPath: 'http://example.com/users',
                status: 500, // Error finding
                profile: 'RANDOM',
                duration: 120,
                payloadSize: 0,
                retries: 0,
                payloadPreview: '',
                responsePreview: 'Internal server error',
                responseSize: 21,
                analyzerFindings: [
                    {
                        ruleId: 'swazz/crlf-injection',
                        level: 'error',
                        message: 'CRLF injection vulnerability detected',
                        evidence: 'evidence'
                    }
                ]
            }
        ];
        mockGetRunResults.mockResolvedValueOnce(mockRows);

        const { result } = renderHook(() => useRunHistory({
            runs: mockRuns,
            queryResults: mockQueryResults,
            getRunResults: mockGetRunResults,
            deleteRun: mockDeleteRun,
            showToast: mockShowToast,
            onRunLoaded: mockOnRunLoaded
        }));

        let mockBlobConstructor = vi.spyOn(window, 'Blob');

        await act(async () => {
            await result.current.handleExportMD('run-1');
        });

        expect(mockGetRunResults).toHaveBeenCalledWith('run-1');
        expect(mockBlobConstructor).toHaveBeenCalled();
        const mdContent = mockBlobConstructor.mock.calls[0]?.[0]?.[0] || '';
        expect(mdContent).toContain('# 🛡️ Swazz API Fuzzer Report');
        expect(mdContent).toContain('CRLF injection vulnerability detected');
        expect(mdContent).toContain('Security Posture');
        expect(mdContent).toContain('### /users');

        expect(window.URL.createObjectURL).toHaveBeenCalled();
        expect(mockClick).toHaveBeenCalled();
        expect(mockAnchor.download).toContain('swazz-report-');
        expect(mockAnchor.download).toContain('.md');
        expect(mockShowToast).toHaveBeenCalledWith('Markdown downloaded', 'success');
    });

    it('correctly maps rule IDs to OWASP 2025 categories during HTML/MD exports', async () => {
        const mockRows: ResultSummary[] = [
            {
                id: 'res-bola',
                timestamp: 1718000000000,
                method: 'GET',
                endpoint: '/bola',
                resolvedPath: 'http://example.com/bola',
                status: 400,
                profile: 'RANDOM',
                duration: 50,
                payloadSize: 0,
                retries: 0,
                payloadPreview: '',
                responsePreview: 'error',
                responseSize: 5,
                analyzerFindings: [
                    {
                        ruleId: 'swazz/bola-idor',
                        level: 'error',
                        message: 'BOLA vulnerability',
                        evidence: 'evidence'
                    }
                ]
            },
            {
                id: 'res-rate-limit',
                timestamp: 1718000000000,
                method: 'POST',
                endpoint: '/rate-limit',
                resolvedPath: 'http://example.com/rate-limit',
                status: 429,
                profile: 'RANDOM',
                duration: 50,
                payloadSize: 0,
                retries: 0,
                payloadPreview: '',
                responsePreview: 'error',
                responseSize: 5,
                analyzerFindings: [
                    {
                        ruleId: 'swazz/no-rate-limit',
                        level: 'warning',
                        message: 'Rate limit vulnerability',
                        evidence: 'evidence'
                    }
                ]
            },
            {
                id: 'res-status-500',
                timestamp: 1718000000000,
                method: 'GET',
                endpoint: '/server-error',
                resolvedPath: 'http://example.com/server-error',
                status: 500,
                profile: 'RANDOM',
                duration: 50,
                payloadSize: 0,
                retries: 0,
                payloadPreview: '',
                responsePreview: 'Internal Server Error',
                responseSize: 21
            },
            {
                id: 'res-time-based-sqli',
                timestamp: 1718000000000,
                method: 'GET',
                endpoint: '/time-based-sqli',
                resolvedPath: 'http://example.com/time-based-sqli',
                status: 200,
                profile: 'RANDOM',
                duration: 50,
                payloadSize: 0,
                retries: 0,
                payloadPreview: '',
                responsePreview: 'success',
                responseSize: 7,
                analyzerFindings: [
                    {
                        ruleId: 'swazz/time-based-sqli',
                        level: 'error',
                        message: 'Time-based SQLi vulnerability',
                        evidence: 'evidence'
                    }
                ]
            }
        ];

        mockGetRunResults.mockResolvedValueOnce(mockRows);

        const { result } = renderHook(() => useRunHistory({
            runs: mockRuns,
            queryResults: mockQueryResults,
            getRunResults: mockGetRunResults,
            deleteRun: mockDeleteRun,
            showToast: mockShowToast,
            onRunLoaded: mockOnRunLoaded
        }));

        let mockBlobConstructor = vi.spyOn(window, 'Blob');

        await act(async () => {
            await result.current.handleExportMD('run-1');
        });

        const mdContent = mockBlobConstructor.mock.calls[0]?.[0]?.[0] || '';
        expect(mdContent).toContain('**OWASP API (2023):** API1:2023 Broken Object Level Authorization');
        expect(mdContent).toContain('**OWASP API (2023):** API4:2023 Unrestricted Resource Consumption');
        expect(mdContent).toContain('**OWASP API (2023):** API10:2023 Unsafe Consumption of APIs');
        expect(mdContent).toContain('**OWASP Category:** A01:2025 Broken Access Control');
        expect(mdContent).toContain('**OWASP Category:** A06:2025 Insecure Design');
        expect(mdContent).toContain('**OWASP Category:** A10:2025 Mishandling of Exceptional Conditions');
        expect(mdContent).toContain('**OWASP Category:** A05:2025 Injection');
        expect(mdContent).toContain('**CWE:** CWE-639');
        expect(mdContent).toContain('**CWE:** CWE-770');
        expect(mdContent).toContain('**CWE:** CWE-89');
        expect(mdContent).toContain('**CWE:** CWE-755');
    });

    it('maintains referential stability of getRunExecutiveSummary and export handlers across re-renders', () => {
        const { result, rerender } = renderHook(
            (props) => useRunHistory(props),
            {
                initialProps: {
                    runs: mockRuns,
                    queryResults: mockQueryResults,
                    getRunResults: mockGetRunResults,
                    deleteRun: mockDeleteRun,
                    showToast: mockShowToast,
                    onRunLoaded: mockOnRunLoaded
                }
            }
        );

        const initialGetSummary = result.current.getRunExecutiveSummary;
        const initialExportHTML = result.current.handleExportHTML;
        const initialExportMD = result.current.handleExportMD;
        const initialExport = result.current.handleExport;
        const initialLoadRun = result.current.handleLoadRun;
        const initialDeleteRun = result.current.handleDeleteRun;

        // Re-render with identical prop references
        rerender({
            runs: mockRuns,
            queryResults: mockQueryResults,
            getRunResults: mockGetRunResults,
            deleteRun: mockDeleteRun,
            showToast: mockShowToast,
            onRunLoaded: mockOnRunLoaded
        });

        expect(result.current.getRunExecutiveSummary).toBe(initialGetSummary);
        expect(result.current.handleExportHTML).toBe(initialExportHTML);
        expect(result.current.handleExportMD).toBe(initialExportMD);
        expect(result.current.handleExport).toBe(initialExport);
        expect(result.current.handleLoadRun).toBe(initialLoadRun);
        expect(result.current.handleDeleteRun).toBe(initialDeleteRun);
    });
});

describe('withFallbackNote', () => {
    it('tells the report reader why the summary is rule-based', () => {
        expect(withFallbackNote({ summary: 'Body', model: 'algorithmic-rules (local)', simulated: true, fallbackReason: 'unavailable' }))
            .toBe('Note: On-device AI (Chrome Prompt API) is not available in this browser, so a rule-based summary was used.\n\nBody');
    });

    it('leaves a summary the model wrote as is', () => {
        expect(withFallbackNote({ summary: 'Body', model: 'chrome-gemini-nano (on-device)', simulated: false })).toBe('Body');
    });
});

// The fallback taxonomy matches the backend (classifier/owasp.go, owasp_api.go, analyzer).
describe('taxonomy fallback for weak-token and deprecated-api-leak', () => {
    it('keeps weak-token under API2 with the CWE of its weakness, on any path', () => {
        for (const ep of ['/login', '/admin/session', '/config']) {
            expect(getOwaspApiCategories('swazz/weak-token', 'POST', ep)).toEqual(['API2:2023 Broken Authentication']);
        }
        expect(getCweIds('swazz/weak-token', '/admin', 'Location: Set-Cookie "sid" | Token: **** (opaque, 4 chars, ~10-symbol alphabet)')).toEqual(['CWE-331']);
        expect(getCweIds('swazz/weak-token', '/admin', 'Location: response body field "token" | Token: ey...dA (JWT access token, 120 chars)')).toEqual(['CWE-613']);
        expect(getOwaspCategories('swazz/weak-token')).toEqual(['A07:2025 Authentication Failures']);
    });

    it('maps deprecated-api-leak to A02 and CWE-1059', () => {
        expect(getOwaspCategories('swazz/deprecated-api-leak')).toEqual(['A02:2025 Security Misconfiguration']);
        expect(getOwaspApiCategories('swazz/deprecated-api-leak')).toEqual(['API9:2023 Improper Assets Management']);
        expect(getCweIds('swazz/deprecated-api-leak')).toEqual(['CWE-1059']);
    });
});

describe('taxonomy for swazz/bfla', () => {
    it('maps BFLA to API5, CWE-285 and A01 on any path', () => {
        for (const ep of ['/admin/users', '/users/{id}/roles', '/reports']) {
            expect(getOwaspApiCategories('swazz/bfla', 'GET', ep)).toEqual(['API5:2023 Broken Function Level Authorization']);
            expect(getCweIds('swazz/bfla', ep)).toEqual(['CWE-285']);
            expect(getOwaspCategories('swazz/bfla', 'GET', ep)).toEqual(['A01:2025 Broken Access Control']);
        }
    });
});
