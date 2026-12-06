// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { useState, useEffect, useMemo, useId } from 'react';
import type { CSSProperties, ReactNode } from 'react';
import { useAppStore } from '../../store/appStore.js';
import { useElementWidth } from '../../hooks/useElementWidth.js';
import {
    type AnalyticsPeriod,
    type UiSeverity,
    buildAreaPath,
    buildSmoothPath,
    formatBucketLong,
    formatBucketShort,
    formatDuration,
    niceAxisMax,
    normalizeSeverity,
    pickTickIndices,
} from './analyticsChartUtils.js';

interface Props {
    projectId?: string;
}

interface ScanStats {
    total: number;
    completed: number;
    failed: number;
    avgDuration: number;
}

interface ScanHistoryItem {
    date: string;
    count: number;
    completed_count: number;
    failed_count: number;
}

interface FindingStatItem {
    severity: string;
    category: string;
    count: number;
}

interface FindingHistoryItem {
    date: string;
    severity: string;
    count: number;
}

interface Runner {
    name: string;
    isShared: boolean;
    isBusy: boolean;
}

interface RunnerMetrics {
    totalConnected: number;
    totalBusy: number;
    utilization: number;
    runners: Runner[];
}

interface AnalyticsData {
    scanStats: ScanStats;
    scanHistory: ScanHistoryItem[];
    findingsStats: FindingStatItem[];
    findingsHistory: FindingHistoryItem[];
    runnerMetrics: RunnerMetrics;
}

const PROXY_URL = (import.meta.env.VITE_PROXY_URL || '').replace(/\/$/, '');

const PRETTY_CATEGORIES: Record<string, string> = {
    'swazz/sensitive-data-leak': 'Sensitive Data Leak',
    'swazz/sql-injection': 'SQL Injection',
    'swazz/xss': 'Cross-Site Scripting',
    'swazz/path-traversal': 'Path Traversal',
    'swazz/command-injection': 'Command Injection',
    'swazz/ssti': 'SSTI',
    'swazz/xxe': 'XXE Injection',
    'swazz/cors': 'CORS Policy',
    'swazz/crlf-injection': 'CRLF Injection',
    'swazz/open-redirect': 'Open Redirect',
    'swazz/timing-attack': 'Timing Attack',
    'swazz/sensitive-headers': 'Sensitive Headers',
    'swazz/sensitive-query-params': 'Sensitive Query Params',
    'swazz/bola': 'BOLA Vulnerability',
    'swazz/similarity': 'Response Similarity',
    'swazz/reflected-xss': 'Reflected XSS',
    'swazz/bola-idor': 'BOLA IDOR',
    'swazz/bfla': 'BFLA',
    'swazz/sql-error-leak': 'SQL Error Leak',
    'swazz/cmdi-leak': 'Command Injection Leak',
    'swazz/ssti-leak': 'SSTI Leak',
    'swazz/path-traversal-leak': 'Path Traversal Leak',
    'swazz/cors-misconfig': 'CORS Misconfiguration',
    'swazz/no-rate-limit': 'Missing Rate Limit',
    'swazz/unauthorized-access': 'Unauthorized Access',
    'swazz/csp-missing': 'Missing CSP Header',
    'swazz/csp-unsafe-directive': 'Unsafe CSP Directive',
    'swazz/hsts-missing': 'Missing HSTS Header',
    'swazz/hsts-insecure': 'Insecure HSTS Configuration',
    'swazz/x-frame-options-missing': 'Missing Clickjacking Protection',
    'swazz/x-frame-options-insecure': 'Insecure X-Frame-Options',
    'swazz/x-content-type-options-missing': 'Missing MIME Sniffing Protection',
    'swazz/x-content-type-options-insecure': 'Insecure X-Content-Type-Options',
    'swazz/server-header-leak': 'Server Header Version Leak',
    'swazz/x-powered-by-leak': 'X-Powered-By Header Leak',
    'swazz/x-aspnet-version-leak': 'X-AspNet-Version Header Leak',
    'swazz/custom-auth-leak': 'Custom Auth Leak',
    'swazz/header-injection': 'HTTP Header Injection',
    'swazz/null-pointer-exception': 'Null Pointer Exception',
    'swazz/oob-interaction': 'Out-of-Band Interaction',
    'swazz/rce-leak': 'Remote Code Execution Leak',
    'swazz/response-size-anomaly': 'Response Size Anomaly',
    'swazz/stack-trace-leak': 'Stack Trace Leak',
    'swazz/time-based-cmdi': 'Time-based Command Injection',
    'swazz/time-based-sqli': 'Time-based SQL Injection',
    'swazz/xxe-leak': 'XXE Leak',
    'swazz/tenant-isolation-bypass': 'Tenant Isolation Bypass'
};

const getPrettyCategory = (name: string) => {
    return PRETTY_CATEGORIES[name] || name.replace(/^swazz\//, '');
};

const PERIODS: readonly AnalyticsPeriod[] = ['24h', '30d', '12w', '12m'];

const PERIOD_LABELS: Record<AnalyticsPeriod, string> = {
    '24h': 'Last 24 hours',
    '30d': 'Last 30 days',
    '12w': 'Last 12 weeks',
    '12m': 'Last 12 months',
};

const SEVERITY_LABELS: Record<UiSeverity, string> = {
    error: 'Error',
    warning: 'Warning',
    note: 'Note',
};

/** Width used until the chart container has been measured. */
const CHART_FALLBACK_WIDTH = 600;
/** Half of the tooltip's CSS max-width (200px), used to keep it inside the chart horizontally. */
const TOOLTIP_HALF_WIDTH = 100;
/** Below this y (px) the tooltip flips under the point instead of above it. */
const TOOLTIP_FLIP_Y = 84;

const DONUT_RADIUS = 35;

type IconName = 'scans' | 'findings' | 'clock' | 'runners' | 'folder' | 'chart' | 'shield' | 'plug' | 'alert';

/** Stroke icons in the same 24px Lucide style used across the dashboard. */
function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
    const common = {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round' as const,
        strokeLinejoin: 'round' as const,
        'aria-hidden': true,
    };
    switch (name) {
        case 'scans':
            return (
                <svg {...common}>
                    <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>
                </svg>
            );
        case 'findings':
        case 'alert':
            return (
                <svg {...common}>
                    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
                    <line x1="12" y1="9" x2="12" y2="13"></line>
                    <line x1="12" y1="17" x2="12.01" y2="17"></line>
                </svg>
            );
        case 'clock':
            return (
                <svg {...common}>
                    <circle cx="12" cy="12" r="10"></circle>
                    <polyline points="12 6 12 12 16 14"></polyline>
                </svg>
            );
        case 'runners':
            return (
                <svg {...common}>
                    <rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect>
                    <rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect>
                    <line x1="6" y1="6" x2="6.01" y2="6"></line>
                    <line x1="6" y1="18" x2="6.01" y2="18"></line>
                </svg>
            );
        case 'folder':
            return (
                <svg {...common}>
                    <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                </svg>
            );
        case 'chart':
            return (
                <svg {...common}>
                    <line x1="18" y1="20" x2="18" y2="10"></line>
                    <line x1="12" y1="20" x2="12" y2="4"></line>
                    <line x1="6" y1="20" x2="6" y2="14"></line>
                </svg>
            );
        case 'shield':
            return (
                <svg {...common}>
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                    <polyline points="9 12 11 14 15 10"></polyline>
                </svg>
            );
        case 'plug':
            return (
                <svg {...common}>
                    <path d="M12 22v-5"></path>
                    <path d="M9 8V2"></path>
                    <path d="M15 8V2"></path>
                    <path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8z"></path>
                </svg>
            );
    }
}

function EmptyState({ icon, title, message, tone = 'muted', page = false }: {
    icon: IconName;
    title?: string;
    message: string;
    tone?: 'muted' | 'error';
    page?: boolean;
}) {
    return (
        <div className={`analytics-empty-state${page ? ' analytics-empty-state-page' : ''}${tone === 'error' ? ' analytics-error' : ''}`}>
            <div className="analytics-empty-icon">
                <Icon name={icon} size={page ? 24 : 20} />
            </div>
            {title && <h3 className="analytics-empty-title">{title}</h3>}
            <p className="analytics-empty-text">{message}</p>
        </div>
    );
}

function KpiCard({ title, icon, value, children }: {
    title: string;
    icon: IconName;
    value: string;
    children: ReactNode;
}) {
    return (
        <div className="analytics-card kpi-card">
            <div className="kpi-header">
                <span className="kpi-title">{title}</span>
                <span className="kpi-icon"><Icon name={icon} /></span>
            </div>
            <div className="kpi-value">{value}</div>
            <div className="kpi-subtext">{children}</div>
        </div>
    );
}

function AnalyticsSkeleton() {
    return (
        <div className="analytics-dashboard" aria-busy="true">
            <span className="visually-hidden" role="status">Loading project analytics...</span>
            <div className="analytics-page-header">
                <div className="analytics-skeleton analytics-skeleton-title" />
            </div>
            <div className="analytics-kpi-grid">
                {[0, 1, 2, 3].map(i => (
                    <div key={i} className="analytics-card kpi-card analytics-skeleton-card" aria-hidden="true">
                        <div className="analytics-skeleton analytics-skeleton-line-sm" />
                        <div className="analytics-skeleton analytics-skeleton-value" />
                        <div className="analytics-skeleton analytics-skeleton-line" />
                    </div>
                ))}
            </div>
            <div className="analytics-chart-row" aria-hidden="true">
                <div className="analytics-card"><div className="analytics-skeleton analytics-skeleton-chart" /></div>
                <div className="analytics-card"><div className="analytics-skeleton analytics-skeleton-chart" /></div>
            </div>
        </div>
    );
}

function ScanTrendChart({ scanHistory, findingsHistory, period }: {
    scanHistory: ScanHistoryItem[];
    findingsHistory: FindingHistoryItem[];
    period: AnalyticsPeriod;
}) {
    const [containerRef, width] = useElementWidth<HTMLDivElement>(CHART_FALLBACK_WIDTH);
    const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
    const gradientId = `analytics-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`;

    const chart = useMemo(() => {
        if (scanHistory.length === 0) return null;
        const height = width < 480 ? 200 : 240;
        const pad = { top: 12, right: 40, bottom: 28, left: 40 };
        const plotW = Math.max(1, width - pad.left - pad.right);
        const plotH = height - pad.top - pad.bottom;
        const baseline = pad.top + plotH;

        // Total findings per bucket, ignoring severity.
        const findingsByDate: Record<string, number> = {};
        for (const item of findingsHistory) {
            findingsByDate[item.date] = (findingsByDate[item.date] || 0) + item.count;
        }

        const maxScans = niceAxisMax(Math.max(...scanHistory.map(d => d.count)));
        const maxFindings = niceAxisMax(Math.max(...scanHistory.map(d => findingsByDate[d.date] || 0)));
        const n = scanHistory.length;

        const points = scanHistory.map((d, i) => {
            const x = n > 1 ? pad.left + (i * plotW) / (n - 1) : pad.left + plotW / 2;
            const findingsCount = findingsByDate[d.date] || 0;
            return {
                x,
                y: baseline - (d.count / maxScans) * plotH,
                yFindings: baseline - (findingsCount / maxFindings) * plotH,
                raw: d,
                findingsCount,
            };
        });

        const scanXY = points.map(p => ({ x: p.x, y: p.y }));
        const findingsXY = points.map(p => ({ x: p.x, y: p.yFindings }));

        return {
            width,
            height,
            pad,
            baseline,
            points,
            colW: n > 1 ? plotW / (n - 1) : plotW,
            scanPath: buildSmoothPath(scanXY),
            scanArea: buildAreaPath(scanXY, baseline),
            findingsPath: buildSmoothPath(findingsXY),
            findingsArea: buildAreaPath(findingsXY, baseline),
            yTicks: [0, 1, 2, 3, 4].map(i => ({
                y: pad.top + (i * plotH) / 4,
                scans: maxScans - (i * maxScans) / 4,
                findings: maxFindings - (i * maxFindings) / 4,
            })),
            xTicks: pickTickIndices(n, plotW / 80),
        };
    }, [scanHistory, findingsHistory, width]);

    const hovered = chart && hoveredIndex !== null ? chart.points[hoveredIndex] : undefined;
    const showAllDots = !!chart && chart.points.length <= 12;

    let tooltipStyle: CSSProperties | undefined;
    let tooltipBelow = false;
    if (chart && hovered) {
        const top = Math.min(hovered.y, hovered.yFindings);
        tooltipBelow = top < TOOLTIP_FLIP_Y;
        const x = chart.width > TOOLTIP_HALF_WIDTH * 2
            ? Math.min(Math.max(hovered.x, TOOLTIP_HALF_WIDTH), chart.width - TOOLTIP_HALF_WIDTH)
            : chart.width / 2;
        const y = tooltipBelow ? Math.max(hovered.y, hovered.yFindings) : top;
        tooltipStyle = { '--tooltip-x': `${x}px`, '--tooltip-y': `${y}px` } as CSSProperties;
    }

    return (
        <div className="trend-chart" ref={containerRef}>
            {chart ? (
                <>
                    <svg
                        className="svg-chart"
                        width={chart.width}
                        height={chart.height}
                        viewBox={`0 0 ${chart.width} ${chart.height}`}
                        role="img"
                        aria-label={`Scans and findings, ${PERIOD_LABELS[period].toLowerCase()}`}
                        onMouseLeave={() => setHoveredIndex(null)}
                    >
                        <defs>
                            <linearGradient id={`${gradientId}-scans`} x1="0" y1="0" x2="0" y2="1">
                                <stop offset="0%" className="chart-stop-scans" stopOpacity="0.22" />
                                <stop offset="100%" className="chart-stop-scans" stopOpacity="0" />
                            </linearGradient>
                            <linearGradient id={`${gradientId}-findings`} x1="0" y1="0" x2="0" y2="1">
                                <stop offset="0%" className="chart-stop-findings" stopOpacity="0.16" />
                                <stop offset="100%" className="chart-stop-findings" stopOpacity="0" />
                            </linearGradient>
                        </defs>

                        {/* Horizontal grid and both y-axes */}
                        {chart.yTicks.map((t, i) => (
                            <g key={i}>
                                <line
                                    x1={chart.pad.left}
                                    y1={t.y}
                                    x2={chart.width - chart.pad.right}
                                    y2={t.y}
                                    className={i === chart.yTicks.length - 1 ? 'svg-grid-line svg-grid-baseline' : 'svg-grid-line'}
                                />
                                <text x={chart.pad.left - 8} y={t.y + 4} textAnchor="end" className="chart-axis-text">
                                    {t.scans}
                                </text>
                                <text x={chart.width - chart.pad.right + 8} y={t.y + 4} textAnchor="start" className="chart-axis-text-findings">
                                    {t.findings}
                                </text>
                            </g>
                        ))}

                        {/* X-axis labels */}
                        {chart.xTicks.map(i => (
                            <text key={i} x={chart.points[i].x} y={chart.height - 8} textAnchor="middle" className="chart-axis-text">
                                {formatBucketShort(chart.points[i].raw.date, period)}
                            </text>
                        ))}

                        {hovered && (
                            <line x1={hovered.x} y1={chart.pad.top} x2={hovered.x} y2={chart.baseline} className="chart-crosshair" />
                        )}

                        {/* Findings first so the scans line stays on top where they overlap */}
                        <path d={chart.findingsArea} fill={`url(#${gradientId}-findings)`} />
                        <path d={chart.findingsPath} className="svg-line-path-findings" />
                        <path d={chart.scanArea} fill={`url(#${gradientId}-scans)`} />
                        <path d={chart.scanPath} className="svg-line-path" />

                        {chart.points.map((pt, i) => (showAllDots || i === hoveredIndex) && (
                            <g key={`dots-${i}`} className={i === hoveredIndex ? 'chart-dots active' : 'chart-dots'}>
                                <circle cx={pt.x} cy={pt.yFindings} r={i === hoveredIndex ? 4.5 : 3} className="chart-dot chart-dot-findings" />
                                <circle cx={pt.x} cy={pt.y} r={i === hoveredIndex ? 4.5 : 3} className="chart-dot chart-dot-scans" />
                            </g>
                        ))}

                        {/* Invisible per-bucket hit columns drive hover (mouse) and tap (touch) */}
                        {chart.points.map((pt, i) => (
                            <rect
                                key={`hit-${i}`}
                                x={pt.x - chart.colW / 2}
                                y={chart.pad.top}
                                width={chart.colW}
                                height={chart.baseline - chart.pad.top}
                                className="chart-hit-area"
                                onMouseEnter={() => setHoveredIndex(i)}
                                onClick={() => setHoveredIndex(i)}
                            />
                        ))}
                    </svg>

                    {/* Screen-reader / keyboard alternative to the hover-only chart */}
                    <table className="visually-hidden">
                        <caption>Scans and findings, {PERIOD_LABELS[period].toLowerCase()}</caption>
                        <thead>
                            <tr>
                                <th scope="col">Date</th>
                                <th scope="col">Scans</th>
                                <th scope="col">Succeeded</th>
                                <th scope="col">Failed</th>
                                <th scope="col">Findings</th>
                            </tr>
                        </thead>
                        <tbody>
                            {chart.points.map((pt, i) => (
                                <tr key={i}>
                                    <th scope="row">{formatBucketLong(pt.raw.date, period)}</th>
                                    <td>{pt.raw.count}</td>
                                    <td>{pt.raw.completed_count}</td>
                                    <td>{pt.raw.failed_count}</td>
                                    <td>{pt.findingsCount}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>

                    {hovered && (
                        <div className={`chart-tooltip-group${tooltipBelow ? ' below' : ''}`} style={tooltipStyle} aria-hidden="true">
                            <div className="chart-tooltip-date">{formatBucketLong(hovered.raw.date, period)}</div>
                            <div className="chart-tooltip-row">
                                <span className="chart-legend-swatch scans" aria-hidden="true" />
                                <span>Scans</span>
                                <strong className="chart-tooltip-value">{hovered.raw.count}</strong>
                            </div>
                            <div className="chart-tooltip-sub">
                                {hovered.raw.completed_count} succeeded · {hovered.raw.failed_count} failed
                            </div>
                            <div className="chart-tooltip-row">
                                <span className="chart-legend-swatch findings" aria-hidden="true" />
                                <span>Findings</span>
                                <strong className="chart-tooltip-value">{hovered.findingsCount}</strong>
                            </div>
                        </div>
                    )}
                </>
            ) : (
                <EmptyState icon="chart" message="No scan history recorded in the selected period." />
            )}
        </div>
    );
}

export function AnalyticsDashboard({ projectId }: Props) {
    const activeProject = useAppStore(state => state.activeProject);
    const targetProjectId = projectId || activeProject?.id;

    const [period, setPeriod] = useState<AnalyticsPeriod>('30d');
    const [data, setData] = useState<AnalyticsData | null>(null);
    const [isLoading, setIsLoading] = useState<boolean>(true);
    const [error, setError] = useState<string | null>(null);

    useEffect(() => {
        if (!targetProjectId) {
            setIsLoading(false);
            return;
        }

        let isMounted = true;
        const fetchAnalytics = async () => {
            setIsLoading(true);
            setError(null);
            try {
                const token = typeof localStorage !== 'undefined' && localStorage ? localStorage.getItem('swazz_token') : null;
                const headers: Record<string, string> = {};
                if (token) {
                    headers['Authorization'] = `Bearer ${token}`;
                }
                const res = await fetch(`${PROXY_URL}/api/projects/${targetProjectId}/analytics?period=${period}`, { headers });
                if (!res.ok) {
                    throw new Error(`Failed to load analytics: ${res.statusText}`);
                }
                const json = await res.json();
                if (isMounted) {
                    setData(json);
                }
            } catch (err: any) {
                if (isMounted) {
                    setError(err.message || 'Unknown error fetching analytics');
                }
            } finally {
                if (isMounted) {
                    setIsLoading(false);
                }
            }
        };

        fetchAnalytics();

        return () => {
            isMounted = false;
        };
    }, [targetProjectId, period]);

    // Derived statistics calculations
    const totalFindings = useMemo(() => {
        if (!data?.findingsStats) return 0;
        return data.findingsStats.reduce((sum, item) => sum + item.count, 0);
    }, [data]);

    const severityBreakdown = useMemo(() => {
        const counts = { error: 0, warning: 0, note: 0 };
        if (!data?.findingsStats) return counts;
        data.findingsStats.forEach(item => {
            const s = normalizeSeverity(item.severity);
            counts[s] += item.count;
        });
        return counts;
    }, [data]);

    const topCategories = useMemo(() => {
        if (!data?.findingsStats) return [];
        const cats: Record<string, { count: number; maxSeverity: UiSeverity }> = {};
        const levelOrder = { error: 3, warning: 2, note: 1 };
        data.findingsStats.forEach(item => {
            const cat = item.category;
            const current = cats[cat] || { count: 0, maxSeverity: 'note' };
            current.count += item.count;

            // promote severity if higher
            const itemSeverity = normalizeSeverity(item.severity);
            if (levelOrder[itemSeverity] > levelOrder[current.maxSeverity]) {
                current.maxSeverity = itemSeverity;
            }
            cats[cat] = current;
        });
        return Object.entries(cats)
            .map(([category, info]) => ({
                category,
                count: info.count,
                maxSeverity: info.maxSeverity
            }))
            .sort((a, b) => b.count - a.count)
            .slice(0, 5);
    }, [data]);

    // SVG donut segment calculations
    const donutSegments = useMemo(() => {
        const total = severityBreakdown.error + severityBreakdown.warning + severityBreakdown.note;
        const circumference = 2 * Math.PI * DONUT_RADIUS;
        if (total === 0) return [];

        const order: UiSeverity[] = ['error', 'warning', 'note'];
        let accumulatedLength = 0;
        return order
            .filter(key => severityBreakdown[key] > 0)
            .map(key => {
                const length = circumference * (severityBreakdown[key] / total);
                const segment = {
                    key,
                    dashArray: `${length} ${circumference - length}`,
                    dashOffset: -accumulatedLength,
                };
                accumulatedLength += length;
                return segment;
            });
    }, [severityBreakdown]);

    if (!targetProjectId) {
        return (
            <EmptyState
                page
                icon="folder"
                title="No Active Project"
                message="Select or create a project to view its analytics dashboard."
            />
        );
    }

    if (isLoading) {
        return <AnalyticsSkeleton />;
    }

    if (error || !data) {
        return (
            <EmptyState
                page
                tone="error"
                icon="alert"
                title="Failed to Load Analytics"
                message={error || 'An unexpected error occurred.'}
            />
        );
    }

    const { scanStats, runnerMetrics } = data;
    const maxCategoryCount = Math.max(...topCategories.map(c => c.count), 1);

    return (
        <div className="analytics-dashboard">
            <header className="analytics-page-header">
                <h2 className="analytics-page-title">Analytics</h2>
                <p className="analytics-page-subtitle">Scan activity, findings and runner health for this project.</p>
            </header>

            {/* KPI tiles */}
            <section className="analytics-kpi-grid" aria-label="Key metrics">
                <KpiCard title="Total Scans" icon="scans" value={scanStats.total.toLocaleString()}>
                    <span className="kpi-stat kpi-stat-success">{scanStats.completed.toLocaleString()}</span> completed
                    <span className="kpi-sep" aria-hidden="true">·</span>
                    <span className="kpi-stat kpi-stat-error">{scanStats.failed.toLocaleString()}</span> failed
                </KpiCard>
                <KpiCard title="Total Findings" icon="findings" value={totalFindings.toLocaleString()}>
                    <span className="kpi-stat kpi-stat-error">{severityBreakdown.error}</span> errors
                    <span className="kpi-sep" aria-hidden="true">·</span>
                    <span className="kpi-stat kpi-stat-warning">{severityBreakdown.warning}</span> warnings
                </KpiCard>
                <KpiCard title="Avg Scan Time" icon="clock" value={formatDuration(scanStats.avgDuration)}>
                    Across all completed runs
                </KpiCard>
                <KpiCard title="Runner Utilization" icon="runners" value={`${runnerMetrics.utilization.toFixed(1)}%`}>
                    <span className="kpi-stat">{runnerMetrics.totalBusy}</span> busy /{' '}
                    <span className="kpi-stat">{runnerMetrics.totalConnected}</span> connected
                </KpiCard>
            </section>

            {/* Row 1: scan/findings trend and severity split */}
            <div className="analytics-chart-row">
                <section className="analytics-card chart-card">
                    <div className="chart-card-header">
                        <div className="chart-card-heading">
                            <h3 className="chart-card-title">Scans &amp; Findings</h3>
                            <p className="chart-card-subtitle">{PERIOD_LABELS[period]}</p>
                        </div>
                        <div className="period-selector" role="group" aria-label="History period">
                            {PERIODS.map(p => (
                                <button
                                    key={p}
                                    type="button"
                                    className={`period-btn ${period === p ? 'active' : ''}`}
                                    aria-pressed={period === p}
                                    onClick={() => setPeriod(p)}
                                >
                                    {p}
                                </button>
                            ))}
                        </div>
                    </div>
                    <ul className="chart-legend" aria-label="Chart legend">
                        <li><span className="chart-legend-swatch scans" aria-hidden="true" />Scans <span className="chart-legend-axis">(left axis)</span></li>
                        <li><span className="chart-legend-swatch findings" aria-hidden="true" />Findings <span className="chart-legend-axis">(right axis)</span></li>
                    </ul>
                    <ScanTrendChart
                        key={`${targetProjectId}-${period}`}
                        scanHistory={data.scanHistory || []}
                        findingsHistory={data.findingsHistory || []}
                        period={period}
                    />
                </section>

                <section className="analytics-card chart-card">
                    <div className="chart-card-heading">
                        <h3 className="chart-card-title">Severity Breakdown</h3>
                        <p className="chart-card-subtitle">All findings in this project</p>
                    </div>
                    <div className="donut-layout">
                        <svg className="svg-donut" viewBox="0 0 100 100" role="img" aria-label={`${totalFindings} findings by severity`}>
                            <circle cx="50" cy="50" r={DONUT_RADIUS} className="svg-donut-track" />
                            <g transform="rotate(-90 50 50)">
                                {donutSegments.map(seg => (
                                    <circle
                                        key={seg.key}
                                        cx="50"
                                        cy="50"
                                        r={DONUT_RADIUS}
                                        className={`svg-donut-segment donut-segment-${seg.key}`}
                                        strokeDasharray={seg.dashArray}
                                        strokeDashoffset={seg.dashOffset}
                                    />
                                ))}
                            </g>
                            <text x="50" y="50" textAnchor="middle" className="donut-center-text">
                                {totalFindings.toLocaleString()}
                            </text>
                            <text x="50" y="62" textAnchor="middle" className="donut-center-label">
                                Findings
                            </text>
                        </svg>
                        <ul className="severity-legend">
                            {(['error', 'warning', 'note'] as const).map(key => (
                                <li key={key} className="severity-legend-row">
                                    <span className={`severity-legend-swatch ${key}`} aria-hidden="true" />
                                    <span className="severity-legend-label">{SEVERITY_LABELS[key]}</span>
                                    <span className="severity-legend-count">{severityBreakdown[key].toLocaleString()}</span>
                                    <span className="severity-legend-pct">
                                        {totalFindings > 0 ? `${Math.round((severityBreakdown[key] / totalFindings) * 100)}%` : '—'}
                                    </span>
                                </li>
                            ))}
                        </ul>
                    </div>
                </section>
            </div>

            {/* Row 2: top categories and runners */}
            <div className="analytics-grid-two-col">
                <section className="analytics-card chart-card">
                    <div className="chart-card-heading">
                        <h3 className="chart-card-title">Top Vulnerability Categories</h3>
                        <p className="chart-card-subtitle">Bar color shows the highest severity seen</p>
                    </div>
                    {topCategories.length > 0 ? (
                        <ol className="category-bars">
                            {topCategories.map(cat => (
                                <li key={cat.category} className="category-bar-row">
                                    <div className="category-bar-meta">
                                        <span className="bar-label-text" title={cat.category}>{getPrettyCategory(cat.category)}</span>
                                        <span className="bar-value-text">{cat.count.toLocaleString()}</span>
                                    </div>
                                    <div className="svg-bar-bg">
                                        <div
                                            className={`svg-bar-fill svg-bar-fill-${cat.maxSeverity}`}
                                            style={{ '--bar-width': `${(cat.count / maxCategoryCount) * 100}%` } as CSSProperties}
                                            title={`Highest severity: ${SEVERITY_LABELS[cat.maxSeverity]}`}
                                        />
                                    </div>
                                </li>
                            ))}
                        </ol>
                    ) : (
                        <EmptyState icon="shield" message="No findings detected for this project." />
                    )}
                </section>

                <section className="analytics-card chart-card">
                    <div className="chart-card-heading">
                        <h3 className="chart-card-title">Active Runner Status</h3>
                        <p className="chart-card-subtitle">Runners connected to this workspace right now</p>
                    </div>
                    {runnerMetrics.runners && runnerMetrics.runners.length > 0 ? (
                        <ul className="runners-list-container">
                            {runnerMetrics.runners.map((r, i) => (
                                <li key={i} className="runner-row">
                                    <div className="runner-info-left">
                                        <span className={`runner-status-dot ${r.isBusy ? 'busy' : 'idle'}`} aria-hidden="true" />
                                        <span className="runner-name-text">{r.name}</span>
                                        <span className={`runner-tag-badge ${r.isShared ? 'shared' : 'private'}`}>
                                            {r.isShared ? 'Shared' : 'Private'}
                                        </span>
                                    </div>
                                    <span className={`runner-status-text ${r.isBusy ? 'busy' : 'idle'}`}>
                                        {r.isBusy ? 'Fuzzing' : 'Idle'}
                                    </span>
                                </li>
                            ))}
                        </ul>
                    ) : (
                        <EmptyState icon="plug" message="No runners currently connected." />
                    )}
                </section>
            </div>
        </div>
    );
}
