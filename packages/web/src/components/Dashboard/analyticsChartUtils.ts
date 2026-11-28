// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

/** Pure formatting and geometry helpers for the Analytics dashboard charts. */

export type AnalyticsPeriod = '24h' | '30d' | '12w' | '12m';

export type UiSeverity = 'error' | 'warning' | 'note';

/** Map database severity levels onto the three UI levels. */
export function normalizeSeverity(severity: string): UiSeverity {
    const s = (severity || '').toLowerCase();
    if (s === 'high' || s === 'critical' || s === 'error') return 'error';
    if (s === 'medium' || s === 'warning') return 'warning';
    return 'note';
}

export function formatDuration(seconds: number): string {
    if (!seconds) return '0s';
    if (seconds < 60) return `${seconds}s`;
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
}

/**
 * Round an axis maximum up so that four equal steps land on whole numbers
 * (e.g. 9 → 12, 5 → 8). Never below 4, so an all-zero series still has a scale.
 */
export function niceAxisMax(value: number): number {
    return Math.max(4, Math.ceil(value / 4) * 4);
}

/** A trailing `Z` or `±HH:MM` / `±HHMM` offset on an ISO-ish timestamp. */
const TZ_SUFFIX = /(?:[zZ]|[+-]\d{2}:?\d{2})$/;

/**
 * Parse a history bucket key into a Date.
 *
 * - `24h` keys are instants: the edge groups by
 *   `strftime('%Y-%m-%d %H:00:00', created_at)` over UTC timestamps, so a key
 *   without an explicit offset is read as UTC and then shown in local time.
 * - Calendar keys (`YYYY-MM-DD`, `YYYY-MM`) are labels, not instants: they are
 *   built from their parts as a local date rather than `new Date(str)`, which
 *   reads them as UTC midnight and shows the previous day west of Greenwich.
 */
export function parseBucketDate(dateStr: string, period: AnalyticsPeriod): Date | null {
    if (period === '24h') {
        const iso = dateStr.trim().replace(' ', 'T');
        const d = new Date(TZ_SUFFIX.test(iso) ? iso : `${iso}Z`);
        return isNaN(d.getTime()) ? null : d;
    }
    const m = /^(\d{4})-(\d{2})(?:-(\d{2}))?$/.exec(dateStr);
    if (!m) return null;
    return new Date(Number(m[1]), Number(m[2]) - 1, m[3] ? Number(m[3]) : 1);
}

/** Long label used in the chart tooltip. */
export function formatBucketLong(dateStr: string, period: AnalyticsPeriod): string {
    if (!dateStr) return '';
    if (period === '12w') {
        const parts = dateStr.split('-');
        return parts.length === 2 ? `Week ${parts[1]}, ${parts[0]}` : dateStr;
    }
    const d = parseBucketDate(dateStr, period);
    if (!d) return dateStr;
    if (period === '24h') {
        return d.toLocaleTimeString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    }
    if (period === '12m') {
        return d.toLocaleDateString([], { month: 'long', year: 'numeric' });
    }
    return d.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
}

/** Compact label used on the chart's x-axis. */
export function formatBucketShort(dateStr: string, period: AnalyticsPeriod): string {
    if (!dateStr) return '';
    if (period === '12w') {
        const parts = dateStr.split('-');
        return parts.length === 2 ? `W${parts[1]}` : dateStr;
    }
    const d = parseBucketDate(dateStr, period);
    if (!d) return dateStr;
    if (period === '24h') {
        return d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
    }
    if (period === '12m') {
        return d.toLocaleDateString([], { month: 'short' });
    }
    return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

/**
 * Pick up to `maxTicks` evenly spaced indices out of `count` points,
 * always including the first and the last one.
 */
export function pickTickIndices(count: number, maxTicks: number): number[] {
    if (count <= 0) return [];
    if (count === 1) return [0];
    const ticks = Math.max(2, Math.min(count, Math.floor(maxTicks)));
    const out = new Set<number>();
    for (let i = 0; i < ticks; i++) {
        out.add(Math.round((i * (count - 1)) / (ticks - 1)));
    }
    return [...out].sort((a, b) => a - b);
}

export interface XY {
    x: number;
    y: number;
}

/** Smooth line through the points using horizontal-tangent cubic Béziers. */
export function buildSmoothPath(points: XY[]): string {
    if (points.length === 0) return '';
    let d = `M ${points[0].x} ${points[0].y}`;
    for (let i = 0; i < points.length - 1; i++) {
        const p0 = points[i];
        const p1 = points[i + 1];
        const dx = (p1.x - p0.x) / 3;
        d += ` C ${p0.x + dx} ${p0.y}, ${p1.x - dx} ${p1.y}, ${p1.x} ${p1.y}`;
    }
    return d;
}

/** Close a line path down to the baseline so it can be filled as an area. */
export function buildAreaPath(points: XY[], baselineY: number): string {
    if (points.length === 0) return '';
    const line = buildSmoothPath(points);
    return `${line} L ${points[points.length - 1].x} ${baselineY} L ${points[0].x} ${baselineY} Z`;
}
