// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, afterEach } from 'vitest';
import {
    buildAreaPath,
    buildSmoothPath,
    formatBucketLong,
    formatBucketShort,
    formatDuration,
    niceAxisMax,
    normalizeSeverity,
    parseBucketDate,
    pickTickIndices,
} from './analyticsChartUtils';

describe('analyticsChartUtils', () => {
    it('normalizeSeverity maps database levels onto UI levels', () => {
        expect(normalizeSeverity('CRITICAL')).toBe('error');
        expect(normalizeSeverity('high')).toBe('error');
        expect(normalizeSeverity('error')).toBe('error');
        expect(normalizeSeverity('medium')).toBe('warning');
        expect(normalizeSeverity('warning')).toBe('warning');
        expect(normalizeSeverity('low')).toBe('note');
        expect(normalizeSeverity('')).toBe('note');
    });

    it('formatDuration renders seconds and minutes', () => {
        expect(formatDuration(0)).toBe('0s');
        expect(formatDuration(45)).toBe('45s');
        expect(formatDuration(120)).toBe('2m');
        expect(formatDuration(187)).toBe('3m 7s');
    });

    it('niceAxisMax rounds up to a multiple of four with a floor of four', () => {
        expect(niceAxisMax(0)).toBe(4);
        expect(niceAxisMax(4)).toBe(4);
        expect(niceAxisMax(5)).toBe(8);
        expect(niceAxisMax(9)).toBe(12);
        // Every quarter step is a whole number.
        for (let v = 0; v < 200; v++) {
            expect(niceAxisMax(v) % 4).toBe(0);
            expect(niceAxisMax(v)).toBeGreaterThanOrEqual(v);
        }
    });

    it('pickTickIndices always keeps both ends and stays within bounds', () => {
        expect(pickTickIndices(0, 5)).toEqual([]);
        expect(pickTickIndices(1, 5)).toEqual([0]);
        expect(pickTickIndices(2, 0.5)).toEqual([0, 1]);
        expect(pickTickIndices(30, 5)).toEqual([0, 7, 15, 22, 29]);
        for (let n = 2; n < 60; n++) {
            for (let t = 0; t < 12; t++) {
                const ticks = pickTickIndices(n, t);
                expect(ticks[0]).toBe(0);
                expect(ticks[ticks.length - 1]).toBe(n - 1);
                expect(ticks.length).toBeLessThanOrEqual(Math.max(2, Math.min(n, t)));
                expect(new Set(ticks).size).toBe(ticks.length);
            }
        }
    });

    it('formats calendar buckets as local dates (no UTC off-by-one)', () => {
        expect(formatBucketShort('2026-07-01', '30d')).toBe(
            new Date(2026, 6, 1).toLocaleDateString([], { month: 'short', day: 'numeric' })
        );
        expect(formatBucketLong('2026-07-01', '30d')).toBe(
            new Date(2026, 6, 1).toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' })
        );
        expect(formatBucketLong('2026-03', '12m')).toBe(
            new Date(2026, 2, 1).toLocaleDateString([], { month: 'long', year: 'numeric' })
        );
        expect(formatBucketShort('2026-46', '12w')).toBe('W46');
        expect(formatBucketLong('2026-46', '12w')).toBe('Week 46, 2026');
    });

    it('falls back to the raw key for unparseable buckets', () => {
        expect(formatBucketShort('garbage', '30d')).toBe('garbage');
        expect(formatBucketLong('garbage', '12m')).toBe('garbage');
        expect(formatBucketShort('', '24h')).toBe('');
    });

    it('builds smooth line and closed area paths', () => {
        expect(buildSmoothPath([])).toBe('');
        expect(buildSmoothPath([{ x: 0, y: 5 }])).toBe('M 0 5');
        expect(buildSmoothPath([{ x: 0, y: 10 }, { x: 30, y: 0 }])).toBe('M 0 10 C 10 10, 20 0, 30 0');
        expect(buildAreaPath([{ x: 0, y: 10 }, { x: 30, y: 0 }], 50)).toBe('M 0 10 C 10 10, 20 0, 30 0 L 30 50 L 0 50 Z');
        expect(buildAreaPath([], 50)).toBe('');
    });
});

describe('parseBucketDate across time zones', () => {
    const originalTz = process.env.TZ;
    afterEach(() => {
        // Node re-reads TZ on assignment, so restoring it resets local time for later tests.
        if (originalTz === undefined) delete process.env.TZ;
        else process.env.TZ = originalTz;
    });

    const zones = [
        // zone, local hour of 2026-11-28 13:00 UTC, local date of that instant
        { tz: 'America/Los_Angeles', hour: 5, date: 28 },  // UTC-8 in November
        { tz: 'Asia/Tokyo', hour: 22, date: 28 },          // UTC+9
        { tz: 'UTC', hour: 13, date: 28 },
    ];

    for (const { tz, hour, date } of zones) {
        it(`reads offset-less 24h buckets as UTC in ${tz}`, () => {
            process.env.TZ = tz;
            const d = parseBucketDate('2026-11-28 13:00:00', '24h');
            expect(d?.getTime()).toBe(Date.UTC(2026, 10, 28, 13));
            expect(d?.getHours()).toBe(hour);
            expect(d?.getDate()).toBe(date);
            // The tooltip label is rendered from that UTC instant in local time.
            expect(formatBucketLong('2026-11-28 13:00:00', '24h')).toBe(
                new Date(Date.UTC(2026, 10, 28, 13)).toLocaleTimeString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
            );
        });

        it(`keeps calendar buckets on their own date in ${tz}`, () => {
            process.env.TZ = tz;
            const day = parseBucketDate('2026-07-01', '30d');
            expect([day?.getFullYear(), day?.getMonth(), day?.getDate()]).toEqual([2026, 6, 1]);
            const month = parseBucketDate('2026-03', '12m');
            expect([month?.getFullYear(), month?.getMonth(), month?.getDate()]).toEqual([2026, 2, 1]);
        });
    }

    it('crosses the local date line west and east of UTC', () => {
        process.env.TZ = 'America/Los_Angeles';
        expect(parseBucketDate('2026-11-28 03:00:00', '24h')?.getDate()).toBe(27);
        process.env.TZ = 'Asia/Tokyo';
        expect(parseBucketDate('2026-11-28 20:00:00', '24h')?.getDate()).toBe(29);
    });

    it('respects an explicit offset instead of adding Z', () => {
        expect(parseBucketDate('2026-11-28T13:00:00Z', '24h')?.getTime()).toBe(Date.UTC(2026, 10, 28, 13));
        expect(parseBucketDate('2026-11-28 13:00:00+02:00', '24h')?.getTime()).toBe(Date.UTC(2026, 10, 28, 11));
        expect(parseBucketDate('2026-11-28 13:00:00-0500', '24h')?.getTime()).toBe(Date.UTC(2026, 10, 28, 18));
    });

    it('returns null for unparseable 24h buckets', () => {
        expect(parseBucketDate('not a date', '24h')).toBeNull();
        expect(parseBucketDate('', '24h')).toBeNull();
    });
});
