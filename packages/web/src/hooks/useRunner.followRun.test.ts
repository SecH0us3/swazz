// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// A scan must end on the dashboard however it ends: an error event in any shape, the stream
// dropping, or the scan going quiet. It must never be left looking like it is still running.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { followRun, RUN_STALL_AFTER_MS, RUN_STATUS_CHECK_MS, RUN_MAX_RECONNECTS, RUN_STREAM_GRACE_MS } from './useRunner.js';
import { useAppStore } from '../store/appStore.js';

class FakeSocket {
    static instances: FakeSocket[] = [];
    static OPEN = 1;
    static CLOSED = 3;
    readyState = 1;
    onmessage: ((e: { data: string }) => void) | null = null;
    onclose: (() => void) | null = null;
    onerror: (() => void) | null = null;
    onopen: (() => void) | null = null;
    constructor(public url: string) { FakeSocket.instances.push(this); }
    send = vi.fn();
    close = vi.fn(() => { this.readyState = 3; });
    emit(msg: unknown) { this.onmessage?.({ data: JSON.stringify(msg) }); }
    drop() { this.readyState = 3; this.onclose?.(); }
    open() { this.onopen?.(); }
}

const status = (body: unknown, ok = true) => vi.fn().mockResolvedValue({ ok, status: ok ? 200 : 500, json: async () => body });

describe('followRun', () => {
    let handlers: { onResult: any; onComplete: any; onError: any };
    let wsRef: { current: WebSocket | null };

    beforeEach(() => {
        vi.useFakeTimers();
        FakeSocket.instances = [];
        vi.stubGlobal('WebSocket', FakeSocket);
        vi.stubGlobal('fetch', status({ scan: { status: 'dispatched' } }));
        handlers = { onResult: vi.fn(), onComplete: vi.fn(), onError: vi.fn() };
        wsRef = { current: null };
        useAppStore.setState({ isRunning: true, isPaused: false, isQueued: false, scanIssue: null, runWarnings: { count: 0, recent: [] }, runStalled: false, stats: null });
    });

    afterEach(() => {
        vi.useRealTimers();
        vi.unstubAllGlobals();
    });

    const socket = () => FakeSocket.instances.at(-1)!;

    it('ends the scan on a runner error and says why, with a hint', () => {
        followRun('r1', '', handlers, wsRef);
        socket().emit({ type: 'error', data: { message: 'could not connect to the MCP server: SSE connection failed with status 401' } });

        const state = useAppStore.getState();
        expect(state.isRunning).toBe(false);
        expect(state.scanIssue).toMatchObject({ level: 'error', title: 'The scan failed' });
        expect(state.scanIssue?.details[0]).toContain('status 401');
        expect(state.scanIssue?.hint?.action?.tab).toBe('project_settings');
        expect(handlers.onError).toHaveBeenCalledWith(expect.stringContaining('status 401'));
        expect(socket().close).toHaveBeenCalled();
    });

    // What production sent before this change: the scan stayed "running" forever.
    it('ends the scan on an untyped runner error from an older coordinator', () => {
        followRun('r1', '', handlers, wsRef);
        socket().emit({ error: 'failed to connect to MCP server: SSE connection failed with status 401' });
        expect(useAppStore.getState().isRunning).toBe(false);
        expect(handlers.onError).toHaveBeenCalled();
    });

    it('reports warnings the runner logged when the scan completes', () => {
        followRun('r1', '', handlers, wsRef);
        socket().emit({ type: 'runner_log', data: { level: 'info', message: 'Scan targets: 3 API endpoint(s)' } });
        socket().emit({ type: 'runner_log', data: { level: 'warn', message: '[MCP] ⚠️ could not connect to the MCP server: status 401. The MCP part of the scan is skipped' } });
        socket().emit({ type: 'complete', data: { totalRequests: 9 } });

        const state = useAppStore.getState();
        expect(handlers.onComplete).toHaveBeenCalledWith({ totalRequests: 9 });
        expect(state.scanIssue).toMatchObject({ level: 'warning', title: 'The scan completed with 1 warning' });
        expect(state.scanIssue?.hint?.action?.tab).toBe('project_settings');
    });

    it('shows nothing after a clean scan', () => {
        followRun('r1', '', handlers, wsRef);
        socket().emit({ type: 'complete', data: {} });
        expect(useAppStore.getState().scanIssue).toBeNull();
    });

    it('keeps only the latest few warnings, but counts them all', () => {
        followRun('r1', '', handlers, wsRef);
        for (let i = 0; i < 8; i++) socket().emit({ type: 'runner_log', data: { level: 'error', message: `e${i}` } });
        expect(useAppStore.getState().runWarnings).toEqual({ count: 8, recent: ['e3', 'e4', 'e5', 'e6', 'e7'] });
    });

    it('settles a scan whose stream dropped from its status: failed', async () => {
        vi.stubGlobal('fetch', status({ scan: { status: 'failed', failure_reason: 'Runner lost' } }));
        followRun('r1', '', handlers, wsRef);
        socket().drop();
        await vi.runOnlyPendingTimersAsync();
        expect(useAppStore.getState().isRunning).toBe(false);
        expect(handlers.onError).toHaveBeenCalledWith('Runner lost');
    });

    it('settles a scan whose stream dropped from its status: completed, saying results may be missing', async () => {
        vi.stubGlobal('fetch', status({ scan: { status: 'completed' } }));
        followRun('r1', '', handlers, wsRef);
        socket().emit({ type: 'progress', data: { totalRequests: 4 } });
        socket().drop();
        await vi.runOnlyPendingTimersAsync();
        expect(handlers.onComplete).toHaveBeenCalledWith({ totalRequests: 4 });
        expect(useAppStore.getState().scanIssue?.title).toMatch(/connection to this scan was lost/);
    });

    // It completed before a single progress event arrived: the scan's own stats, not null.
    it('takes a scan\'s final stats from the API when the stream had none', async () => {
        vi.stubGlobal('fetch', status({ scan: { status: 'completed', summary_stats: JSON.stringify({ totalRequests: 42 }) } }));
        followRun('r1', '', handlers, wsRef);
        socket().drop();
        await vi.runOnlyPendingTimersAsync();
        expect(handlers.onComplete).toHaveBeenCalledWith({ totalRequests: 42 });
        expect(useAppStore.getState().stats).toEqual({ totalRequests: 42 });
    });

    it('reconnects while the scan is still running, a bounded number of times', async () => {
        followRun('r1', '', handlers, wsRef);
        for (let i = 0; i < RUN_MAX_RECONNECTS; i++) {
            socket().drop();
            await vi.advanceTimersByTimeAsync(1000 * (i + 1) + 10);
        }
        expect(FakeSocket.instances).toHaveLength(RUN_MAX_RECONNECTS + 1);
        socket().drop();
        await vi.advanceTimersByTimeAsync(60_000);
        expect(FakeSocket.instances).toHaveLength(RUN_MAX_RECONNECTS + 1);
        expect(useAppStore.getState().runStalled).toBe(true);
        expect(useAppStore.getState().isRunning).toBe(true);
    });

    // A long scan on a flaky network: each reconnect works, so the stream must keep coming back.
    it('keeps reconnecting after drops that each recovered', async () => {
        followRun('r1', '', handlers, wsRef);
        for (let i = 0; i < RUN_MAX_RECONNECTS * 2; i++) {
            socket().drop();
            await vi.advanceTimersByTimeAsync(1000 + 10);
            socket().emit({ type: 'progress', data: {} });
        }
        expect(FakeSocket.instances).toHaveLength(RUN_MAX_RECONNECTS * 2 + 1);
        expect(useAppStore.getState().runStalled).toBe(false);
    });

    it('says so when the scan goes quiet, and ends it once its status is known', async () => {
        followRun('r1', '', handlers, wsRef);
        await vi.advanceTimersByTimeAsync(RUN_STALL_AFTER_MS + RUN_STATUS_CHECK_MS);
        expect(useAppStore.getState().runStalled).toBe(true);
        expect(useAppStore.getState().isRunning).toBe(true);

        // Activity clears it.
        socket().emit({ type: 'progress', data: {} });
        expect(useAppStore.getState().runStalled).toBe(false);

        vi.stubGlobal('fetch', status({ scan: { status: 'failed', failure_reason: 'The runner executing this scan stopped responding' } }));
        await vi.advanceTimersByTimeAsync(RUN_STALL_AFTER_MS + RUN_STATUS_CHECK_MS);
        expect(useAppStore.getState().isRunning).toBe(false);
        expect(useAppStore.getState().scanIssue?.hint?.action?.tab).toBe('settings');
    });

    it('does not warn about a queued scan being quiet, but still checks it', async () => {
        const fetchStatus = status({ scan: { status: 'queued' } });
        vi.stubGlobal('fetch', fetchStatus);
        followRun('r1', '', handlers, wsRef);
        socket().emit({ type: 'queued' });
        await vi.advanceTimersByTimeAsync(RUN_STALL_AFTER_MS + RUN_STATUS_CHECK_MS);
        expect(useAppStore.getState().runStalled).toBe(false);
        expect(fetchStatus).toHaveBeenCalled();
    });

    // A scan can fail before the dashboard's stream connects: its error event was never seen.
    it('ends a scan that failed before the stream connected, as soon as it connects', async () => {
        vi.stubGlobal('fetch', status({ scan: { status: 'failed', failure_reason: 'could not connect to the MCP server: status 401' } }));
        followRun('r1', '', handlers, wsRef);
        socket().open();
        await vi.advanceTimersByTimeAsync(0);
        expect(useAppStore.getState().isRunning).toBe(false);
        expect(handlers.onError).toHaveBeenCalledWith('could not connect to the MCP server: status 401');
    });

    it('keeps checking a scan it has heard nothing from, without waiting for the stall', async () => {
        const fetchStatus = status({ scan: { status: 'dispatched' } });
        vi.stubGlobal('fetch', fetchStatus);
        followRun('r1', '', handlers, wsRef);
        await vi.advanceTimersByTimeAsync(RUN_STATUS_CHECK_MS);
        expect(fetchStatus).toHaveBeenCalledTimes(1);
        socket().emit({ type: 'progress', data: {} });
        await vi.advanceTimersByTimeAsync(RUN_STATUS_CHECK_MS * 2);
        expect(fetchStatus).toHaveBeenCalledTimes(1);
    });

    it('includes warnings the runner logged before the dashboard connected', async () => {
        const logs = [
            { payload: JSON.stringify({ type: 'runner_log', data: { level: 'info', message: 'Scan targets: 3 API endpoint(s)' } }) },
            { payload: JSON.stringify({ type: 'runner_log', data: { level: 'warn', message: '[MCP] ⚠️ could not connect to the MCP server: status 401' } }) },
        ];
        vi.stubGlobal('fetch', vi.fn(async (url: string) => ({ ok: true, status: 200, json: async () => (url.endsWith('/runner-logs') ? { logs } : { scan: { status: 'dispatched' } }) })));
        followRun('r1', '', handlers, wsRef);
        socket().emit({ type: 'complete', data: {} });
        expect(useAppStore.getState().scanIssue).toBeNull();
        await vi.advanceTimersByTimeAsync(0);
        expect(useAppStore.getState().scanIssue).toMatchObject({ level: 'warning', title: 'The scan completed with 1 warning' });
        expect(useAppStore.getState().scanIssue?.hint?.action?.tab).toBe('project_settings');
    });

    it('does not bring back an issue the user dismissed meanwhile', async () => {
        let release!: () => void;
        // More than the live stream saw, so only the dismissal can keep it from being shown.
        const logs = [
            { payload: JSON.stringify({ level: 'warn', message: 'early warning' }) },
            { payload: JSON.stringify({ level: 'warn', message: 'live warning' }) },
        ];
        vi.stubGlobal('fetch', vi.fn(async (url: string) => {
            if (url.endsWith('/runner-logs')) await new Promise<void>(r => { release = r; });
            return { ok: true, status: 200, json: async () => (url.endsWith('/runner-logs') ? { logs } : { scan: { status: 'dispatched' } }) };
        }));
        followRun('r1', '', handlers, wsRef);
        socket().emit({ type: 'runner_log', data: { level: 'warn', message: 'live warning' } });
        socket().emit({ type: 'complete', data: {} });
        expect(useAppStore.getState().scanIssue?.level).toBe('warning');
        useAppStore.setState({ scanIssue: null });
        release();
        await vi.advanceTimersByTimeAsync(0);
        expect(useAppStore.getState().scanIssue).toBeNull();
    });

    it('does nothing more once stopped', async () => {
        const stop = followRun('r1', '', handlers, wsRef);
        const first = socket();
        stop();
        first.drop();
        first.emit({ type: 'error', data: { message: 'late' } });
        await vi.advanceTimersByTimeAsync(RUN_STALL_AFTER_MS * 2);
        expect(handlers.onError).not.toHaveBeenCalled();
        expect(FakeSocket.instances).toHaveLength(1);
    });

    describe('signed in', () => {
        const SESSION = 'eyJhbGciOiJIUzI1NiJ9.session.sig';
        let tickets: string[];

        beforeEach(() => {
            localStorage.setItem('swazz_token', SESSION);
            tickets = ['a'.repeat(64), 'b'.repeat(64)];
            vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
                if (url.endsWith('/stream-ticket')) {
                    const ticket = tickets.shift();
                    return { ok: !!ticket, status: ticket ? 201 : 403, json: async () => (ticket ? { ticket, expiresIn: 30 } : { error: 'Forbidden' }) };
                }
                return { ok: true, status: 200, json: async () => ({ scan: { status: 'dispatched' } }), init };
            }));
        });

        afterEach(() => localStorage.removeItem('swazz_token'));

        // URLs end up in proxy and Cloudflare logs: the session token must never be in one.
        it('opens the stream with a one-time ticket, not the session token', async () => {
            followRun('r1', 'https://api.example', handlers, wsRef);
            expect(FakeSocket.instances).toHaveLength(0);
            await vi.advanceTimersByTimeAsync(0);

            const call = (fetch as any).mock.calls.find((c: any[]) => c[0].endsWith('/stream-ticket'));
            expect(call[0]).toBe('https://api.example/api/runs/r1/stream-ticket');
            expect(call[1]).toMatchObject({ method: 'POST', headers: { Authorization: `Bearer ${SESSION}` } });
            expect(socket().url).toBe(`wss://api.example/api/runs/r1/events?ticket=${'a'.repeat(64)}`);
            expect(socket().url).not.toContain(SESSION);
        });

        it('gets a new ticket for each reconnect', async () => {
            followRun('r1', '', handlers, wsRef);
            await vi.advanceTimersByTimeAsync(0);
            socket().drop();
            await vi.advanceTimersByTimeAsync(1000);
            expect(FakeSocket.instances.map(s => new URL(s.url).searchParams.get('ticket'))).toEqual(['a'.repeat(64), 'b'.repeat(64)]);
        });

        it('retries without opening a socket when no ticket is given', async () => {
            tickets = [];
            followRun('r1', '', handlers, wsRef);
            await vi.advanceTimersByTimeAsync(1000 * (RUN_MAX_RECONNECTS + 1) * RUN_MAX_RECONNECTS);
            expect(FakeSocket.instances).toHaveLength(0);
            expect(useAppStore.getState().runStalled).toBe(true);
            expect(useAppStore.getState().isRunning).toBe(true);
        });

        it('opens without credentials when the session is turned away', async () => {
            vi.stubGlobal('fetch', vi.fn(async (url: string) => (url.endsWith('/stream-ticket')
                ? { ok: false, status: 401, json: async () => ({ error: 'Unauthorized' }) }
                : { ok: true, status: 200, json: async () => ({ scan: { status: 'dispatched' } }) })));
            followRun('r1', '', handlers, wsRef);
            await vi.advanceTimersByTimeAsync(0);
            expect(socket().url).toMatch(/\/api\/runs\/r1\/events$/);
        });

        it('opens nothing if stopped while the ticket is on its way', async () => {
            const stop = followRun('r1', '', handlers, wsRef);
            stop();
            await vi.advanceTimersByTimeAsync(0);
            expect(FakeSocket.instances).toHaveLength(0);
        });
    });

    // The coordinator numbers the stream and replays what a dashboard missed (runStreams.ts): the
    // dashboard resumes from its cursor and never shows a result twice.
    describe('resuming the stream', () => {
        const result = (id: string, seq: number, epoch = 'ep1') => ({ type: 'result', data: { id }, seq, epoch });
        const takenIds = () => handlers.onResult.mock.calls.map((c: any[]) => c[0].id);

        it('reconnects from its cursor and drops what a replay repeats', async () => {
            followRun('r1', '', handlers, wsRef);
            socket().emit({ type: 'stream', epoch: 'ep1', gap: false });
            socket().emit(result('welcome', 1));
            socket().emit(result('users', 2));
            socket().drop();
            await vi.advanceTimersByTimeAsync(1000);

            const url = new URL(socket().url);
            expect(url.searchParams.get('after')).toBe('2');
            expect(url.searchParams.get('epoch')).toBe('ep1');
            // The coordinator replays from the cursor; an overlap is dropped.
            socket().emit({ type: 'stream', epoch: 'ep1', gap: false });
            socket().emit(result('users', 2));
            socket().emit(result('goods', 3));
            socket().emit({ type: 'complete', data: { totalRequests: 3 }, seq: 4, epoch: 'ep1' });

            expect(takenIds()).toEqual(['welcome', 'users', 'goods']);
            expect(handlers.onComplete).toHaveBeenCalledWith({ totalRequests: 3 });
            expect(useAppStore.getState().scanIssue).toBeNull();
        });

        it('reconnects rather than ending the scan from its status when the stream replays', async () => {
            vi.stubGlobal('fetch', status({ scan: { status: 'completed', summary_stats: '{"totalRequests":2}' } }));
            followRun('r1', '', handlers, wsRef);
            socket().emit({ type: 'stream', epoch: 'ep1', gap: false });
            socket().emit(result('a', 1));
            socket().drop();
            await vi.advanceTimersByTimeAsync(1000);
            expect(FakeSocket.instances).toHaveLength(2);
            expect(handlers.onComplete).not.toHaveBeenCalled();

            socket().open();
            await vi.advanceTimersByTimeAsync(0);
            // Still within the grace period: the replay brings the rest, then the end.
            expect(handlers.onComplete).not.toHaveBeenCalled();
            socket().emit({ type: 'stream', epoch: 'ep1', gap: false });
            socket().emit(result('b', 2));
            socket().emit({ type: 'complete', data: { totalRequests: 2 }, seq: 3, epoch: 'ep1' });
            expect(takenIds()).toEqual(['a', 'b']);
            expect(handlers.onComplete).toHaveBeenCalledWith({ totalRequests: 2 });
            expect(useAppStore.getState().scanIssue).toBeNull();
        });

        it('ends a completed scan from its status if an open stream stays silent past the grace period', async () => {
            vi.stubGlobal('fetch', status({ scan: { status: 'completed', summary_stats: '{"totalRequests":1}' } }));
            followRun('r1', '', handlers, wsRef);
            socket().open();
            await vi.advanceTimersByTimeAsync(0);
            expect(handlers.onComplete).not.toHaveBeenCalled();
            await vi.advanceTimersByTimeAsync(RUN_STATUS_CHECK_MS + RUN_STREAM_GRACE_MS);
            expect(handlers.onComplete).toHaveBeenCalledWith({ totalRequests: 1 });
        });

        it('says results may be missing when the replay had a gap', () => {
            followRun('r1', '', handlers, wsRef);
            socket().emit({ type: 'stream', epoch: 'ep2', gap: true });
            socket().emit(result('x', 9, 'ep2'));
            socket().emit({ type: 'complete', data: {}, seq: 10, epoch: 'ep2' });
            expect(useAppStore.getState().scanIssue).toMatchObject({ level: 'warning', title: 'Some live results may be missing from the dashboard' });
        });

        it('takes a restarted coordinator\'s new numbering', async () => {
            followRun('r1', '', handlers, wsRef);
            socket().emit(result('a', 7, 'old'));
            socket().drop();
            await vi.advanceTimersByTimeAsync(1000);
            socket().emit({ type: 'stream', epoch: 'new', gap: true });
            socket().emit(result('b', 1, 'new'));
            expect(takenIds()).toEqual(['a', 'b']);
        });
    });
});
