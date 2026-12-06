// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// A scan that fails must end on the dashboard, with a reason the user can act on: whether the
// runner reports the error, the dashboard connects after the fact, or the runner disappears.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { WebSocketHandler } from '../../../src/coordinator/WebSocketHandler';
import { StateManager } from '../../../src/coordinator/StateManager';
import { QueueService } from '../../../src/coordinator/QueueService';
import { RequestHandler } from '../../../src/coordinator/RequestHandler';
import { failStalledScans, STALLED_SCAN_MESSAGE, SILENT_SCAN_MESSAGE, STALLED_IDLE_MINUTES, UNOWNED_GRACE_MS, SILENT_OWNED_MINUTES, UNOWNED_SINCE_KEY } from '../../../src/coordinator/watchdog';
import { jobRunnerKey } from '../../../src/coordinator/utils';
import { UNKNOWN_FAILURE } from '../../../src/utils/runnerMessages';

const mockLogError = vi.fn();
vi.mock('../../../../common/logging/logger', () => ({
  logError: (...args: any[]) => mockLogError(...args),
  logWarn: vi.fn(),
}));

const repo = {
  getScan: vi.fn(),
  getFailureReasons: vi.fn(),
  getStalledActiveScans: vi.fn(),
  getScanStatus: vi.fn(),
  markFailedIfActive: vi.fn(),
  processFindingsQueueMessages: vi.fn(),
  getActiveScans: vi.fn(),
};
vi.mock('../../../src/repositories/scans', () => ({
  ScansRepository: vi.fn().mockImplementation(function () { return repo; }),
}));

function fakeWs(attachment: Record<string, unknown> = {}): any {
  let att: any = structuredClone(attachment);
  return {
    deserializeAttachment: vi.fn(() => structuredClone(att)),
    serializeAttachment: vi.fn((v: any) => { att = structuredClone(v); }),
    send: vi.fn(),
    close: vi.fn(),
  };
}

function fakeStorage() {
  const data = new Map<string, unknown>();
  return {
    data,
    get: vi.fn(async (k: any) => Array.isArray(k) ? new Map(k.filter((x: string) => data.has(x)).map((x: string) => [x, data.get(x)])) : data.get(k)),
    put: vi.fn(async (k: string, v: unknown) => { data.set(k, v); }),
    delete: vi.fn(async (k: any) => { for (const x of Array.isArray(k) ? k : [k]) data.delete(x); return true; }),
  };
}

// What the dashboard was told: its stream position (seq, epoch) and the stream's greeting aside
// (runStreams.test.ts covers those).
const sent = (ws: any) => ws.send.mock.calls
  .map((c: any[]) => JSON.parse(c[0]))
  .filter((m: any) => m.type !== 'stream')
  .map(({ seq, epoch, ...m }: any) => m);

describe('scan failures reach the dashboard', () => {
  let state: any;
  let env: any;
  let tagsOf: Map<any, string[]>;

  const setup = () => {
    const stateManager = new StateManager(state);
    const queueService = new QueueService(env, state, stateManager);
    vi.spyOn(queueService, 'checkAndDispatchQueuedScans').mockResolvedValue();
    const handler = new WebSocketHandler(env, state, stateManager, queueService);
    return { stateManager, queueService, handler, context: { env, state, stateManager, queueService } };
  };

  beforeEach(() => {
    vi.clearAllMocks();
    repo.getFailureReasons.mockResolvedValue(new Map());
    repo.getStalledActiveScans.mockResolvedValue([]);
    repo.getScanStatus.mockResolvedValue('dispatched');
    repo.processFindingsQueueMessages.mockImplementation(async (msgs: any[]) => ({ ended: msgs.map(m => m.body.scanId) }));
    repo.getActiveScans.mockResolvedValue([]);
    tagsOf = new Map();
    state = {
      storage: fakeStorage(),
      getWebSockets: vi.fn().mockReturnValue([]),
      getTags: vi.fn((ws: any) => tagsOf.get(ws) ?? []),
      getWebSocketAutoResponseTimestamp: vi.fn(() => null),
      acceptWebSocket: vi.fn((ws: any, tags: string[]) => tagsOf.set(ws, tags)),
      waitUntil: vi.fn(),
    };
    env = { VERSION: '1.0.0', JWT_SECRET: 'prod-secret', FINDINGS_QUEUE: { send: vi.fn().mockResolvedValue(undefined) } };
  });

  afterEach(() => vi.restoreAllMocks());

  // The runner's {"error": ...} carries no type; forwarded as is, the dashboard ignored it and
  // showed the scan running forever.
  it('forwards a runner error to the dashboard as a typed, cleaned-up error', async () => {
    const { handler, stateManager } = setup();
    const runner = fakeWs({ activeJobs: ['run-1', 'run-2'] });
    tagsOf.set(runner, ['runner', 'shared']);
    stateManager.runners.add(runner);
    stateManager.jobs.set('run-1', runner);
    stateManager.jobs.set('run-2', runner);
    const dashboard1 = fakeWs();
    const dashboard2 = fakeWs();
    stateManager.clients.set('run-1', new Set([dashboard1]));
    stateManager.clients.set('run-2', new Set([dashboard2]));

    await handler.handleMessage(runner, JSON.stringify({
      type: 'error', runId: 'run-1',
      payload: { error: 'could not connect to the MCP server: status 401\ngoroutine 9 [running]:\n/srv/x.go:1' },
    }));
    await handler.handleMessage(runner, JSON.stringify({ type: 'error', runId: 'run-2', payload: {} }));

    expect(sent(dashboard1)).toEqual([{ type: 'error', data: { message: 'could not connect to the MCP server: status 401' } }]);
    expect(sent(dashboard2)).toEqual([{ type: 'error', data: { message: UNKNOWN_FAILURE } }]);
    // The scan is over on the coordinator too.
    expect(stateManager.jobs.has('run-1')).toBe(false);
  });

  // Runner log lines reach users too (live, stored, as a scan's warnings); Go's errors quote
  // full URLs, so a target or login URL with a key in it would leak.
  it('keeps URLs in runner log lines to scheme and host, live and stored', async () => {
    const { handler, stateManager } = setup();
    const runner = fakeWs({ activeJobs: ['run-1'] });
    tagsOf.set(runner, ['runner', 'shared']);
    stateManager.runners.add(runner);
    stateManager.jobs.set('run-1', runner);
    const dashboard = fakeWs();
    stateManager.clients.set('run-1', new Set([dashboard]));

    await handler.handleMessage(runner, JSON.stringify({
      type: 'event', runId: 'run-1',
      payload: { type: 'runner_log', data: { level: 'warn', message: 'WAF check failed: Get "https://api.example/x?api_key=SECRET": 400\nsecond line' } },
    }));
    const expected = 'WAF check failed: Get "https://api.example/…?…": 400\nsecond line';
    expect(sent(dashboard)[0].data.message).toBe(expected);
    expect(env.FINDINGS_QUEUE.send.mock.calls[0][0].payload.data.message).toBe(expected);
  });

  it('shows and stores an error from the runner event bus like any runner error', async () => {
    const { handler, stateManager } = setup();
    const runner = fakeWs({ activeJobs: ['run-1'] });
    tagsOf.set(runner, ['runner', 'shared']);
    stateManager.runners.add(runner);
    stateManager.jobs.set('run-1', runner);
    const dashboard = fakeWs();
    stateManager.clients.set('run-1', new Set([dashboard]));

    await handler.handleMessage(runner, JSON.stringify({
      type: 'event', runId: 'run-1', payload: { type: 'error', data: 'login to https://u:p@t.example/a failed\ngoroutine 3 [running]:' },
    }));
    const expected = { type: 'error', data: { message: 'login to https://…@t.example/… failed' } };
    expect(sent(dashboard)).toEqual([expected]);
    expect(env.FINDINGS_QUEUE.send.mock.calls[0][0].payload).toEqual(expected);
  });

  // The dashboard's socket can take seconds to be upgraded under load while the runner already
  // reports results: those were sent to no one and missing from Logs (runStreams.ts).
  it('replays results sent before the dashboard connected, then streams live ones once', async () => {
    const { handler, stateManager, queueService } = setup();
    const runner = fakeWs({ activeJobs: ['run-1'] });
    tagsOf.set(runner, ['runner', 'shared']);
    stateManager.runners.add(runner);
    stateManager.jobs.set('run-1', runner);
    const resultEvent = (id: string, seq: number) => JSON.stringify({
      type: 'event', runId: 'run-1', exec: 'x1', seq, payload: { type: 'result', data: { id, endpoint: `/${id}` } },
    });
    await handler.handleMessage(runner, resultEvent('welcome', 1));
    await handler.handleMessage(runner, resultEvent('users', 2));

    const connect = async (query = '') => {
      const server = fakeWs();
      const OrigPair = (globalThis as any).WebSocketPair;
      (globalThis as any).WebSocketPair = function () { return { 0: fakeWs(), 1: server }; };
      try {
        const res = await new RequestHandler(env, state, stateManager, queueService)
          .handle(new Request(`http://do/connect-client?runId=run-1${query}`)).catch((e: any) => e);
        expect(res?.status ?? 101).not.toBe(400);
      } finally {
        (globalThis as any).WebSocketPair = OrigPair;
      }
      return server;
    };
    const dashboard = await connect();
    // A run the coordinator has a stream of needs no D1 lookup before (or after) the upgrade.
    expect(repo.getScan).not.toHaveBeenCalled();

    await handler.handleMessage(runner, resultEvent('goods', 3));
    // The runner replays an event the coordinator already has (after a reconnect): not shown twice.
    await handler.handleMessage(runner, resultEvent('goods', 3));

    expect(sent(dashboard).map((m: any) => m.data.id)).toEqual(['welcome', 'users', 'goods']);
    const raw = dashboard.send.mock.calls.map((c: any[]) => JSON.parse(c[0]));
    expect(raw[0]).toMatchObject({ type: 'stream', gap: false });
    expect(raw.slice(1).map((m: any) => m.seq)).toEqual([1, 2, 3]);

    // A dashboard reconnecting with its cursor gets only what came after it.
    await handler.handleMessage(runner, resultEvent('late', 4));
    const again = await connect(`&after=3&epoch=${raw[1].epoch}`);
    expect(sent(again).map((m: any) => m.data.id)).toEqual(['late']);
  });

  // A scan that ran for a while and then lost its runner did start: saying it never did is wrong.
  it('gives a stopped scan without a runner a reason that matches how far it got', async () => {
    const { stateManager, queueService } = setup();
    const requests = new RequestHandler(env, state, stateManager, queueService);
    repo.markFailedIfActive.mockResolvedValue(true);
    for (const [status, reason] of [
      ['queued', 'The scan was stopped before a runner started it.'],
      ['dispatched', 'The scan was stopped.'],
      ['paused', 'The scan was stopped.'],
    ]) {
      repo.getScanStatus.mockResolvedValueOnce(status);
      await requests.handle(new Request('http://do/command', { method: 'POST', body: JSON.stringify({ runId: `r-${status}`, command: 'stop' }) }));
      expect(repo.markFailedIfActive).toHaveBeenLastCalledWith(`r-${status}`, reason);
    }
  });

  it('tells a dashboard that connects after the scan failed why it failed', async () => {
    const { stateManager, queueService } = setup();
    repo.getScan.mockResolvedValue({ id: 'run-1', status: 'failed', summary_stats: null });
    repo.getFailureReasons.mockResolvedValue(new Map([['run-1', 'MCP server rejected the runner']]));
    const server = fakeWs();
    const OrigPair = (globalThis as any).WebSocketPair;
    (globalThis as any).WebSocketPair = function () { return { 0: fakeWs(), 1: server }; };
    try {
      const requests = new RequestHandler(env, state, stateManager, queueService);
      await requests.handle(new Request('http://do/connect-client?runId=run-1')).catch(() => undefined);
      // The D1 lookup runs after the upgrade, kept alive with waitUntil.
      await Promise.all(state.waitUntil.mock.calls.map((c: any[]) => c[0]));
    } finally {
      (globalThis as any).WebSocketPair = OrigPair;
    }
    expect(sent(server)).toEqual([{ type: 'error', data: { message: 'MCP server rejected the runner' } }]);
  });

  it('frees ended runs\' replay buffers on the watchdog pass', async () => {
    const { stateManager, queueService } = setup();
    const sweep = vi.spyOn(stateManager.streams, 'sweep');
    const res = await new RequestHandler(env, state, stateManager, queueService).handle(new Request('http://do/watchdog'));
    expect(res.status).toBe(200);
    expect(sweep).toHaveBeenCalledTimes(1);
  });

  describe('stalled scan watchdog', () => {
    const T0 = 1_000_000_000_000;
    const stalled = (id: string, idle = STALLED_IDLE_MINUTES, status = 'dispatched') => ({ id, status, idle_minutes: idle });

    it('ends a scan no runner owns, only after it stayed unowned for the grace period', async () => {
      const { context, stateManager } = setup();
      repo.getStalledActiveScans.mockResolvedValue([stalled('lost')]);
      const dashboard = fakeWs();
      stateManager.clients.set('lost', new Set([dashboard]));
      await state.storage.put(jobRunnerKey('lost'), 'shared');

      expect(await failStalledScans(context, T0)).toEqual([]);
      expect(await failStalledScans(context, T0 + UNOWNED_GRACE_MS - 1)).toEqual([]);
      expect(repo.processFindingsQueueMessages).not.toHaveBeenCalled();

      expect(await failStalledScans(context, T0 + UNOWNED_GRACE_MS)).toEqual(['lost']);
      expect(repo.getStalledActiveScans).toHaveBeenCalledWith(STALLED_IDLE_MINUTES, expect.any(Number), [], SILENT_OWNED_MINUTES);
      expect(repo.processFindingsQueueMessages).toHaveBeenCalledWith([{ body: { scanId: 'lost', type: 'error', payload: { error: STALLED_SCAN_MESSAGE } } }]);
      expect(sent(dashboard)).toEqual([{ type: 'error', data: { message: STALLED_SCAN_MESSAGE } }]);
      expect(state.storage.data.has(jobRunnerKey('lost'))).toBe(false);
      expect(state.storage.data.has(UNOWNED_SINCE_KEY)).toBe(false);
      // A message for the user: no internals.
      expect(STALLED_SCAN_MESSAGE + SILENT_SCAN_MESSAGE).not.toMatch(/runId|job_runner|Durable|D1|storage/i);
    });

    // The coordinator hibernates between cron passes; an in-memory timer would start over on
    // every pass and never run out.
    it('keeps counting the grace period across hibernation', async () => {
      repo.getStalledActiveScans.mockResolvedValue([stalled('lost')]);
      await failStalledScans(setup().context, T0);
      // Woken by the next pass: a fresh coordinator instance on the same storage.
      expect(await failStalledScans(setup().context, T0 + UNOWNED_GRACE_MS / 2)).toEqual([]);
      expect(await failStalledScans(setup().context, T0 + UNOWNED_GRACE_MS)).toEqual(['lost']);
    });

    it('starts the grace period over when a runner owned the scan in between', async () => {
      const { context, stateManager } = setup();
      repo.getStalledActiveScans.mockResolvedValue([stalled('quiet')]);
      await failStalledScans(context, T0);

      // The runner reconnected and resumed it.
      stateManager.jobs.set('quiet', fakeWs());
      expect(await failStalledScans(context, T0 + UNOWNED_GRACE_MS)).toEqual([]);

      stateManager.jobs.delete('quiet');
      expect(await failStalledScans(context, T0 + UNOWNED_GRACE_MS + 1)).toEqual([]);
      expect(await failStalledScans(context, T0 + 2 * UNOWNED_GRACE_MS)).toEqual([]);
      expect(await failStalledScans(context, T0 + 2 * UNOWNED_GRACE_MS + 1)).toEqual(['quiet']);
    });

    it('forgets a scan that is no longer a candidate (it reported again, or finished)', async () => {
      const { context } = setup();
      repo.getStalledActiveScans.mockResolvedValueOnce([stalled('a')]);
      await failStalledScans(context, T0);
      expect(state.storage.data.get(UNOWNED_SINCE_KEY)).toEqual({ a: T0 });
      repo.getStalledActiveScans.mockResolvedValueOnce([]);
      await failStalledScans(context, T0 + 1);
      expect(state.storage.data.has(UNOWNED_SINCE_KEY)).toBe(false);
    });

    // A runner that keeps its heartbeat while its scan hangs would otherwise hold the scan forever.
    it('stops a scan its connected runner has not reported on for an hour', async () => {
      const { context, stateManager } = setup();
      const runner = fakeWs({ activeJobs: ['hung', 'other'] });
      stateManager.jobs.set('hung', runner);
      repo.getStalledActiveScans.mockResolvedValue([stalled('hung', SILENT_OWNED_MINUTES - 1)]);
      expect(await failStalledScans(context, T0)).toEqual([]);

      repo.getStalledActiveScans.mockResolvedValue([stalled('hung', SILENT_OWNED_MINUTES)]);
      expect(await failStalledScans(context, T0 + 60_000)).toEqual(['hung']);
      // The lookup is told which scans a runner owns, and how long those may stay quiet.
      expect(repo.getStalledActiveScans).toHaveBeenLastCalledWith(STALLED_IDLE_MINUTES, expect.any(Number), ['hung'], SILENT_OWNED_MINUTES);
      expect(repo.processFindingsQueueMessages).toHaveBeenCalledWith([{ body: { scanId: 'hung', type: 'error', payload: { error: SILENT_SCAN_MESSAGE } } }]);
      expect(sent(runner)).toEqual([{ type: 'job_command', payload: { runId: 'hung', command: 'stop' } }]);
      expect(stateManager.jobs.has('hung')).toBe(false);
      expect(runner.deserializeAttachment().activeJobs).toEqual(['other']);
    });

    it('leaves a paused scan with a connected runner alone, however long', async () => {
      const { context, stateManager } = setup();
      stateManager.jobs.set('paused', fakeWs({ activeJobs: ['paused'] }));
      repo.getStalledActiveScans.mockResolvedValue([stalled('paused', 10 * SILENT_OWNED_MINUTES, 'paused')]);
      expect(await failStalledScans(context, T0)).toEqual([]);
      expect(repo.processFindingsQueueMessages).not.toHaveBeenCalled();
    });

    it('leaves a scan that ended in the meantime as it ended', async () => {
      const { context } = setup();
      repo.getStalledActiveScans.mockResolvedValue([stalled('done'), stalled('raced')]);
      await failStalledScans(context, T0);
      repo.getScanStatus.mockImplementation(async (id: string) => (id === 'done' ? 'completed' : 'dispatched'));
      // 'raced' completed between the status check and the update: first terminal event wins.
      repo.processFindingsQueueMessages.mockResolvedValue({ ended: [] });
      expect(await failStalledScans(context, T0 + UNOWNED_GRACE_MS)).toEqual([]);
      expect(repo.processFindingsQueueMessages).toHaveBeenCalledTimes(1);
    });

    it('one scan that cannot be ended does not stop the others', async () => {
      const { context } = setup();
      repo.getStalledActiveScans.mockResolvedValue([stalled('broken'), stalled('ok')]);
      repo.getScanStatus.mockImplementation(async (id: string) => {
        if (id === 'broken') throw new Error('D1 down');
        return 'dispatched';
      });
      await failStalledScans(context, T0);
      expect(await failStalledScans(context, T0 + UNOWNED_GRACE_MS)).toEqual(['ok']);
      expect(mockLogError).toHaveBeenCalled();
    });

    it('is reachable only as the internal /watchdog route', async () => {
      const { stateManager, queueService } = setup();
      const requests = new RequestHandler(env, state, stateManager, queueService);
      const res = await requests.handle(new Request('http://do/watchdog', { method: 'POST' }));
      expect(await res.json()).toEqual({ failed: 0 });
    });
  });
});
