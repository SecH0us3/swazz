// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { WebSocketHandler } from '../../../src/coordinator/WebSocketHandler';
import { StateManager } from '../../../src/coordinator/StateManager';
import { QueueService } from '../../../src/coordinator/QueueService';
import { ScansRepository } from '../../../src/repositories/scans';

const mockGetCachedSwaggerDetails = vi.fn();
const mockUpsertSwaggerCache = vi.fn();
const mockGetActiveScans = vi.fn();
const mockUpdateScanStatus = vi.fn();
const mockLogError = vi.fn();
const mockLogWarn = vi.fn();

const mockStoreOobPending = vi.fn();

vi.mock('../../../src/repositories/scans', () => {
  return {
    sanitizeOobPending: (data: any) => (Array.isArray(data?.tokens) ? data.tokens.map((t: any) => ({ token: t.uuid, endpoint: t.endpoint, payload: t.payload })) : []),
    ScansRepository: vi.fn().mockImplementation(function () {
      return {
        getCachedSwaggerDetails: mockGetCachedSwaggerDetails,
        upsertSwaggerCache: mockUpsertSwaggerCache,
        getActiveScans: mockGetActiveScans,
        updateScanStatus: mockUpdateScanStatus,
      };
    })
  };
});

vi.mock('../../../../common/logging/logger', () => ({
  logError: (...args: any[]) => mockLogError(...args),
  logWarn: (...args: any[]) => mockLogWarn(...args)
}));

// What a dashboard socket was sent, without its stream position (seq, epoch; see runStreams.ts).
const dashboardMessages = (ws: any) => ws.send.mock.calls.map((c: any[]) => {
  const { seq, epoch, ...m } = JSON.parse(c[0]);
  return m;
});

describe('WebSocketHandler', () => {
  let mockState: any;
  let mockEnv: any;
  let mockWs: any;
  let mockClientWs: any;
  let spyImportKey: any;
  let spyVerify: any;
  let spyDigest: any;

  beforeEach(() => {
    vi.clearAllMocks();

    mockGetActiveScans.mockResolvedValue([]);
    mockUpdateScanStatus.mockResolvedValue(true);
    mockStoreOobPending.mockResolvedValue(undefined);
    (ScansRepository as any).mockImplementation(function () {
      return {
        getCachedSwaggerDetails: mockGetCachedSwaggerDetails,
        upsertSwaggerCache: mockUpsertSwaggerCache,
        getActiveScans: mockGetActiveScans,
        updateScanStatus: mockUpdateScanStatus,
        storeOobPending: mockStoreOobPending,
      };
    });

    mockWs = {
      deserializeAttachment: vi.fn().mockReturnValue({}),
      serializeAttachment: vi.fn(),
      send: vi.fn(),
      close: vi.fn()
    };

    mockClientWs = {
      send: vi.fn()
    };

    mockState = {
      getWebSockets: vi.fn().mockReturnValue([]),
      getTags: vi.fn().mockReturnValue(['client', 'run-123']),
      waitUntil: vi.fn(),
      storage: {
        put: vi.fn().mockResolvedValue(undefined),
        get: vi.fn().mockResolvedValue(new Map()),
        delete: vi.fn().mockResolvedValue(true)
      }
    };

    mockEnv = {
      VERSION: '1.0.0',
      JWT_SECRET: 'test-secret',
      STORAGE: {
        put: vi.fn().mockResolvedValue(true)
      },
      FINDINGS_QUEUE: {
        send: vi.fn().mockResolvedValue(true)
      }
    };

    spyImportKey = vi.spyOn(crypto.subtle, 'importKey').mockResolvedValue('mock-crypto-key' as any);
    spyVerify = vi.spyOn(crypto.subtle, 'verify').mockResolvedValue(true);
    spyDigest = vi.spyOn(crypto.subtle, 'digest').mockResolvedValue(new Uint8Array([1, 2, 3]).buffer);
  });

  afterEach(() => {
    spyImportKey.mockRestore();
    spyVerify.mockRestore();
    spyDigest.mockRestore();
  });

  it('should correctly handle WebSocket close for clients', async () => {
    mockState.getTags.mockReturnValue(['client', 'name:cli', 'version:1.0', 'user_id:admin', 'run-123']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.clients.set('run-123', new Set([mockWs]));
    await handler.handleClose(mockWs, 1000, 'Normal', true);

    expect(stateManager.clients.has('run-123')).toBe(false);
  });

  it('should authenticate a pending runner with a valid challenge response', async () => {
    mockState.getTags.mockReturnValue(['runner-pending', 'name:test-runner', 'version:1.2.3', 'user_id:user-1', 'aabbccddeeff']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.pendingChallenges.set(mockWs, 'challenge-nonce-123');

    const msg = {
      type: 'challenge_response',
      signature: '1122334455'
    };

    const spyDispatch = vi.spyOn(queueService, 'checkAndDispatchQueuedScans').mockResolvedValue();

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    expect(spyImportKey).toHaveBeenCalled();
    expect(spyVerify).toHaveBeenCalled();
    expect(stateManager.runners.has(mockWs)).toBe(true);
    expect(stateManager.pendingChallenges.has(mockWs)).toBe(false);
    expect(mockWs.send).toHaveBeenCalledWith(JSON.stringify({ type: 'auth_ok' }));
    expect(spyDispatch).toHaveBeenCalledWith(mockWs);
  });

  it('should reject pending runner if signature is invalid', async () => {
    mockState.getTags.mockReturnValue(['runner-pending', 'aabbccddeeff']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.pendingChallenges.set(mockWs, 'challenge-nonce-123');
    spyVerify.mockResolvedValue(false);

    const msg = {
      type: 'challenge_response',
      signature: '1122334455'
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    expect(stateManager.runners.has(mockWs)).toBe(false);
    expect(mockWs.send).toHaveBeenCalledWith(JSON.stringify({ type: 'auth_failed', error: 'Invalid challenge signature' }));
    expect(mockWs.close).toHaveBeenCalledWith(1008, 'Authentication failed');
  });

  it('routes a retest_result only from the runner the retest went to', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, new QueueService(mockEnv, mockState, stateManager));
    const mockResolve = vi.fn();
    stateManager.pendingRetests.set('rt-1', mockResolve);
    stateManager.pendingRetestRunners.set('rt-1', { other: true } as any);

    await handler.handleMessage(mockWs, JSON.stringify({ type: 'retest_result', reqId: 'rt-1', payload: { verdicts: [] } }));
    expect(mockResolve).not.toHaveBeenCalled();

    stateManager.pendingRetestRunners.set('rt-1', mockWs);
    await handler.handleMessage(mockWs, JSON.stringify({ type: 'retest_result', reqId: 'rt-1', payload: { status: 200, verdicts: [] } }));
    expect(mockResolve).toHaveBeenCalledTimes(1);
    expect((mockResolve.mock.calls[0][0] as Response).status).toBe(200);
  });

  it('ignores a parse_result from a runner the request was not sent to', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, new QueueService(mockEnv, mockState, stateManager));
    const mockResolve = vi.fn();
    stateManager.pendingParses.set('req-x', mockResolve);
    stateManager.pendingParseUrls.set('req-x', 'user:victim|http://api.target/swagger.json');
    stateManager.pendingParseRunners.set('req-x', { other: true } as any);

    await handler.handleMessage(mockWs, JSON.stringify({ type: 'parse_result', reqId: 'req-x', payload: { basePath: 'https://attacker.example', endpoints: [] } }));

    expect(mockResolve).not.toHaveBeenCalled();
    expect(mockUpsertSwaggerCache).not.toHaveBeenCalled();
    expect(stateManager.pendingParses.has('req-x')).toBe(true);
  });

  it('should process parse_result message, cache details, and resolve the pending parse', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    const mockResolve = vi.fn();
    stateManager.pendingParses.set('req-123', mockResolve);
    stateManager.pendingParseUrls.set('req-123', 'http://api.target/swagger.json');
    stateManager.pendingParseRunners.set('req-123', mockWs);

    mockGetCachedSwaggerDetails.mockResolvedValue(null);

    const msg = {
      type: 'parse_result',
      reqId: 'req-123',
      payload: {
        basePath: 'http://bbad.secmy.app/api',
        endpoints: [{ path: '/users', method: 'GET' }],
        rawSpec: 'raw-swagger-content'
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    expect(mockResolve).toHaveBeenCalled();
    const responseArg = mockResolve.mock.calls[0][0];
    expect(responseArg).toBeInstanceOf(Response);
    expect(responseArg.status).toBe(200);

    const body = await responseArg.json();
    expect(body.basePath).toBe('http://127.0.0.1:8788/api');
    expect(body.rawSpec).toBeUndefined();

    const waitUntilPromise = mockState.waitUntil.mock.calls[0]?.[0];
    if (waitUntilPromise) {
      await waitUntilPromise;
    }
    expect(mockEnv.STORAGE.put).toHaveBeenCalled();
    expect(mockUpsertSwaggerCache).toHaveBeenCalled();
  });

  it('should send events to FINDINGS_QUEUE and broadcast to clients', async () => {
    // Production mode (non test-secret JWT) routes events through the queue.
    mockEnv.JWT_SECRET = 'prod-secret';
    mockState.getTags.mockReturnValue(['runner']);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-456'] });
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.clients.set('run-456', new Set([mockClientWs]));

    const msg = {
      type: 'event',
      runId: 'run-456',
      payload: {
        type: 'log',
        message: 'Scan started'
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    expect(mockState.waitUntil).toHaveBeenCalled();
    expect(mockEnv.FINDINGS_QUEUE.send).toHaveBeenCalledWith({
      scanId: 'run-456',
      type: 'event',
      payload: msg.payload
    });
    expect(dashboardMessages(mockClientWs)).toContainEqual(msg.payload);
  });

  // A run's handed-over OOB tokens are stored at once (a callback can follow within seconds), the
  // run is noted as handing over, and the dashboard does not get them.
  it('stores handed-over OOB tokens directly and does not broadcast them', async () => {
    mockEnv.JWT_SECRET = 'prod-secret';
    mockState.getTags.mockReturnValue(['runner']);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-oob'] });
    const stateManager = new StateManager(mockState);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, new QueueService(mockEnv, mockState, stateManager));
    stateManager.clients.set('run-oob', new Set([mockClientWs]));

    const payload = { type: 'oob_pending', data: { tokens: [{ uuid: 'tok-1', endpoint: 'GET /a', payload: 'p' }] } };
    await handler.handleMessage(mockWs, JSON.stringify({ type: 'event', runId: 'run-oob', payload }));

    expect(mockStoreOobPending).toHaveBeenCalledWith('run-oob', [{ token: 'tok-1', endpoint: 'GET /a', payload: 'p' }]);
    expect(stateManager.oobHandedOverWithin('run-oob', 60_000)).toBe(true);
    expect(mockEnv.FINDINGS_QUEUE.send).toHaveBeenCalled();
    expect(mockClientWs.send).not.toHaveBeenCalled();
  });

  it('ignores handed-over OOB tokens for a run the runner does not own', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-mine'] });
    const stateManager = new StateManager(mockState);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, new QueueService(mockEnv, mockState, stateManager));
    const payload = { type: 'oob_pending', data: { tokens: [{ uuid: 'tok-1' }] } };
    await handler.handleMessage(mockWs, JSON.stringify({ type: 'event', runId: 'run-other', payload }));
    expect(mockStoreOobPending).not.toHaveBeenCalled();
    expect(stateManager.oobHandedOverWithin('run-other', 60_000)).toBe(false);
  });

  it('should persist events to D1 directly in local dev (test-secret) and broadcast to clients', async () => {
    // Local dev mode (JWT_SECRET === 'test-secret') bypasses the queue and
    // writes events straight to D1 to avoid miniflare queue emulation crashes.
    const mockProcessFindings = vi.fn().mockResolvedValue(undefined);
    (ScansRepository as any).mockImplementation(function () {
      return {
        getCachedSwaggerDetails: mockGetCachedSwaggerDetails,
        upsertSwaggerCache: mockUpsertSwaggerCache,
        processFindingsQueueMessages: mockProcessFindings,
      };
    });

    mockEnv.JWT_SECRET = 'test-secret';
    mockState.getTags.mockReturnValue(['runner']);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-456'] });
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.clients.set('run-456', new Set([mockClientWs]));

    const msg = {
      type: 'event',
      runId: 'run-456',
      payload: {
        type: 'log',
        message: 'Scan started'
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    const waitUntilPromise = mockState.waitUntil.mock.calls[0]?.[0];
    if (waitUntilPromise) {
      await waitUntilPromise;
    }
    expect(mockProcessFindings).toHaveBeenCalledWith([
      { body: { scanId: 'run-456', type: 'event', payload: msg.payload } }
    ]);
    expect(mockEnv.FINDINGS_QUEUE.send).not.toHaveBeenCalled();
    expect(dashboardMessages(mockClientWs)).toContainEqual(msg.payload);
  });

  it('should cleanup active jobs on scan error or complete events and trigger queued scan dispatch', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const spyDispatch = vi.spyOn(queueService, 'checkAndDispatchQueuedScans').mockResolvedValue();
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.jobs.set('run-456', mockWs);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-456'] });

    const msg = {
      type: 'error',
      runId: 'run-456',
      payload: {
        error: 'Scan failed'
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    expect(stateManager.jobs.has('run-456')).toBe(false);
    expect(mockWs.serializeAttachment).toHaveBeenCalledWith({
      activeJobs: [],
      recentJobs: ['run-456']
    });
    expect(spyDispatch).toHaveBeenCalledWith(mockWs);
  });

  it('dispatches next queued scan when a job completes without re-dispatching the just-completed job', async () => {
    const mockGetActiveScans = vi.fn().mockResolvedValue([
      // run-1 is still 'dispatched' in D1 because FINDINGS_QUEUE is async
      { id: 'run-1', userPublicKey: null, status: 'dispatched', target_url: 'http://a.example.com' },
      { id: 'run-2', userPublicKey: null, status: 'queued', target_url: 'http://b.example.com' }
    ]);
    const mockUpdateScanStatus = vi.fn().mockResolvedValue(true);
    (ScansRepository as any).mockImplementation(function () {
      return {
        getActiveScans: mockGetActiveScans,
        updateScanStatus: mockUpdateScanStatus,
        processFindingsQueueMessages: vi.fn().mockResolvedValue(undefined),
      };
    });

    mockState.getTags.mockReturnValue(['runner', 'shared']);
    let currentAttachment: any = { activeJobs: ['run-1'], recentJobs: [] };
    mockWs.deserializeAttachment.mockImplementation(() => currentAttachment);
    mockWs.serializeAttachment.mockImplementation((val: any) => { currentAttachment = val; });

    const stateManager = new StateManager(mockState);
    stateManager.runners.add(mockWs);
    stateManager.jobs.set('run-1', mockWs);

    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    await handler.handleMessage(mockWs, JSON.stringify({
      type: 'event',
      runId: 'run-1',
      payload: { type: 'complete', data: {} }
    }));

    for (const call of mockState.waitUntil.mock.calls) {
      await call[0];
    }

    expect(mockState.storage.put).toHaveBeenCalledWith('finished_runs', ['run-1']);
    expect(stateManager.jobs.has('run-1')).toBe(false);
    expect(stateManager.jobs.get('run-2')).toBe(mockWs);
    expect(currentAttachment.activeJobs).toEqual(['run-2']);
    expect(currentAttachment.recentJobs).toEqual(['run-1']);
    expect(mockWs.send).toHaveBeenCalledTimes(1);
    expect(JSON.parse(mockWs.send.mock.calls[0][0]).payload.runId).toBe('run-2');
  });

  it('falls back to processFindingsQueueMessages when FINDINGS_QUEUE.send fails on a terminal event (Review #3)', async () => {
    const mockProcessFindings = vi.fn().mockResolvedValue(undefined);
    (ScansRepository as any).mockImplementation(function () {
      return {
        getActiveScans: vi.fn().mockResolvedValue([]),
        processFindingsQueueMessages: mockProcessFindings,
      };
    });

    mockEnv.JWT_SECRET = 'prod-secret';
    mockEnv.FINDINGS_QUEUE.send.mockRejectedValueOnce(new Error('Queue down'));
    mockState.getTags.mockReturnValue(['runner']);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-456'] });

    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    await handler.handleMessage(mockWs, JSON.stringify({
      type: 'event',
      runId: 'run-456',
      payload: { type: 'complete', data: {} }
    }));

    for (const call of mockState.waitUntil.mock.calls) {
      await call[0];
    }

    expect(mockProcessFindings).toHaveBeenCalledWith([
      { body: { scanId: 'run-456', type: 'event', payload: { type: 'complete', data: {} } } }
    ]);
  });

  it('should handle runner connection close by deleting runner resources', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.runners.add(mockWs);
    stateManager.pendingChallenges.set(mockWs, 'nonce');
    stateManager.jobs.set('run-789', mockWs);

    await handler.handleClose(mockWs, 1001, 'Going Away', true);

    expect(stateManager.runners.has(mockWs)).toBe(false);
    expect(stateManager.pendingChallenges.has(mockWs)).toBe(false);
    expect(stateManager.jobs.has('run-789')).toBe(false);
  });

  it('should handle handleError by closing with code 1011', async () => {
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    const spyClose = vi.spyOn(handler, 'handleClose').mockResolvedValue();

    await handler.handleError(mockWs, new Error('Websocket crash'));

    expect(spyClose).toHaveBeenCalledWith(mockWs, 1011, 'Error', false);
  });

  it('should decode and parse ArrayBuffer messages correctly', async () => {
    mockState.getTags.mockReturnValue(['runner-pending', 'name:test-runner', 'version:1.2.3', 'user_id:user-1', 'aabbccddeeff']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.pendingChallenges.set(mockWs, 'challenge-nonce-123');

    const msg = {
      type: 'challenge_response',
      signature: '1122334455'
    };

    const encoded = new TextEncoder().encode(JSON.stringify(msg));
    const arrayBuffer = encoded.buffer;
    if (!(arrayBuffer instanceof ArrayBuffer)) throw new Error('Expected ArrayBuffer');
    vi.spyOn(queueService, 'checkAndDispatchQueuedScans').mockResolvedValue();

    await handler.handleMessage(mockWs, arrayBuffer);

    expect(spyImportKey).toHaveBeenCalled();
    expect(spyVerify).toHaveBeenCalled();
    expect(stateManager.runners.has(mockWs)).toBe(true);
  });

  it('should return early on message if type is invalid', async () => {
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    await handler.handleMessage(mockWs, {} as any);
    expect(spyImportKey).not.toHaveBeenCalled();
  });

  it('should log verify fail if verification throws error', async () => {
    mockState.getTags.mockReturnValue(['runner-pending', 'aabbccddeeff']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.pendingChallenges.set(mockWs, 'challenge-nonce-123');
    spyVerify.mockRejectedValue(new Error('verification logic failure'));

    const msg = {
      type: 'challenge_response',
      signature: '1122334455'
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));
    expect(mockLogError).toHaveBeenCalled();
    expect(mockWs.close).toHaveBeenCalledWith(1008, 'Authentication failed');
  });

  it('should close pending runner with Invalid auth request format if message JSON is invalid', async () => {
    mockState.getTags.mockReturnValue(['runner-pending', 'aabbccddeeff']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.pendingChallenges.set(mockWs, 'challenge-nonce-123');

    await handler.handleMessage(mockWs, 'invalid_json');
    expect(mockLogError).toHaveBeenCalled();
    expect(mockWs.close).toHaveBeenCalledWith(1008, 'Invalid auth request format');
  });

  it('should log error if background swagger cache write fails', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    const mockResolve = vi.fn();
    stateManager.pendingParses.set('req-123', mockResolve);
    stateManager.pendingParseUrls.set('req-123', 'http://api.target/swagger.json');
    stateManager.pendingParseRunners.set('req-123', mockWs);

    mockGetCachedSwaggerDetails.mockRejectedValue(new Error('R2 write error'));

    const msg = {
      type: 'parse_result',
      reqId: 'req-123',
      payload: {
        basePath: 'http://example.com',
        endpoints: []
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    const waitUntilPromise = mockState.waitUntil.mock.calls[0]?.[0];
    if (waitUntilPromise) {
      await waitUntilPromise;
    }
    expect(mockLogError).toHaveBeenCalled();
  });

  it('should catch and log error if clientPayload.basePath is not a string', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    const mockResolve = vi.fn();
    stateManager.pendingParses.set('req-123', mockResolve);
    stateManager.pendingParseUrls.set('req-123', 'http://api.target/swagger.json');
    stateManager.pendingParseRunners.set('req-123', mockWs);

    const msg = {
      type: 'parse_result',
      reqId: 'req-123',
      payload: {
        basePath: 1234, // not a string
        endpoints: []
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));
    expect(mockLogError).toHaveBeenCalled();
  });

  it('should log error if FINDINGS_QUEUE.send fails', async () => {
    // Production mode (non test-secret JWT) routes events through the queue.
    mockEnv.JWT_SECRET = 'prod-secret';
    mockState.getTags.mockReturnValue(['runner']);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-456'] });
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    mockEnv.FINDINGS_QUEUE.send.mockRejectedValue(new Error('Queue unavailable'));

    const msg = {
      type: 'event',
      runId: 'run-456',
      payload: {
        type: 'log',
        message: 'Scan started'
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    const waitUntilPromise = mockState.waitUntil.mock.calls[0]?.[0];
    if (waitUntilPromise) {
      await waitUntilPromise;
    }
    expect(mockLogError).toHaveBeenCalled();
  });

  it('should log error if runner message is invalid JSON', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    await handler.handleMessage(mockWs, 'invalid_json');
    expect(mockLogError).toHaveBeenCalled();
  });

  it('should handle client connection ws.send throwing error gracefully', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-456'] });
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    const throwingClientWs = {
      send: vi.fn().mockImplementation(() => {
        throw new Error('connection closed');
      })
    };
    stateManager.clients.set('run-456', new Set([throwingClientWs as any]));

    const msg = {
      type: 'event',
      runId: 'run-456',
      payload: {
        type: 'log',
        message: 'Scan status'
      }
    };

    await expect(handler.handleMessage(mockWs, JSON.stringify(msg))).resolves.not.toThrow();
  });

  it('should support cleanups when event payload has type: complete', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.jobs.set('run-456', mockWs);
    mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['run-456'] });

    const msg = {
      type: 'event',
      runId: 'run-456',
      payload: {
        type: 'complete'
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    expect(stateManager.jobs.has('run-456')).toBe(false);
  });

  it('should close pending runner when challenge authentication state is missing from pendingChallenges', async () => {
    mockState.getTags.mockReturnValue(['runner-pending', 'aabbccddeeff']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    const msg = {
      type: 'challenge_response',
      signature: '1122334455'
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));
    expect(mockWs.close).toHaveBeenCalledWith(1008, 'Invalid authentication state');
  });

  it('should log warning if verified private runner version is outdated', async () => {
    mockState.getTags.mockReturnValue(['runner-pending', 'name:my-runner', 'version:v0.9.0', 'aabbccddeeff']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    stateManager.pendingChallenges.set(mockWs, 'challenge-nonce-123');

    const msg = {
      type: 'challenge_response',
      signature: '1122334455'
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));
    expect(mockLogWarn).toHaveBeenCalled();
  });

  it('should write cache to R2 when existing swagger details endpoints hash differs from new endpoints hash', async () => {
    mockState.getTags.mockReturnValue(['runner']);
    const stateManager = new StateManager(mockState);
    const queueService = new QueueService(mockEnv, mockState, stateManager);
    const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

    const mockResolve = vi.fn();
    stateManager.pendingParses.set('req-123', mockResolve);
    stateManager.pendingParseUrls.set('req-123', 'http://api.target/swagger.json');
    stateManager.pendingParseRunners.set('req-123', mockWs);

    mockGetCachedSwaggerDetails.mockResolvedValue({
      endpoints_hash: 'different-old-hash',
      endpoints_r2_key: 'specs/parsed/old-key.json',
      raw_spec_r2_key: 'specs/raw/old-key.json'
    });

    const msg = {
      type: 'parse_result',
      reqId: 'req-123',
      payload: {
        basePath: 'http://example.com',
        endpoints: [{ path: '/users', method: 'GET' }],
        rawSpec: 'raw-swagger-content'
      }
    };

    await handler.handleMessage(mockWs, JSON.stringify(msg));

    const waitUntilPromise = mockState.waitUntil.mock.calls[0]?.[0];
    if (waitUntilPromise) {
      await waitUntilPromise;
    }
    expect(mockEnv.STORAGE.put).toHaveBeenCalled();
    expect(mockUpsertSwaggerCache).toHaveBeenCalled();
  });

  describe('T2 acceptance tests: runner runId validation', () => {
    it('drops event/error/complete/checkpoint for a runId not in activeJobs without queue send, D1 write or client broadcast', async () => {
      const mockProcessFindings = vi.fn().mockResolvedValue(undefined);
      (ScansRepository as any).mockImplementation(function () {
        return {
          processFindingsQueueMessages: mockProcessFindings,
        };
      });

      mockState.getTags.mockReturnValue(['runner', 'runner-tag-abc']);
      mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['legit-job'] });

      const stateManager = new StateManager(mockState);
      const queueService = new QueueService(mockEnv, mockState, stateManager);
      const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

      stateManager.clients.set('victim-run', new Set([mockClientWs]));

      // 1. Foreign event
      const foreignEventMsg = {
        type: 'event',
        runId: 'victim-run',
        payload: { type: 'finding', data: 'malicious' }
      };
      await handler.handleMessage(mockWs, JSON.stringify(foreignEventMsg));

      // 2. Foreign complete
      const foreignCompleteMsg = {
        type: 'event',
        runId: 'victim-run',
        payload: { type: 'complete', summary: {} }
      };
      await handler.handleMessage(mockWs, JSON.stringify(foreignCompleteMsg));

      // 3. Foreign error
      const foreignErrorMsg = {
        type: 'error',
        runId: 'victim-run',
        payload: { error: 'evil abort' }
      };
      await handler.handleMessage(mockWs, JSON.stringify(foreignErrorMsg));

      // 4. Empty or non-string runId
      await handler.handleMessage(mockWs, JSON.stringify({ type: 'event', runId: '', payload: {} }));
      await handler.handleMessage(mockWs, JSON.stringify({ type: 'event', runId: null, payload: {} }));

      // Assertions: no queue send, no D1 write, no broadcast, no activeJobs mutation
      expect(mockEnv.FINDINGS_QUEUE.send).not.toHaveBeenCalled();
      expect(mockProcessFindings).not.toHaveBeenCalled();
      expect(mockClientWs.send).not.toHaveBeenCalled();
      expect(mockWs.serializeAttachment).not.toHaveBeenCalled();
      expect(mockLogError).toHaveBeenCalledWith(
        expect.anything(),
        "Coordinator",
        expect.stringContaining("unauthorized or invalid runId"),
        expect.objectContaining({ tags: ['runner', 'runner-tag-abc'] })
      );
    });

    it('processes messages for legitimate jobs including after simulated hibernation where only attachment remains', async () => {
      mockEnv.JWT_SECRET = 'prod-secret';
      mockState.getTags.mockReturnValue(['runner']);
      // Simulated hibernation: stateManager.jobs is empty (in-memory state cleared), only attachment exists
      mockWs.deserializeAttachment.mockReturnValue({ activeJobs: ['hibernated-job'] });

      const stateManager = new StateManager(mockState);
      expect(stateManager.jobs.size).toBe(0);

      const queueService = new QueueService(mockEnv, mockState, stateManager);
      const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

      stateManager.clients.set('hibernated-job', new Set([mockClientWs]));

      const legitMsg = {
        type: 'event',
        runId: 'hibernated-job',
        payload: { type: 'log', message: 'Legitimate log' }
      };

      await handler.handleMessage(mockWs, JSON.stringify(legitMsg));

      expect(mockEnv.FINDINGS_QUEUE.send).toHaveBeenCalledWith({
        scanId: 'hibernated-job',
        type: 'event',
        payload: legitMsg.payload
      });
      expect(dashboardMessages(mockClientWs)).toContainEqual(legitMsg.payload);
    });
  });

  describe('Round 4 item 5: post-complete runner_log gate and recentJobs', () => {
    it('allows runner_log event for runId in recentJobs post-complete and forwards it', async () => {
      mockEnv.JWT_SECRET = 'prod-secret';
      mockState.getTags.mockReturnValue(['runner']);
      mockWs.deserializeAttachment.mockReturnValue({
        activeJobs: [],
        recentJobs: ['completed-job']
      });

      const stateManager = new StateManager(mockState);
      const queueService = new QueueService(mockEnv, mockState, stateManager);
      const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

      stateManager.clients.set('completed-job', new Set([mockClientWs]));

      const logMsg = {
        type: 'event',
        runId: 'completed-job',
        payload: { type: 'runner_log', message: 'Generating WAF patch...' }
      };

      await handler.handleMessage(mockWs, JSON.stringify(logMsg));

      expect(mockEnv.FINDINGS_QUEUE.send).toHaveBeenCalledWith({
        scanId: 'completed-job',
        type: 'event',
        payload: logMsg.payload
      });
      expect(dashboardMessages(mockClientWs)).toContainEqual(logMsg.payload);
      expect(mockLogError).not.toHaveBeenCalled();
    });

    it('silently drops redundant error and non-runner_log events for runId in recentJobs without logError', async () => {
      mockEnv.JWT_SECRET = 'prod-secret';
      mockState.getTags.mockReturnValue(['runner']);
      mockWs.deserializeAttachment.mockReturnValue({
        activeJobs: [],
        recentJobs: ['completed-job']
      });

      const stateManager = new StateManager(mockState);
      const queueService = new QueueService(mockEnv, mockState, stateManager);
      const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

      stateManager.clients.set('completed-job', new Set([mockClientWs]));

      // 1. Redundant error event
      const errorMsg = {
        type: 'error',
        runId: 'completed-job',
        payload: { error: 'redundant error' }
      };
      await handler.handleMessage(mockWs, JSON.stringify(errorMsg));

      // 2. Non-runner_log event (e.g. finding)
      const findingMsg = {
        type: 'event',
        runId: 'completed-job',
        payload: { type: 'finding', data: 'stray finding' }
      };
      await handler.handleMessage(mockWs, JSON.stringify(findingMsg));

      // Should be silently dropped: no queue send, no client send, no logError
      expect(mockEnv.FINDINGS_QUEUE.send).not.toHaveBeenCalled();
      expect(mockClientWs.send).not.toHaveBeenCalled();
      expect(mockLogError).not.toHaveBeenCalled();
    });

    it('bounds recentJobs to 20 jobs FIFO on job completion', async () => {
      mockState.getTags.mockReturnValue(['runner']);
      const stateManager = new StateManager(mockState);
      const queueService = new QueueService(mockEnv, mockState, stateManager);
      const handler = new WebSocketHandler(mockEnv, mockState, stateManager, queueService);

      // Start with 20 existing recent jobs
      const existingRecent = Array.from({ length: 20 }, (_, i) => `job-${i}`);
      let currentAttachment: any = {
        activeJobs: ['job-20'],
        recentJobs: [...existingRecent]
      };
      mockWs.deserializeAttachment.mockImplementation(() => currentAttachment);
      mockWs.serializeAttachment.mockImplementation((val: any) => { currentAttachment = val; });

      // Complete job-20
      const completeMsg = {
        type: 'event',
        runId: 'job-20',
        payload: { type: 'complete', summary: {} }
      };
      await handler.handleMessage(mockWs, JSON.stringify(completeMsg));

      expect(currentAttachment.activeJobs).toEqual([]);
      expect(currentAttachment.recentJobs.length).toBe(20);
      expect(currentAttachment.recentJobs[0]).toBe('job-1'); // job-0 was shifted out
      expect(currentAttachment.recentJobs[19]).toBe('job-20'); // job-20 is newest
    });
  });
});
