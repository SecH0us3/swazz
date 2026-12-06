// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { RequestHandler } from '../../../src/coordinator/RequestHandler';
import { StateManager } from '../../../src/coordinator/StateManager';
import { resolveRetest, RETEST_TIMEOUT_MS } from '../../../src/coordinator/handlers/retest';

const ws = (name: string): any => ({ name, send: vi.fn(), close: vi.fn(), deserializeAttachment: () => ({}), serializeAttachment: vi.fn() });

describe('coordinator /retest', () => {
  let state: any;
  let env: any;
  let tags: Map<any, string[]>;

  beforeEach(() => {
    tags = new Map();
    state = {
      getWebSockets: vi.fn().mockReturnValue([]),
      getTags: vi.fn((w: any) => tags.get(w) || []),
      acceptWebSocket: vi.fn(),
      storage: { put: vi.fn(), get: vi.fn(), delete: vi.fn() },
    };
    env = { AUTH_ENABLED: 'true' };
  });
  afterEach(() => vi.useRealTimers());

  const post = (sm: StateManager, body: unknown) =>
    new RequestHandler(env, state, sm, { checkAndDispatchQueuedScans: vi.fn() } as any)
      .handle(new Request('http://internal/retest', { method: 'POST', body: JSON.stringify(body) }));

  const body = (userId: string) => ({
    userId,
    config: { base_url: 'https://api.example', global_headers: { Authorization: 'Bearer secret' }, Security: { Allow_Private_IPs: true } },
    request: { method: 'GET', path: '/x', ruleIds: ['swazz/bfla'] },
  });

  it('sends the retest only to the caller\'s own runner and resolves with its answer', async () => {
    const sm = new StateManager(state);
    const other = ws('other'), mine = ws('mine'), shared = ws('shared');
    tags.set(other, ['runner', 'user_id:attacker']);
    tags.set(mine, ['runner', 'user_id:alice']);
    tags.set(shared, ['runner', 'shared']);
    sm.runners.add(other); sm.runners.add(shared); sm.runners.add(mine);

    const pending = post(sm, body('alice'));
    await vi.waitFor(() => expect(mine.send).toHaveBeenCalled());
    expect(other.send).not.toHaveBeenCalled();
    expect(shared.send).not.toHaveBeenCalled();

    const sent = JSON.parse(mine.send.mock.calls[0][0]);
    expect(sent.type).toBe('retest_request');
    expect(sent.payload.config.global_headers.Authorization).toBe('Bearer secret');
    expect(sent.payload).not.toHaveProperty('userId');
    expect(sent.payload.config.Security.Allow_Private_IPs).toBe(true); // the user's own runner keeps its policy

    // Another runner answering with the same reqId is ignored.
    expect(resolveRetest(sm, other, { reqId: sent.reqId, payload: { verdicts: [{ verdict: 'not_reproduced' }] } })).toBe(false);
    expect(resolveRetest(sm, mine, { reqId: sent.reqId, payload: { status: 200, verdicts: [{ ruleId: 'swazz/bfla', verdict: 'reproduced' }] } })).toBe(true);

    const res = await pending;
    expect(res.status).toBe(200);
    expect((await res.json() as any).verdicts[0].verdict).toBe('reproduced');
    expect(sm.pendingRetests.size).toBe(0);
    expect(sm.pendingRetestRunners.size).toBe(0);
  });

  it('falls back to a shared runner, never to another tenant\'s', async () => {
    const sm = new StateManager(state);
    const other = ws('other');
    tags.set(other, ['runner', 'user_id:bob']);
    sm.runners.add(other);
    const res = await post(sm, body('alice'));
    expect(res.status).toBe(503);
    expect(other.send).not.toHaveBeenCalled();

    const shared = ws('shared');
    tags.set(shared, ['runner', 'shared']);
    sm.runners.add(shared);
    const pending = post(sm, body('alice'));
    await vi.waitFor(() => expect(shared.send).toHaveBeenCalled());
    const { reqId } = JSON.parse(shared.send.mock.calls[0][0]);
    expect(JSON.parse(shared.send.mock.calls[0][0]).payload.config.security.allow_private_ips).toBe(false);
    resolveRetest(sm, shared, { reqId, payload: { error: 'the project has no base URL' } });
    expect((await pending).status).toBe(502);
  });

  it('rejects a body without config or request, and an anonymous caller when auth is on', async () => {
    const sm = new StateManager(state);
    expect((await post(sm, { userId: 'alice', request: {} })).status).toBe(400);
    expect((await post(sm, { ...body(''), userId: undefined })).status).toBe(401);
    const res = await new RequestHandler(env, state, sm, {} as any)
      .handle(new Request('http://internal/retest', { method: 'POST', body: '{nope' }));
    expect(res.status).toBe(400);
  });

  it('times out when the runner never answers and forgets the retest', async () => {
    vi.useFakeTimers();
    const sm = new StateManager(state);
    const mine = ws('mine');
    tags.set(mine, ['runner', 'user_id:alice']);
    sm.runners.add(mine);
    const pending = post(sm, body('alice'));
    await vi.waitFor(() => expect(mine.send).toHaveBeenCalled());
    await vi.advanceTimersByTimeAsync(RETEST_TIMEOUT_MS + 1);
    expect((await pending).status).toBe(504);
    expect(sm.pendingRetests.size).toBe(0);
    expect(sm.pendingRetestRunners.size).toBe(0);
  });
});
