// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { RouteHandler, HandlerContext } from './types';
import { ulid } from 'ulidx';
import { configForRunner, isRunnerOwnedBy } from '../runnerAccess';

/** How long the dashboard waits for a runner's retest_result; the runner gives up at 25 s. */
export const RETEST_TIMEOUT_MS = 30_000;

const json = (body: unknown, status: number) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/**
 * POST /retest: sends one finding's request to a runner to be sent again (runner.Retest) and
 * answers with the runner's retest_result. The body carries the project's credentials and target,
 * so, as for a parse, it goes only to the caller's own runner or an operator shared runner, never
 * to another tenant's; and only the runner it went to may answer (WebSocketHandler).
 */
export class RetestHandler implements RouteHandler {
  async handle(request: Request, _url: URL, context: HandlerContext): Promise<Response> {
    let body: { userId?: string; config?: unknown; request?: unknown };
    try {
      body = JSON.parse(await request.text());
    } catch {
      return json({ error: 'Invalid JSON body' }, 400);
    }
    if (!body || typeof body !== 'object' || !body.config || typeof body.config !== 'object' || !body.request || typeof body.request !== 'object') {
      return json({ error: 'Missing config or request' }, 400);
    }

    const authDisabled = String(context.env.AUTH_ENABLED) === 'false';
    if (!authDisabled && !body.userId) {
      return json({ error: 'Unauthorized' }, 401);
    }

    const activeRunners = Array.from(context.stateManager.runners);
    let runnerWs: WebSocket | null = null;
    if (authDisabled) {
      runnerWs = activeRunners[0] || null;
    } else {
      runnerWs = activeRunners.find(r =>
        !context.stateManager.isSharedRunner(r) && isRunnerOwnedBy(context.state.getTags(r), body.userId!)
      ) || null;
    }
    if (!runnerWs) {
      runnerWs = activeRunners.find(r => context.stateManager.isSharedRunner(r)) || null;
    }
    if (!runnerWs) {
      return json({ error: 'No runner is connected to retest on. Start a runner agent and try again.' }, 503);
    }

    const reqId = ulid();
    context.stateManager.pendingRetestRunners.set(reqId, runnerWs);
    try {
      runnerWs.send(JSON.stringify({
        type: 'retest_request',
        reqId,
        // A shared runner sits on the operator's network: the tenant's allow_private_ips is
        // dropped there, as for a scan.
        payload: { config: configForRunner(body.config, context.state.getTags(runnerWs), context.env), request: body.request },
      }));
    } catch {
      context.stateManager.pendingRetestRunners.delete(reqId);
      return json({ error: 'Failed to send the retest to the runner' }, 502);
    }

    return new Promise<Response>((resolve) => {
      context.stateManager.pendingRetests.set(reqId, resolve);
      setTimeout(() => {
        if (context.stateManager.pendingRetests.has(reqId)) {
          context.stateManager.pendingRetests.delete(reqId);
          context.stateManager.pendingRetestRunners.delete(reqId);
          resolve(json({ error: 'The runner did not answer the retest in time' }, 504));
        }
      }, RETEST_TIMEOUT_MS);
    });
  }
}

/**
 * Resolves the pending retest a runner's retest_result answers. Returns false (and changes
 * nothing) when the message came from a runner the retest was not sent to.
 */
export function resolveRetest(
  stateManager: { pendingRetests: Map<string, (r: Response) => void>; pendingRetestRunners: Map<string, WebSocket> },
  ws: WebSocket,
  msg: { reqId?: unknown; payload?: any },
): boolean {
  const reqId = typeof msg.reqId === 'string' ? msg.reqId : '';
  if (!reqId || stateManager.pendingRetestRunners.get(reqId) !== ws) return false;
  stateManager.pendingRetestRunners.delete(reqId);
  const resolve = stateManager.pendingRetests.get(reqId);
  if (!resolve) return false;
  stateManager.pendingRetests.delete(reqId);
  const payload = msg.payload ?? { error: 'Empty retest result' };
  resolve(json(payload, payload && typeof payload === 'object' && 'error' in payload && payload.error ? 502 : 200));
  return true;
}
