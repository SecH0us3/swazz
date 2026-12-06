// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { UNCACHED_PARSE } from './handlers/parse';
import { Env } from '../env';
import { StateManager } from './StateManager';
import { QueueService } from './QueueService';
import { ScansRepository, sanitizeOobPending } from '../repositories/scans';
import { ulid } from 'ulidx';
import { isVersionOutdated, getPublicKeyFromTags, getRunIdFromTags, markScanFinished } from './utils';
import { resumeRuns } from './resume';
import { logError, logWarn } from '../../../common/logging/logger';
import { runnerErrorText, redactRunnerLogText, UNKNOWN_FAILURE } from '../utils/runnerMessages';
import { resolveRetest } from './handlers/retest';

export class WebSocketHandler {
  constructor(
    private env: Env,
    private state: DurableObjectState,
    private stateManager: StateManager,
    private queueService: QueueService
  ) {}

  async handleMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    let messageStr: string;
    if (typeof message === 'string') {
      messageStr = message;
    } else if (message instanceof ArrayBuffer) {
      messageStr = new TextDecoder().decode(message);
    } else {
      return;
    }

    const tags = this.state.getTags(ws);
    
    if (tags.includes('runner-pending') && !this.stateManager.runners.has(ws)) {
      try {
        const msg = JSON.parse(messageStr);
        if (msg.type === 'challenge_response') {
          const nonce = this.stateManager.pendingChallenges.get(ws);
          const publicKey = getPublicKeyFromTags(tags);
          if (!nonce || !publicKey) {
            ws.close(1008, "Invalid authentication state");
            return;
          }
          
          const signature = msg.signature;
          let isValid = false;
          try {
            const pubKeyBuffer = new Uint8Array(publicKey.match(/.{1,2}/g)!.map((byte: string) => parseInt(byte, 16)));
            const cryptoKey = await crypto.subtle.importKey(
              "raw",
              pubKeyBuffer,
              { name: "Ed25519" },
              true,
              ["verify"]
            );
            const nonceBuffer = new TextEncoder().encode(nonce);
            const signatureBuffer = new Uint8Array(signature.match(/.{1,2}/g)!.map((byte: string) => parseInt(byte, 16)));
            
            isValid = await crypto.subtle.verify(
              "Ed25519",
              cryptoKey,
              signatureBuffer,
              nonceBuffer
            );
          } catch (err) {
            logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Runner Ed25519 verify failed", { error: err });
          }
          
          if (isValid) {
            this.stateManager.pendingChallenges.delete(ws);
            this.stateManager.runners.add(ws);
            const { resume, ...attachment } = ws.deserializeAttachment() as { connectionId?: string; resume?: unknown } | null || {};
            ws.serializeAttachment({ ...attachment, authenticated: true });
            // Runs claimed in the connection URL are handed over only now that the key is proven.
            await resumeRuns({ env: this.env, state: this.state, stateManager: this.stateManager }, ws, resume);
            ws.send(JSON.stringify({ type: 'auth_ok' }));
            
            const versionTag = tags.find(t => t.startsWith('version:'));
            const version = versionTag ? versionTag.substring(8) : 'v0.0.0';
            const nameTag = tags.find(t => t.startsWith('name:'));
            const name = nameTag ? nameTag.substring(5) : 'Unnamed Runner';
            const coordinatorVersion = this.env.VERSION || '1.0.0';
            if (isVersionOutdated(version, coordinatorVersion)) {
              logWarn({ env: this.env, executionCtx: this.state }, "Coordinator", `[Runner Connection] Outdated runner agent connected: '${name}' is running version ${version}, but coordinator expects version ${coordinatorVersion}. Please update the agent.`);
            }

            await this.queueService.checkAndDispatchQueuedScans(ws);
          } else {
            ws.send(JSON.stringify({ type: 'auth_failed', error: 'Invalid challenge signature' }));
            ws.close(1008, "Authentication failed");
          }
        }
      } catch (err) {
        logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Failed to process runner challenge response", { error: err });
        ws.close(1008, "Invalid auth request format");
      }
      return;
    }
    
    if (tags.includes('runner') || this.stateManager.runners.has(ws)) {
      try {
        const msg = JSON.parse(messageStr);
        
        if (msg.type === 'retest_result') {
          // Only the runner the retest was sent to may answer it (handlers/retest.ts).
          resolveRetest(this.stateManager, ws, msg);
          return;
        }

        if (msg.type === 'parse_result') {
          // Only the runner the request was sent to may answer it; anything else is ignored.
          if (this.stateManager.pendingParseRunners.get(msg.reqId) !== ws) {
            return;
          }
          this.stateManager.pendingParseRunners.delete(msg.reqId);
          const resolve = this.stateManager.pendingParses.get(msg.reqId);
          // Per-user cache key (see swaggerCacheKey), so this runner can only fill its requester's cache.
          const urlStr = this.stateManager.pendingParseUrls.get(msg.reqId);
          this.stateManager.pendingParseUrls.delete(msg.reqId);
          
          if (resolve) {
            this.stateManager.pendingParses.delete(msg.reqId);
            
            if (msg.payload && !msg.payload.error && urlStr && urlStr !== UNCACHED_PARSE) {
              const scansRepo = new ScansRepository(this.env);
              const storage = this.env.STORAGE;
              
              this.state.waitUntil((async () => {
                try {
                  const basePath = msg.payload.basePath || '';
                  const endpoints = msg.payload.endpoints || [];
                  const rawSpec = msg.payload.rawSpec || '';
                  const endpointsJson = JSON.stringify(endpoints);
                  
                  const hashBuffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(endpointsJson));
                  const hashArray = Array.from(new Uint8Array(hashBuffer));
                  const endpointsHash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
                  
                  const existing = await scansRepo.getCachedSwaggerDetails(urlStr);
                    
                  let endpointsR2Key = existing?.endpoints_r2_key;
                  let rawSpecR2Key = existing?.raw_spec_r2_key;
                  let shouldWriteR2 = false;
                  
                  if (!existing) {
                    endpointsR2Key = `specs/parsed/${ulid()}.json`;
                    rawSpecR2Key = `specs/raw/${ulid()}.json`;
                    shouldWriteR2 = true;
                  } else if (existing.endpoints_hash !== endpointsHash) {
                    shouldWriteR2 = true;
                  }
                  
                  if (shouldWriteR2) {
                    await storage.put(endpointsR2Key!, endpointsJson);
                    if (rawSpec) {
                      await storage.put(rawSpecR2Key!, rawSpec);
                    }
                  }
                  
                  await scansRepo.upsertSwaggerCache(urlStr, basePath, endpointsHash, endpointsR2Key, rawSpecR2Key);
                } catch (cacheErr) {
                  logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Failed to write swagger cache in background", { error: cacheErr });
                }
              })());
            }

            const clientPayload = { ...msg.payload };
            if (clientPayload.rawSpec !== undefined) {
              delete clientPayload.rawSpec;
            }
            if (clientPayload.basePath !== undefined) {
              if (typeof clientPayload.basePath !== 'string') {
                throw new TypeError('clientPayload.basePath must be a string');
              }
              if (clientPayload.basePath.includes("bbad.secmy.app")) {
                const isLocal = this.env.JWT_SECRET === 'test-secret';
                if (isLocal) {
                  clientPayload.basePath = clientPayload.basePath.replace(/(https?:\/\/)?bbad\.secmy\.app/, "http://127.0.0.1:8788");
                }
              }
            }
            
            resolve(new Response(JSON.stringify(clientPayload), { status: 200, headers: { 'Content-Type': 'application/json' } }));
          }
        }
        if (msg.type === 'ack_request') {
          // Acknowledged delivery (delivery.ts): the tail of a run this connection owns.
          const attachment = (ws.deserializeAttachment?.() || {}) as { activeJobs?: string[]; recentJobs?: string[] };
          const owned = typeof msg.runId === 'string' && msg.runId !== '' &&
            ((attachment.activeJobs ?? []).includes(msg.runId) || (attachment.recentJobs ?? []).includes(msg.runId));
          if (owned) this.state.waitUntil(this.stateManager.delivery.requested(ws, msg.runId, msg.exec, msg.seq));
          return;
        }
        if (msg.type === 'event' || msg.type === 'error') {
          const runId = msg.runId;

          const attachment = (ws.deserializeAttachment?.() || {}) as { activeJobs?: string[]; recentJobs?: string[] };
          const activeJobs = attachment.activeJobs ?? [];
          const recentJobs = attachment.recentJobs ?? [];

          if (typeof runId !== 'string' || runId === '') {
            logError(
              { env: this.env, executionCtx: this.state },
              "Coordinator",
              `Runner sent unauthorized or invalid runId: ${runId}`,
              { tags, runId }
            );
            return;
          }

          if (!activeJobs.includes(runId)) {
            if (recentJobs.includes(runId)) {
              if (msg.type === 'event' && msg.payload?.type === 'runner_log') {
                // accept only runner_log, proceed to forward and broadcast
              } else {
                // silently drop anything else (no logError)
                return;
              }
            } else {
              // A replay may repeat many refused events; log the first of each run per connection.
              if (msg.seq === undefined || this.stateManager.delivery.firstRefusal(ws, runId)) {
                logError(
                  { env: this.env, executionCtx: this.state },
                  "Coordinator",
                  `Runner sent unauthorized or invalid runId: ${runId}`,
                  { tags, runId }
                );
              }
              return;
            }
          }

          // Acknowledged delivery (delivery.ts): a replayed event the coordinator already has is dropped.
          const sequenced = msg.seq !== undefined;
          if (sequenced) {
            const verdict = await this.stateManager.delivery.accept(runId, msg.exec, msg.seq);
            if (verdict === 'invalid') {
              logError({ env: this.env, executionCtx: this.state }, "Coordinator", `Runner sent an invalid seq for run ${runId}`, { tags, runId });
              return;
            }
            if (verdict === 'duplicate') {
              await this.stateManager.delivery.duplicate(ws, runId);
              return;
            }
          }

          let shouldCleanup = false;
          if (msg.type === 'error') {
            shouldCleanup = true;
          } else if (msg.type === 'event' && msg.payload && (msg.payload.type === 'complete' || msg.payload.type === 'error')) {
            shouldCleanup = true;
          }

          // A runner log line reaches users (the dashboard, the stored runner log, a scan's
          // warnings): its URLs are kept to scheme and host, as they may carry credentials.
          if (msg.type === 'event' && msg.payload?.type === 'runner_log' && msg.payload.data && typeof msg.payload.data.message === 'string') {
            msg.payload = { ...msg.payload, data: { ...msg.payload.data, message: redactRunnerLogText(msg.payload.data.message) } };
          } else if (msg.type === 'event' && msg.payload?.type === 'error') {
            // An error from the runner's event bus: shown and stored like any runner error.
            msg.payload = { type: 'error', data: { message: runnerErrorText(msg.payload) || UNKNOWN_FAILURE } };
          }

          if (msg.type === 'event' && msg.payload?.type === 'oob_pending') {
            // Stored at once, here only: a callback can come seconds after the run ends
            // (handlers/oob.ts). The findings queue keeps only the event's token count.
            this.stateManager.noteOobHandOver(runId);
            const tokens = sanitizeOobPending(msg.payload.data);
            this.state.waitUntil(new ScansRepository(this.env).storeOobPending(runId, tokens).catch(err => {
              logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Failed to store handed-over OOB tokens", { error: err, runId });
            }));
          }

          // exec and seq make the stored event idempotent (eventIdFor), whichever path stores it.
          const body = sequenced
            ? { scanId: runId, type: msg.type, payload: msg.payload, exec: msg.exec, seq: msg.seq }
            : { scanId: runId, type: msg.type, payload: msg.payload };
          const writeToD1 = async () => {
            const scansRepo = new ScansRepository(this.env);
            await scansRepo.processFindingsQueueMessages([{ body }]);
          };
          const persist = (async () => {
            if (this.env.JWT_SECRET === 'test-secret') {
              // Local dev: write findings/events straight to D1, bypassing the
              // queue emulation. Miniflare's queue broker is unstable under the
              // high event volume of a fuzz run ("Unknown Internal Error (15000)")
              // and can take down `wrangler dev` mid-session.
              try {
                await writeToD1();
              } catch (qErr) {
                logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Failed to persist event to D1", { error: qErr });
              }
              return;
            }
            try {
              await this.env.FINDINGS_QUEUE.send(body);
            } catch (qErr) {
              logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Failed to send to FINDINGS_QUEUE", { error: qErr });
              // Straight to D1 instead: an acknowledged event must not be lost, and a terminal one
              // must not leave the scan stuck as 'dispatched'.
              try {
                await writeToD1();
              } catch (fallbackErr) {
                logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Failed to persist event to D1 after queue failure", { error: fallbackErr });
              }
            }
          })();
          this.state.waitUntil(persist);

          if (sequenced) {
            this.state.waitUntil(this.stateManager.delivery.persisted(runId, persist));
            const ack = this.stateManager.delivery.processed(ws, runId, msg.exec, msg.seq, shouldCleanup);
            if (ack) this.state.waitUntil(ack);
          }

          // The run's unanswered OOB tokens are for the coordinator (oob_pending), not the dashboard.
          // Published whether or not a dashboard is connected yet: one that connects later (or
          // reconnects) is sent what it missed (runStreams.ts).
          if (msg.payload?.type !== 'oob_pending') {
            // A runner error ({"error": ...}) has no type of its own; the dashboard needs one to
            // end the scan and show why (see utils/runnerMessages.ts).
            const outMsg = msg.type === 'error'
              ? { type: 'error', data: { message: runnerErrorText(msg.payload) || UNKNOWN_FAILURE } }
              : msg.payload;
            const retention = outMsg?.type === 'progress' ? 'latest' : 'all';
            this.stateManager.streams.publish(runId, outMsg, this.stateManager.clients.get(runId), retention);
          }

          if (shouldCleanup && runId) {
            this.stateManager.streams.ended(runId);
            this.stateManager.jobs.delete(runId);
            const attachment = ws.deserializeAttachment() as { authenticated?: boolean; activeJobs?: string[]; recentJobs?: string[] } | null || {};
            const activeJobs = attachment.activeJobs ? [...attachment.activeJobs] : [];
            const recentJobs = attachment.recentJobs ? [...attachment.recentJobs] : [];
            const index = activeJobs.indexOf(runId);
            if (index > -1) {
              activeJobs.splice(index, 1);
            }
            const rIndex = recentJobs.indexOf(runId);
            if (rIndex > -1) {
              recentJobs.splice(rIndex, 1);
            }
            recentJobs.push(runId);
            while (recentJobs.length > 20) {
              recentJobs.shift();
            }
            ws.serializeAttachment({ ...attachment, activeJobs, recentJobs });
            // Keeps the run's job_runner record until it is evicted from finished_runs, so a
            // reconnecting agent can still deliver the run's late log lines (see resume.ts).
            await markScanFinished(this.state.storage, runId);
            const dispatchPromise = this.queueService.checkAndDispatchQueuedScans(ws);
            if (typeof this.state.waitUntil === 'function') {
              this.state.waitUntil(dispatchPromise);
            } else {
              await dispatchPromise;
            }
          }
        }
      } catch (e) {
        logError({ env: this.env, executionCtx: this.state }, "Coordinator", "Failed to parse runner message", { error: e });
      }
    }
  }

  async handleClose(ws: WebSocket, code: number, reason: string, wasClean: boolean): Promise<void> {
    const tags = this.state.getTags(ws);
    if (tags.includes('runner') || tags.includes('runner-pending')) {
      this.stateManager.runners.delete(ws);
      this.stateManager.pendingChallenges.delete(ws);
      for (const [runId, r] of this.stateManager.jobs.entries()) {
        if (r === ws) {
          this.stateManager.jobs.delete(runId);
        }
      }
    } else if (tags.includes('client')) {
      const runId = getRunIdFromTags(tags);
      if (runId && this.stateManager.clients.has(runId)) {
        this.stateManager.clients.get(runId)!.delete(ws);
        if (this.stateManager.clients.get(runId)!.size === 0) {
          this.stateManager.clients.delete(runId);
        }
      }
    }
  }

  async handleError(ws: WebSocket, error: any): Promise<void> {
    await this.handleClose(ws, 1011, "Error", false);
  }
}
