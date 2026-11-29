// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

/**
 * @vitest-environment node
 */
import { describe, it, expect } from 'vitest';
import worker from './worker';

const SHELL = '<!doctype html><title>swazz</title>';
const SHELL_ETAG = '"shell-v1"';

interface FakeAssets {
  fetch: (request: Request) => Promise<Response>;
  requests: Request[];
  cancelledMisses: number;
}

/** A stand-in for the Workers static-assets binding: / is the app shell, /favicon.svg a file, the rest a 404. */
function fakeAssets(): FakeAssets {
  const fake: FakeAssets = {
    requests: [],
    cancelledMisses: 0,
    async fetch(request: Request) {
      fake.requests.push(request);
      const { pathname } = new URL(request.url);
      if (pathname === '/') {
        if (request.headers.get('If-None-Match') === SHELL_ETAG) {
          return new Response(null, { status: 304, headers: { ETag: SHELL_ETAG } });
        }
        return new Response(request.method === 'HEAD' ? null : SHELL, {
          status: 200,
          headers: { 'Content-Type': 'text/html; charset=utf-8', ETag: SHELL_ETAG },
        });
      }
      if (pathname === '/favicon.svg') {
        return new Response('<svg/>', { status: 200, headers: { 'Content-Type': 'image/svg+xml' } });
      }
      const body = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('asset miss'));
        },
        cancel() {
          fake.cancelledMisses++;
        },
      });
      return new Response(body, { status: 404, headers: { 'Content-Type': 'text/html' } });
    },
  };
  return fake;
}

const navigate = { 'Sec-Fetch-Mode': 'navigate', Accept: 'text/html,application/xhtml+xml' };
const scriptFetch = { 'Sec-Fetch-Mode': 'no-cors', Accept: '*/*' };

async function call(path: string, init: RequestInit = {}) {
  const assets = fakeAssets();
  const env = { API_URL: 'https://api.invalid', ASSETS: assets as unknown as Fetcher };
  const response = await worker.fetch(new Request(`https://app.example${path}`, init), env);
  return { response, assets };
}

function expectSecurityHeaders(response: Response) {
  const csp = response.headers.get('Content-Security-Policy') || '';
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(response.headers.get('X-Frame-Options')).toBe('DENY');
  expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
}

describe('worker serveAsset', () => {
  it('serves the app shell at / with the CSP and no noindex', async () => {
    const { response } = await call('/', { headers: navigate });
    expect(response.status).toBe(200);
    expect(response.headers.get('Content-Type')).toContain('text/html');
    expect(response.headers.get('X-Robots-Tag')).toBeNull();
    expectSecurityHeaders(response);
    expect(await response.text()).toBe(SHELL);
  });

  it('passes a real file through with its own type and the CSP', async () => {
    const { response, assets } = await call('/favicon.svg', { headers: scriptFetch });
    expect(response.status).toBe(200);
    expect(response.headers.get('Content-Type')).toBe('image/svg+xml');
    expectSecurityHeaders(response);
    expect(assets.requests).toHaveLength(1);
  });

  it('serves the shell for a dashboard route, indexable, and discards the miss body', async () => {
    const { response, assets } = await call('/projects/p1/heatmap', { headers: navigate });
    expect(response.status).toBe(200);
    expect(response.headers.get('Content-Type')).toContain('text/html');
    expect(response.headers.get('X-Robots-Tag')).toBeNull();
    expectSecurityHeaders(response);
    expect(await response.text()).toBe(SHELL);
    expect(assets.cancelledMisses).toBe(1);
    expect(new URL(assets.requests[1].url).pathname).toBe('/');
  });

  it('serves the shell for /accept-invite with 200 and noindex', async () => {
    const { response } = await call('/accept-invite?token=abc', { headers: navigate });
    expect(response.status).toBe(200);
    expect(response.headers.get('Content-Type')).toContain('text/html');
    expect(response.headers.get('X-Robots-Tag')).toBe('noindex');
    expectSecurityHeaders(response);
    expect(await response.text()).toBe(SHELL);
  });

  it('forwards conditional headers for a deep link so a reload can get 304', async () => {
    const { response, assets } = await call('/projects/p1/heatmap', {
      headers: { ...navigate, 'If-None-Match': SHELL_ETAG, 'If-Modified-Since': 'Sat, 28 Nov 2026 00:00:00 GMT' },
    });
    expect(response.status).toBe(304);
    expectSecurityHeaders(response);
    const shellRequest = assets.requests[1];
    expect(shellRequest.headers.get('If-None-Match')).toBe(SHELL_ETAG);
    expect(shellRequest.headers.get('If-Modified-Since')).toBe('Sat, 28 Nov 2026 00:00:00 GMT');
  });

  it('serves the shell with 404 and noindex for an unknown page load', async () => {
    const { response, assets } = await call('/foo', { headers: navigate });
    expect(response.status).toBe(404);
    expect(response.headers.get('Content-Type')).toContain('text/html');
    expect(response.headers.get('X-Robots-Tag')).toBe('noindex');
    expectSecurityHeaders(response);
    expect(await response.text()).toBe(SHELL);
    // an unknown path never gets a 304: the 404 must reach the browser
    expect(assets.requests[1].headers.get('If-None-Match')).toBeNull();
  });

  it('answers a non-page fetch of an unknown path with a plain 404', async () => {
    const { response, assets } = await call('/foo', { headers: scriptFetch });
    expect(response.status).toBe(404);
    expect(response.headers.get('Content-Type')).toBe('text/plain; charset=utf-8');
    expect(response.headers.get('X-Robots-Tag')).toBeNull();
    expectSecurityHeaders(response);
    expect(await response.text()).toBe('Not Found');
    expect(assets.requests).toHaveLength(1);
    expect(assets.cancelledMisses).toBe(1);
  });

  it('never serves the shell for a missing bundle under /assets/, even on a page load', async () => {
    for (const headers of [scriptFetch, navigate]) {
      const { response, assets } = await call('/assets/x.js', { headers });
      expect(response.status).toBe(404);
      expect(response.headers.get('Content-Type')).toBe('text/plain; charset=utf-8');
      expectSecurityHeaders(response);
      expect(await response.text()).toBe('Not Found');
      expect(assets.requests).toHaveLength(1);
    }
  });

  it('answers POST to an unknown path with a plain 404', async () => {
    const { response, assets } = await call('/foo', { method: 'POST', headers: navigate, body: 'x' });
    expect(response.status).toBe(404);
    expect(response.headers.get('Content-Type')).toBe('text/plain; charset=utf-8');
    expectSecurityHeaders(response);
    expect(assets.requests).toHaveLength(1);
  });
});
