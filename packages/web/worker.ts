// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { parseAppPath } from './src/utils/appRoute';
import { ACCEPT_INVITE_PATH } from './src/utils/invitations';

interface Env {
  API_URL: string;
  ASSETS: Fetcher;
}

function addSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.set('Content-Signal', 'ai-train=no, search=yes');
  headers.set('Content-Security-Policy', "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; worker-src 'self' blob:; frame-src 'self' https://challenges.cloudflare.com; connect-src 'self' ws: wss: http: https: https://challenges.cloudflare.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';");
  headers.set('X-Frame-Options', 'DENY');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: headers
  });
}

/** Whether the request is a page load (it gets the app shell) rather than a file fetch. */
function wantsHtml(request: Request): boolean {
  return request.headers.get('Sec-Fetch-Mode') === 'navigate'
    || (request.headers.get('Accept') || '').includes('text/html');
}

/**
 * Serves a static file, or the app shell (index.html) for the dashboard's client-side routes
 * (/projects/:id/:tab, /settings/:section, ...: see src/utils/appRoute.ts) and /accept-invite.
 * A path that names no route still gets the shell, so the app can send the user to the default
 * view, but with a 404 and noindex. A missing bundle under /assets/ is a plain 404: serving HTML
 * for a stale script hash would hide the error behind a MIME-type failure.
 */
async function serveAsset(request: Request, url: URL, env: Env): Promise<Response> {
  const asset = await env.ASSETS.fetch(request);
  if (asset.status !== 404) return asset;
  await asset.body?.cancel().catch(() => {});
  if (url.pathname.startsWith('/assets/') || (request.method !== 'GET' && request.method !== 'HEAD') || !wantsHtml(request)) {
    return new Response('Not Found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
  const isInviteRoute = url.pathname === ACCEPT_INVITE_PATH;
  const isAppRoute = Boolean(parseAppPath(url.pathname));
  const shellHeaders = new Headers();
  if (isAppRoute || isInviteRoute) {
    const ifNoneMatch = request.headers.get('If-None-Match');
    if (ifNoneMatch) shellHeaders.set('If-None-Match', ifNoneMatch);
    const ifModifiedSince = request.headers.get('If-Modified-Since');
    if (ifModifiedSince) shellHeaders.set('If-Modified-Since', ifModifiedSince);
  }
  const shell = await env.ASSETS.fetch(new Request(new URL('/', url), { method: request.method, headers: shellHeaders }));
  if (isAppRoute) return shell;
  const headers = new Headers(shell.headers);
  headers.set('X-Robots-Tag', 'noindex');
  if (isInviteRoute) {
    return new Response(shell.body, { status: shell.status, statusText: shell.statusText, headers });
  }
  return new Response(shell.body, { status: 404, statusText: 'Not Found', headers });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    let response: Response;

    // Proxy API requests to the GCP API URL
    if (url.pathname.startsWith('/api/') || url.pathname === '/health') {
      if (!env.API_URL) {
        response = new Response(
          JSON.stringify({ error: "Backend API_URL is not configured on the frontend Cloudflare worker. Please set the API_URL environment variable." }),
          {
            status: 502,
            headers: { 'Content-Type': 'application/json' }
          }
        );
      } else {
        try {
          const targetUrl = new URL(url.pathname + url.search, env.API_URL);
          const newRequest = new Request(targetUrl.toString(), request);
          newRequest.headers.set('host', targetUrl.host);
          response = await fetch(newRequest);
        } catch (error) {
          response = new Response(
            JSON.stringify({ error: "Failed to proxy request to backend. Please check if API_URL is configured correctly." }),
            {
              status: 502,
              headers: { 'Content-Type': 'application/json' }
            }
          );
        }
      }
    } else {
      // Content negotiation: return clean Markdown if requested
      const acceptHeader = request.headers.get("Accept") || "";
      if ((url.pathname === '/' || url.pathname === '/index.html') && acceptHeader.includes("text/markdown")) {
        const markdownUrl = new URL('/index.md', request.url);
        const markdownResponse = await env.ASSETS.fetch(new Request(markdownUrl.toString()));
        if (markdownResponse.ok) {
          const headers = new Headers(markdownResponse.headers);
          headers.set("Content-Type", "text/markdown; charset=utf-8");
          headers.set("Access-Control-Allow-Origin", "*");
          response = new Response(markdownResponse.body, {
            status: markdownResponse.status,
            statusText: markdownResponse.statusText,
            headers: headers
          });
        } else {
          await markdownResponse.body?.cancel().catch(() => {});
          response = await env.ASSETS.fetch(request);
        }
      } else {
        response = await serveAsset(request, url, env);
      }
    }

    return addSecurityHeaders(response);
  }
};
