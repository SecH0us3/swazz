// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, beforeEach } from 'vitest';
import {
    PROJECT_SETTINGS_SECTIONS,
    USER_SETTINGS_SECTIONS,
    consumeReturnTo,
    forgetNavigation,
    currentNavigationMode,
    isWorkspaceTab,
    parseAppPath,
    pickInitialProject,
    readLastProjectId,
    rememberReturnTo,
    replaceNavigation,
    routeFromState,
    serializeAppRoute,
    stateFromRoute,
    writeLastProjectId,
    type AppRoute,
    type WorkspaceTab,
} from './appRoute.js';

const WORKSPACE_TABS: WorkspaceTab[] = ['heatmap', 'logs', 'findings', 'owasp', 'waf', 'runner_logs', 'history', 'analytics', 'compare'];
const PROJECT = '01JXYZ7Q9K3M2N4P5R6S7T8V9W';

function memoryStorage(): Storage {
    const data = new Map<string, string>();
    return {
        get length() { return data.size; },
        clear: () => data.clear(),
        getItem: (k: string) => (data.has(k) ? data.get(k)! : null),
        key: (i: number) => Array.from(data.keys())[i] ?? null,
        removeItem: (k: string) => { data.delete(k); },
        setItem: (k: string, v: string) => { data.set(k, String(v)); },
    };
}

describe('parseAppPath / serializeAppRoute', () => {
    const routes: AppRoute[] = [
        ...WORKSPACE_TABS.map(tab => ({ view: 'workspace', projectId: PROJECT, tab }) as AppRoute),
        ...WORKSPACE_TABS.map(tab => ({ view: 'workspace', projectId: null, tab }) as AppRoute),
        ...PROJECT_SETTINGS_SECTIONS.map(section => ({ view: 'project_settings', projectId: PROJECT, section }) as AppRoute),
        ...PROJECT_SETTINGS_SECTIONS.map(section => ({ view: 'project_settings', projectId: null, section }) as AppRoute),
        ...USER_SETTINGS_SECTIONS.map(section => ({ view: 'user_settings', section }) as AppRoute),
        { view: 'about' },
    ];

    it.each(routes.map(r => [serializeAppRoute(r), r]))('round-trips %s', (path, route) => {
        expect(parseAppPath(path as string)).toEqual(route);
    });

    it('uses readable kebab-case slugs', () => {
        expect(serializeAppRoute({ view: 'workspace', projectId: 'p1', tab: 'runner_logs' })).toBe('/projects/p1/runner');
        expect(serializeAppRoute({ view: 'project_settings', projectId: 'p1', section: 'api_specs' })).toBe('/projects/p1/settings/api-specs');
        expect(serializeAppRoute({ view: 'user_settings', section: 'traffic_capture' })).toBe('/settings/traffic-capture');
        expect(serializeAppRoute({ view: 'project_settings', projectId: null, section: 'keys' })).toBe('/project-settings/keys');
    });

    it('gives null for the root and for paths that name no route', () => {
        for (const path of ['', '/', '/unknown', '/projects', '/projects/', '/api/runs', '/index.html', '/heatmap/extra', '/about/x', '/settings/a/b', '/a/b/c/d/e']) {
            expect(parseAppPath(path)).toBeNull();
        }
    });

    it('keeps the project and falls back to the default tab or section for unknown ones', () => {
        expect(parseAppPath(`/projects/${PROJECT}`)).toEqual({ view: 'workspace', projectId: PROJECT, tab: 'heatmap' });
        expect(parseAppPath(`/projects/${PROJECT}/nope`)).toEqual({ view: 'workspace', projectId: PROJECT, tab: 'heatmap' });
        expect(parseAppPath(`/projects/${PROJECT}/logs/extra`)).toEqual({ view: 'workspace', projectId: PROJECT, tab: 'heatmap' });
        expect(parseAppPath(`/projects/${PROJECT}/settings`)).toEqual({ view: 'project_settings', projectId: PROJECT, section: 'general' });
        expect(parseAppPath(`/projects/${PROJECT}/settings/nope`)).toEqual({ view: 'project_settings', projectId: PROJECT, section: 'general' });
        expect(parseAppPath('/settings')).toEqual({ view: 'user_settings', section: 'account' });
        expect(parseAppPath('/settings/nope')).toEqual({ view: 'user_settings', section: 'account' });
    });

    it('accepts slugs in any case, never internal ids', () => {
        expect(parseAppPath(`/Projects/${PROJECT}/FINDINGS`)).toEqual({ view: 'workspace', projectId: PROJECT, tab: 'findings' });
        // the store id runner_logs is not a slug
        expect(parseAppPath(`/projects/${PROJECT}/runner_logs`)).toEqual({ view: 'workspace', projectId: PROJECT, tab: 'heatmap' });
        expect(parseAppPath(`/projects/${PROJECT}/settings/api_specs`)).toEqual({ view: 'project_settings', projectId: PROJECT, section: 'general' });
    });

    it('rejects project ids outside the identifier pattern', () => {
        for (const id of ['<script>alert(1)<%2Fscript>', '%3Cimg%20src%3Dx%3E', 'a.b', '..', '%2e%2e', 'x'.repeat(65), 'a%20b', '%E0%A4%A']) {
            expect(parseAppPath(`/projects/${id}/logs`)).toBeNull();
        }
    });

    it('treats malformed percent-encoding as no route', () => {
        expect(parseAppPath('/%E0%A4%A')).toBeNull();
    });

    it('never yields something that serializes to another origin', () => {
        for (const path of ['//evil.example/logs', '/\\evil.example', '/https:/evil.example']) {
            const route = parseAppPath(path);
            if (route) expect(serializeAppRoute(route).startsWith('/')).toBe(true);
            if (route) expect(serializeAppRoute(route).startsWith('//')).toBe(false);
        }
    });

    it('does not mistake inherited object keys for tabs', () => {
        expect(isWorkspaceTab('toString')).toBe(false);
        expect(parseAppPath('/constructor')).toBeNull();
        expect(parseAppPath(`/projects/${PROJECT}/__proto__`)).toEqual({ view: 'workspace', projectId: PROJECT, tab: 'heatmap' });
    });
});

describe('routeFromState / stateFromRoute', () => {
    const base = { activeProjectId: 'p1', projectSettingsSection: 'keys' as const, userSettingsSection: 'mcp' as const };

    it('maps each view', () => {
        expect(routeFromState({ ...base, activeTab: 'logs' })).toEqual({ view: 'workspace', projectId: 'p1', tab: 'logs' });
        expect(routeFromState({ ...base, activeTab: 'project_settings' })).toEqual({ view: 'project_settings', projectId: 'p1', section: 'keys' });
        expect(routeFromState({ ...base, activeTab: 'settings' })).toEqual({ view: 'user_settings', section: 'mcp' });
        expect(routeFromState({ ...base, activeTab: 'about' })).toEqual({ view: 'about' });
        expect(routeFromState({ ...base, activeProjectId: null, activeTab: 'waf' })).toEqual({ view: 'workspace', projectId: null, tab: 'waf' });
    });

    it('sets the tab and section a route names, the default view for none', () => {
        expect(stateFromRoute(null)).toEqual({ activeTab: 'heatmap' });
        expect(stateFromRoute({ view: 'workspace', projectId: 'p1', tab: 'findings' })).toEqual({ activeTab: 'findings' });
        expect(stateFromRoute({ view: 'project_settings', projectId: 'p1', section: 'webhooks' })).toEqual({ activeTab: 'project_settings', projectSettingsSection: 'webhooks' });
        expect(stateFromRoute({ view: 'user_settings', section: 'danger' })).toEqual({ activeTab: 'settings', userSettingsSection: 'danger' });
        expect(stateFromRoute({ view: 'about' })).toEqual({ activeTab: 'about' });
    });
});

describe('pickInitialProject', () => {
    const projects = [{ id: 'a' }, { id: 'b' }, { id: 'c' }];

    it('prefers the project in the URL', () => {
        expect(pickInitialProject(projects, 'b', 'c')).toEqual({ project: { id: 'b' }, missing: false });
    });

    it('falls back to the last used project, then the first, flagging a missing URL project', () => {
        expect(pickInitialProject(projects, 'gone', 'c')).toEqual({ project: { id: 'c' }, missing: true });
        expect(pickInitialProject(projects, 'gone', 'also-gone')).toEqual({ project: { id: 'a' }, missing: true });
        expect(pickInitialProject(projects, null, null)).toEqual({ project: { id: 'a' }, missing: false });
    });

    it('handles an empty list', () => {
        expect(pickInitialProject([], 'a', null)).toEqual({ project: null, missing: true });
        expect(pickInitialProject([], null, null)).toEqual({ project: null, missing: false });
    });
});

describe('replaceNavigation', () => {
    it('switches to replace for the callback only, also when it throws', () => {
        expect(currentNavigationMode()).toBe('push');
        let inside: string | null = null;
        replaceNavigation(() => { inside = currentNavigationMode(); });
        expect(inside).toBe('replace');
        expect(currentNavigationMode()).toBe('push');
        expect(() => replaceNavigation(() => { throw new Error('boom'); })).toThrow('boom');
        expect(currentNavigationMode()).toBe('push');
    });
});

describe('return-to across OAuth', () => {
    let storage: Storage;
    beforeEach(() => { storage = memoryStorage(); });

    it('remembers the canonical route and gives it back once', () => {
        rememberReturnTo(`/Projects/${PROJECT}/settings/API-SPECS`, storage);
        expect(consumeReturnTo(storage)).toEqual({ view: 'project_settings', projectId: PROJECT, section: 'api_specs' });
        expect(consumeReturnTo(storage)).toBeNull();
    });

    it('forgets a path that names no route', () => {
        rememberReturnTo('/settings/mcp', storage);
        rememberReturnTo('/', storage);
        expect(consumeReturnTo(storage)).toBeNull();
    });

    it('expires', () => {
        rememberReturnTo('/settings/mcp', storage);
        expect(consumeReturnTo(storage, Date.now() + 11 * 60 * 1000)).toBeNull();
    });

    it('refuses tampered values', () => {
        for (const raw of ['not json', JSON.stringify({ path: 'https://evil.example/', at: Date.now() }), JSON.stringify({ path: '//evil.example/logs', at: Date.now() }), JSON.stringify({ path: 42, at: Date.now() }), JSON.stringify({ path: '/logs', at: Date.now() + 60_000 })]) {
            storage.setItem('swazz_return_to', raw);
            expect(consumeReturnTo(storage)).toBeNull();
        }
    });
});

describe('last used project', () => {
    beforeEach(() => localStorage.clear());

    it('stores valid ids only', () => {
        expect(readLastProjectId()).toBeNull();
        writeLastProjectId('p-1');
        expect(readLastProjectId()).toBe('p-1');
        localStorage.setItem('swazz_last_project', '<b>x</b>');
        expect(readLastProjectId()).toBeNull();
    });
});

describe('forgetNavigation', () => {
    it('clears the last project and a pending return, and goes back to the root path', () => {
        localStorage.setItem('swazz_last_project', 'p-1');
        rememberReturnTo('/settings/mcp', sessionStorage);
        window.history.replaceState(null, '', '/projects/p-1/logs?x=1');
        forgetNavigation();
        expect(readLastProjectId()).toBeNull();
        expect(consumeReturnTo(sessionStorage)).toBeNull();
        expect(`${window.location.pathname}${window.location.search}`).toBe('/');
    });
});
