// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useUrlRouting } from './useUrlRouting.js';
import { useAppStore, selectProjectPatch } from '../store/appStore.js';
import { rememberReturnTo, replaceNavigation } from '../utils/appRoute.js';
import type { Project } from '../types.js';

const P1: Project = { id: 'p1', name: 'One', description: '' };
const P2: Project = { id: 'p2', name: 'Two', description: '' };

const initialState = useAppStore.getState();

function goTo(url: string) {
    window.history.replaceState(null, '', url);
}

function popTo(url: string) {
    window.history.replaceState(null, '', url);
    window.dispatchEvent(new PopStateEvent('popstate'));
}

const path = () => window.location.pathname;
const fullUrl = () => `${window.location.pathname}${window.location.search}${window.location.hash}`;

describe('useUrlRouting', () => {
    let pushSpy: ReturnType<typeof vi.spyOn>;
    let replaceSpy: ReturnType<typeof vi.spyOn>;

    beforeEach(() => {
        useAppStore.setState(initialState, true);
        useAppStore.setState({ projects: [P1, P2], projectsLoaded: true, activeProject: P1 });
        sessionStorage.clear();
        localStorage.clear();
        goTo('/');
        pushSpy = vi.spyOn(window.history, 'pushState');
        replaceSpy = vi.spyOn(window.history, 'replaceState');
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    it('applies the URL to the store on load without adding history', () => {
        goTo('/projects/p2/settings/api-specs?x=1');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        const s = useAppStore.getState();
        expect(s.activeProject?.id).toBe('p2');
        expect(s.activeTab).toBe('project_settings');
        expect(s.projectSettingsSection).toBe('api_specs');
        expect(pushSpy).not.toHaveBeenCalled();
        expect(fullUrl()).toBe('/projects/p2/settings/api-specs?x=1');
    });

    it('normalizes the landing URL with replaceState, keeping its query', () => {
        goTo('/projects/p1/bogus?filter=1#h');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        expect(useAppStore.getState().activeTab).toBe('heatmap');
        expect(fullUrl()).toBe('/projects/p1/heatmap?filter=1#h');
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('opens the default view of the active project for the root path', () => {
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        expect(path()).toBe('/projects/p1/heatmap');
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('pushes a history entry for a tab or project the user picks, dropping the old query', () => {
        goTo('/projects/p1/history?url=https%3A%2F%2Fa.example');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        act(() => useAppStore.setState({ activeTab: 'findings' }));
        expect(pushSpy).toHaveBeenCalledTimes(1);
        expect(fullUrl()).toBe('/projects/p1/findings');

        act(() => useAppStore.setState(selectProjectPatch(P2)));
        expect(pushSpy).toHaveBeenCalledTimes(2);
        expect(path()).toBe('/projects/p2/findings');

        act(() => useAppStore.setState({ activeTab: 'settings', userSettingsSection: 'security' }));
        expect(path()).toBe('/settings/security');
        expect(pushSpy).toHaveBeenCalledTimes(3);
    });

    it('does nothing for store changes that do not move the URL', () => {
        goTo('/projects/p1/logs');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        act(() => useAppStore.setState({ liveCount: 5, isSidebarOpen: true }));
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('replaces the entry for corrections made through replaceNavigation', () => {
        goTo('/projects/p1/findings?keep=1');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        replaceSpy.mockClear();
        act(() => replaceNavigation(() => useAppStore.setState({ activeTab: 'logs' })));
        expect(pushSpy).not.toHaveBeenCalled();
        expect(replaceSpy).toHaveBeenCalledTimes(1);
        expect(fullUrl()).toBe('/projects/p1/logs?keep=1');
    });

    it('applies Back/Forward to the store without writing a new entry', () => {
        goTo('/projects/p1/logs');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        act(() => popTo('/projects/p2/waf'));
        let s = useAppStore.getState();
        expect(s.activeProject?.id).toBe('p2');
        expect(s.activeTab).toBe('waf');
        expect(pushSpy).not.toHaveBeenCalled();

        act(() => popTo('/settings/mcp'));
        s = useAppStore.getState();
        expect(s.activeTab).toBe('settings');
        expect(s.userSettingsSection).toBe('mcp');
        expect(s.activeProject?.id).toBe('p2');
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('stays on the current project when Back leads to one the user cannot see', () => {
        goTo('/projects/p1/logs');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        act(() => popTo('/projects/deleted/findings'));
        expect(useAppStore.getState().activeProject?.id).toBe('p1');
        expect(useAppStore.getState().activeTab).toBe('findings');
        expect(path()).toBe('/projects/p1/findings');
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('clears the previous project run state when the URL switches project', () => {
        goTo('/projects/p1/logs');
        useAppStore.setState({ loadedRunId: 'run-1', liveCount: 3 });
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        act(() => popTo('/projects/p2/logs'));
        expect(useAppStore.getState().loadedRunId).toBeNull();
        expect(useAppStore.getState().liveCount).toBe(0);
    });

    it('leaves the URL alone until the project list has loaded', () => {
        useAppStore.setState({ activeProject: null, projects: [], projectsLoaded: false });
        goTo('/projects/p2/findings');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        expect(path()).toBe('/projects/p2/findings');
        expect(useAppStore.getState().activeTab).toBe('findings');

        // what ProjectSelector does once the list arrives
        act(() => useAppStore.setState({ projects: [P1, P2], projectsLoaded: true, activeProject: P2 }));
        expect(path()).toBe('/projects/p2/findings');
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('writes non-project views while the project list is still loading', () => {
        useAppStore.setState({ activeProject: null, projects: [], projectsLoaded: false });
        goTo('/projects/p2/findings');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        act(() => useAppStore.setState({ activeTab: 'settings', userSettingsSection: 'mcp' }));
        expect(path()).toBe('/settings/mcp');
        act(() => useAppStore.setState({ activeTab: 'about' }));
        expect(path()).toBe('/about');
    });

    it('writes the URL once a failed project load stops the wait', () => {
        useAppStore.setState({ activeProject: null, projects: [], projectsLoaded: false });
        goTo('/projects/p2/findings');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        act(() => replaceNavigation(() => useAppStore.setState({ projectsLoaded: true })));
        expect(path()).toBe('/findings');
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('uses project-less paths when there are no projects', () => {
        useAppStore.setState({ activeProject: null, projects: [], projectsLoaded: false });
        goTo('/findings');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: false }));
        expect(useAppStore.getState().activeTab).toBe('findings');
        act(() => useAppStore.setState({ activeTab: 'project_settings', projectSettingsSection: 'keys' }));
        expect(path()).toBe('/project-settings/keys');
        expect(pushSpy).toHaveBeenCalledTimes(1);
    });

    it('does not touch the URL or the store while disabled (sign-in screen)', () => {
        goTo('/projects/p2/findings');
        replaceSpy.mockClear();
        renderHook(() => useUrlRouting({ enabled: false, waitForProjects: true }));
        act(() => useAppStore.setState({ activeTab: 'logs' }));
        expect(path()).toBe('/projects/p2/findings');
        expect(useAppStore.getState().activeProject?.id).toBe('p1');
        expect(pushSpy).not.toHaveBeenCalled();
        expect(replaceSpy).not.toHaveBeenCalled();
    });

    it('returns to the route an OAuth round trip started from', () => {
        rememberReturnTo('/projects/p2/settings/webhooks', sessionStorage);
        goTo('/?status=github_linked');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        const s = useAppStore.getState();
        expect(s.activeProject?.id).toBe('p2');
        expect(s.projectSettingsSection).toBe('webhooks');
        expect(path()).toBe('/projects/p2/settings/webhooks');
        expect(sessionStorage.getItem('swazz_return_to')).toBeNull();
        expect(pushSpy).not.toHaveBeenCalled();
    });

    it('consumes the remembered route only on the root path', () => {
        rememberReturnTo('/projects/p2/settings/webhooks', sessionStorage);
        goTo('/no-such-view');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        expect(useAppStore.getState().activeTab).toBe('heatmap');
        expect(sessionStorage.getItem('swazz_return_to')).not.toBeNull();
    });

    it('ignores the remembered route when the URL already names one', () => {
        rememberReturnTo('/projects/p2/settings/webhooks', sessionStorage);
        goTo('/projects/p1/logs');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        expect(path()).toBe('/projects/p1/logs');
    });

    it('remembers the last project used, writing storage only when it changes', () => {
        goTo('/projects/p2/logs');
        const setItem = vi.spyOn(Storage.prototype, 'setItem');
        renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        expect(localStorage.getItem('swazz_last_project')).toBe('p2');
        setItem.mockClear();
        act(() => {
            for (let i = 1; i <= 20; i++) useAppStore.setState({ liveCount: i });
        });
        expect(setItem).not.toHaveBeenCalled();
        act(() => useAppStore.setState(selectProjectPatch(P1)));
        expect(localStorage.getItem('swazz_last_project')).toBe('p1');
    });

    it('stops listening on unmount', () => {
        goTo('/projects/p1/logs');
        const { unmount } = renderHook(() => useUrlRouting({ enabled: true, waitForProjects: true }));
        unmount();
        act(() => useAppStore.setState({ activeTab: 'waf' }));
        expect(path()).toBe('/projects/p1/logs');
        act(() => popTo('/projects/p2/logs'));
        expect(useAppStore.getState().activeProject?.id).toBe('p1');
    });
});
