// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';
import type { Project } from '../types.js';

const fetchProjects = vi.fn<() => Promise<Project[]>>();
vi.mock('../services/projectService.js', () => ({ fetchProjects: () => fetchProjects() }));

import { useProjectList, applyLoadedProjects, PROJECT_LINK_UNAVAILABLE, PROJECTS_LOAD_FAILED } from './useProjectList.js';
import { useAppStore } from '../store/appStore.js';
import { currentNavigationMode } from '../utils/appRoute.js';

const P1: Project = { id: 'p1', name: 'One', description: '' };
const P2: Project = { id: 'p2', name: 'Two', description: '' };
const P3: Project = { id: 'p3', name: 'Three', description: '' };
const initialState = useAppStore.getState();

function deferred<T>() {
    let resolve!: (v: T) => void;
    let reject!: (e: unknown) => void;
    const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
    return { promise, resolve, reject };
}

describe('useProjectList', () => {
    const notify = vi.fn();

    beforeEach(() => {
        useAppStore.setState(initialState, true);
        localStorage.clear();
        window.history.replaceState(null, '', '/');
        fetchProjects.mockReset();
        notify.mockReset();
    });

    afterEach(() => vi.restoreAllMocks());

    it('opens the project the URL names, as a correction (replace)', async () => {
        window.history.replaceState(null, '', '/projects/p2/logs');
        let mode: string | null = null;
        const unsub = useAppStore.subscribe(s => { if (s.projectsLoaded) mode ??= currentNavigationMode(); });
        fetchProjects.mockResolvedValue([P1, P2]);
        renderHook(() => useProjectList('t1', notify));
        await waitFor(() => expect(useAppStore.getState().projectsLoaded).toBe(true));
        unsub();
        expect(useAppStore.getState().activeProject?.id).toBe('p2');
        expect(useAppStore.getState().projects).toEqual([P1, P2]);
        expect(mode).toBe('replace');
        expect(notify).not.toHaveBeenCalled();
    });

    it('falls back to the last used project with a notice when the URL project is not in the list', async () => {
        window.history.replaceState(null, '', '/projects/gone/logs');
        localStorage.setItem('swazz_last_project', 'p2');
        fetchProjects.mockResolvedValue([P1, P2]);
        renderHook(() => useProjectList('t1', notify));
        await waitFor(() => expect(useAppStore.getState().activeProject?.id).toBe('p2'));
        expect(notify).toHaveBeenCalledWith(PROJECT_LINK_UNAVAILABLE, 'info');
    });

    it('stops waiting and tells the user when the list cannot be read', async () => {
        let mode: string | null = null;
        const unsub = useAppStore.subscribe(s => { if (s.projectsLoaded) mode ??= currentNavigationMode(); });
        fetchProjects.mockRejectedValue(new Error('500'));
        renderHook(() => useProjectList('t1', notify));
        await waitFor(() => expect(useAppStore.getState().projectsLoaded).toBe(true));
        unsub();
        expect(mode).toBe('replace');
        expect(useAppStore.getState().activeProject).toBeNull();
        expect(notify).toHaveBeenCalledWith(PROJECTS_LOAD_FAILED, 'error');
    });

    it('does not fetch without a session', () => {
        renderHook(() => useProjectList(null, notify));
        expect(fetchProjects).not.toHaveBeenCalled();
    });

    it('drops a response that arrives after logout', async () => {
        const pending = deferred<Project[]>();
        fetchProjects.mockReturnValue(pending.promise);
        const { unmount } = renderHook(() => useProjectList('t1', notify));
        unmount();
        pending.resolve([P1]);
        await pending.promise;
        await Promise.resolve();
        expect(useAppStore.getState().projectsLoaded).toBe(false);
        expect(useAppStore.getState().projects).toEqual([]);
    });

    it('drops a failure that arrives after logout', async () => {
        const pending = deferred<Project[]>();
        fetchProjects.mockReturnValue(pending.promise);
        const { unmount } = renderHook(() => useProjectList('t1', notify));
        unmount();
        pending.reject(new Error('gone'));
        await pending.promise.catch(() => undefined);
        await Promise.resolve();
        expect(useAppStore.getState().projectsLoaded).toBe(false);
        expect(notify).not.toHaveBeenCalled();
    });

    it('re-reads the list when the token changes, and ignores the previous account\'s late answer', async () => {
        const first = deferred<Project[]>();
        const second = deferred<Project[]>();
        fetchProjects.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
        const { rerender } = renderHook(({ token }) => useProjectList(token, notify), { initialProps: { token: 'alice' } });
        rerender({ token: 'bob' });
        expect(fetchProjects).toHaveBeenCalledTimes(2);
        second.resolve([P3]);
        await waitFor(() => expect(useAppStore.getState().activeProject?.id).toBe('p3'));
        first.resolve([P1, P2]);
        await first.promise;
        await Promise.resolve();
        expect(useAppStore.getState().projects).toEqual([P3]);
        expect(useAppStore.getState().activeProject?.id).toBe('p3');
    });
});

describe('applyLoadedProjects', () => {
    const notify = vi.fn();

    beforeEach(() => {
        useAppStore.setState(initialState, true);
        localStorage.clear();
        notify.mockReset();
    });

    it('keeps the current project when the new list still has it', () => {
        useAppStore.setState({ activeProject: P2, liveRunId: 'run-1' });
        applyLoadedProjects([P1, P2], notify);
        const s = useAppStore.getState();
        expect(s.activeProject?.id).toBe('p2');
        expect(s.liveRunId).toBe('run-1');
        expect(s.projectsLoaded).toBe(true);
    });

    it('replaces a project the new account cannot see, ignoring the old URL', () => {
        // after an account switch the URL still names the previous account's project
        window.history.replaceState(null, '', '/projects/p1/logs');
        useAppStore.setState({ activeProject: P1, liveRunId: 'run-1' });
        applyLoadedProjects([P2, P3], notify);
        const s = useAppStore.getState();
        expect(s.activeProject?.id).toBe('p2');
        expect(s.liveRunId).toBeNull();
        expect(notify).not.toHaveBeenCalled();
    });

    it('leaves no project selected for an empty list', () => {
        applyLoadedProjects([], notify);
        expect(useAppStore.getState().activeProject).toBeNull();
        expect(useAppStore.getState().projectsLoaded).toBe(true);
    });
});
