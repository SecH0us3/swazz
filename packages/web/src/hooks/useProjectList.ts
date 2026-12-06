// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { useEffect } from 'react';
import type { Project } from '../types.js';
import { useAppStore, selectProjectPatch } from '../store/appStore.js';
import { fetchProjects } from '../services/projectService.js';
import { showToast } from './useToast.js';
import { parseAppPath, pickInitialProject, readLastProjectId, replaceNavigation, routeProjectId } from '../utils/appRoute.js';

type Notify = (message: string, type: 'info' | 'error') => void;

export const PROJECT_LINK_UNAVAILABLE = 'The project in this link is not available. It may have been deleted, or you no longer have access to it.';
export const PROJECTS_LOAD_FAILED = 'Could not load your projects. Reload the page to try again.';

/**
 * Puts a freshly read project list in the store and settles the active project:
 * - the current one stays if the list still has it;
 * - otherwise (first load, or a project of the previous account) the project the URL names,
 *   else the last used, else the first. The URL's project counts only on a first load: after an
 *   account switch it is the previous account's.
 * Choosing the project is a correction of the URL, not navigation: it replaces the history entry.
 */
export function applyLoadedProjects(projects: Project[], notify: Notify): void {
    const current = useAppStore.getState().activeProject;
    if (current && projects.some(p => p.id === current.id)) {
        useAppStore.setState({ projects, projectsLoaded: true });
        return;
    }
    const urlProjectId = current ? null : routeProjectId(parseAppPath(window.location.pathname));
    const { project, missing } = pickInitialProject(projects, urlProjectId, readLastProjectId());
    replaceNavigation(() => useAppStore.setState({ projects, projectsLoaded: true, ...selectProjectPatch(project) }));
    if (missing) notify(PROJECT_LINK_UNAVAILABLE, 'info');
}

/** The list could not be read: stop waiting for it, so non-project navigation keeps its URL. */
export function applyProjectsLoadFailure(notify: Notify): void {
    replaceNavigation(() => useAppStore.setState({ projectsLoaded: true }));
    notify(PROJECTS_LOAD_FAILED, 'error');
}

/**
 * Reads the signed-in user's projects, again whenever the session token changes (sign-in, guest →
 * account, account switch). A response that arrives after the token changed or the component
 * unmounted (logout) is dropped, so one account's projects never land in another's session.
 */
export function useProjectList(token: string | null | undefined, notify: Notify = showToast): void {
    useEffect(() => {
        if (!token) return;
        let cancelled = false;
        fetchProjects()
            .then(projects => {
                if (!cancelled) applyLoadedProjects(projects, notify);
            })
            .catch(() => {
                if (!cancelled) applyProjectsLoadFailure(notify);
            });
        return () => {
            cancelled = true;
        };
    }, [token, notify]);
}
