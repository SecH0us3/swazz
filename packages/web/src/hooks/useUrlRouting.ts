// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { useEffect } from 'react';
import { useAppStore, selectProjectPatch, type AppState } from '../store/appStore.js';
import {
    consumeReturnTo,
    currentNavigationMode,
    parseAppPath,
    replaceNavigation,
    routeFromState,
    routeProjectId,
    serializeAppRoute,
    stateFromRoute,
    writeLastProjectId,
    type AppRoute,
} from '../utils/appRoute.js';

interface UrlRoutingOptions {
    /** The dashboard (not the sign-in screen) is shown: only then does the URL follow the store. */
    enabled: boolean;
    /** Projects exist in this mode (signed in with auth on): wait for the list before writing a URL. */
    waitForProjects: boolean;
}

/** Applies a route to the store: the tab or section, and the project if the user can see it. */
function applyRoute(route: AppRoute | null): void {
    const state = useAppStore.getState();
    const patch: Partial<AppState> = { ...stateFromRoute(route) };
    const projectId = routeProjectId(route);
    if (projectId && projectId !== state.activeProject?.id) {
        const project = state.projects.find(p => p.id === projectId);
        // A project the list lacks stays unselected; the URL is then rewritten to the current one.
        if (project) Object.assign(patch, selectProjectPatch(project));
    }
    useAppStore.setState(patch);
}

/**
 * Keeps the address bar and the dashboard's navigation state (project, tab, settings section) in
 * step, with the URL as the source of truth on load and on Back/Forward:
 *
 * - on load, the store is set from the URL (or from where an OAuth round trip started);
 * - a store change the user made is pushed as a new history entry;
 * - a correction the app made (see `replaceNavigation`) and the first write after load replace it;
 * - popstate applies the URL to the store, and any correction of it replaces that entry.
 *
 * The URL is never touched while the sign-in screen shows, so a deep link survives logging in.
 */
export function useUrlRouting({ enabled, waitForProjects }: UrlRoutingOptions): void {
    useEffect(() => {
        if (!enabled) return;

        let route = parseAppPath(window.location.pathname);
        // Only the OAuth callback lands on `/`; any other path that names no route is just wrong.
        if (!route && window.location.pathname === '/') {
            let returnTo: AppRoute | null = null;
            try {
                returnTo = consumeReturnTo(sessionStorage);
            } catch {
                returnTo = null;
            }
            route = returnTo;
            if (returnTo) {
                // Back from OAuth on `/`: put the route the user left from in the address bar first,
                // since the project selector reads the project to open from it.
                window.history.replaceState(
                    window.history.state,
                    '',
                    `${serializeAppRoute(returnTo)}${window.location.search}${window.location.hash}`,
                );
            }
        }
        replaceNavigation(() => applyRoute(route));

        // Until the first write the URL is the one the user arrived with: normalizing it must not
        // add an entry (Back would lead to the same page).
        let settled = false;
        let rememberedProjectId: string | null = null;

        // Runs on every store update (many per second during a scan): keep it to comparisons.
        const sync = (state: AppState) => {
            const route = routeFromState({
                activeTab: state.activeTab,
                activeProjectId: state.activeProject?.id ?? null,
                projectSettingsSection: state.projectSettingsSection,
                userSettingsSection: state.userSettingsSection,
            });
            // A project view cannot be written before the project is known; account settings and
            // About can.
            const projectView = route.view === 'workspace' || route.view === 'project_settings';
            if (projectView && waitForProjects && !state.activeProject && !state.projectsLoaded) return;
            if (state.activeProject && state.activeProject.id !== rememberedProjectId) {
                rememberedProjectId = state.activeProject.id;
                writeLastProjectId(rememberedProjectId);
            }

            const path = serializeAppRoute(route);
            const replace = !settled || currentNavigationMode() === 'replace';
            settled = true;
            if (path === window.location.pathname) return;

            if (replace) {
                // Same page, corrected: keep its query (e.g. Scan History filters) and hash.
                window.history.replaceState(window.history.state, '', `${path}${window.location.search}${window.location.hash}`);
            } else {
                // A new page: its query and hash belonged to the previous one.
                window.history.pushState(null, '', path);
            }
        };

        const onPopState = () => {
            replaceNavigation(() => applyRoute(parseAppPath(window.location.pathname)));
        };

        sync(useAppStore.getState());
        const unsubscribe = useAppStore.subscribe(sync);
        window.addEventListener('popstate', onPopState);
        return () => {
            unsubscribe();
            window.removeEventListener('popstate', onPopState);
        };
    }, [enabled, waitForProjects]);
}
