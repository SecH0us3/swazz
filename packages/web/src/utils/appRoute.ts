// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

/**
 * The dashboard's URL scheme: which project, tab and settings section the address bar names.
 *
 *   /projects/:projectId/:tab                     a workspace tab of a project
 *   /projects/:projectId/settings/:section        a Project Settings section
 *   /:tab, /project-settings/:section             the same, when there are no projects (auth off, guest)
 *   /settings/:section                            account Settings (not project-scoped)
 *   /about
 *
 * Every value read from a URL is matched against a closed set (tabs, sections) or a strict
 * identifier pattern (project ids) and is never rendered: a project id only selects a project the
 * server already listed for this user. Anything else parses to the default view.
 */

export type ActiveTab =
    | 'heatmap' | 'logs' | 'findings' | 'owasp' | 'waf' | 'settings' | 'project_settings'
    | 'history' | 'compare' | 'about' | 'analytics' | 'runner_logs';

/** The tabs of the main workspace (the tab bar), as opposed to the full-page views. */
export type WorkspaceTab = Exclude<ActiveTab, 'settings' | 'project_settings' | 'about'>;

export const PROJECT_SETTINGS_SECTIONS = [
    'general', 'members', 'api_specs', 'performance', 'anomalies', 'runners', 'wordlists',
    'dictionaries', 'chaining', 'ai_remediation', 'keys', 'raw_config', 'schedule', 'audit_trail',
    'webhooks', 'auth_sequence', 'waf_analysis',
] as const;
export type ProjectSettingsSection = typeof PROJECT_SETTINGS_SECTIONS[number];

export const USER_SETTINGS_SECTIONS = [
    'account', 'security', 'license', 'traffic_capture', 'mcp', 'admin', 'danger',
] as const;
export type UserSettingsSection = typeof USER_SETTINGS_SECTIONS[number];

export const DEFAULT_WORKSPACE_TAB: WorkspaceTab = 'heatmap';
export const DEFAULT_PROJECT_SETTINGS_SECTION: ProjectSettingsSection = 'general';
export const DEFAULT_USER_SETTINGS_SECTION: UserSettingsSection = 'account';

export type AppRoute =
    | { view: 'workspace'; projectId: string | null; tab: WorkspaceTab }
    | { view: 'project_settings'; projectId: string | null; section: ProjectSettingsSection }
    | { view: 'user_settings'; section: UserSettingsSection }
    | { view: 'about' };

/** URL slug of each workspace tab. Slugs are lowercase kebab-case; ids stay as the store has them. */
const WORKSPACE_TAB_SLUGS: Record<WorkspaceTab, string> = {
    heatmap: 'heatmap',
    logs: 'logs',
    findings: 'findings',
    owasp: 'owasp',
    waf: 'waf',
    runner_logs: 'runner',
    history: 'history',
    analytics: 'analytics',
    compare: 'compare',
};

const toSlug = (id: string) => id.replace(/_/g, '-');

function invert<T extends string>(entries: Array<[T, string]>): Map<string, T> {
    return new Map(entries.map(([id, slug]) => [slug, id]));
}

const TAB_BY_SLUG = invert(Object.entries(WORKSPACE_TAB_SLUGS) as Array<[WorkspaceTab, string]>);
const PROJECT_SECTION_BY_SLUG = invert(PROJECT_SETTINGS_SECTIONS.map(s => [s, toSlug(s)] as [ProjectSettingsSection, string]));
const USER_SECTION_BY_SLUG = invert(USER_SETTINGS_SECTIONS.map(s => [s, toSlug(s)] as [UserSettingsSection, string]));

/** Project ids are UUIDs/ULIDs; anything outside this pattern is not a project id. */
const PROJECT_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export function isValidProjectId(id: string): boolean {
    return PROJECT_ID_PATTERN.test(id);
}

export function isWorkspaceTab(tab: string): tab is WorkspaceTab {
    return Object.prototype.hasOwnProperty.call(WORKSPACE_TAB_SLUGS, tab);
}

const MAX_SEGMENTS = 4;

function splitPath(pathname: string): string[] | null {
    const raw = pathname.split('/').filter(Boolean);
    if (raw.length > MAX_SEGMENTS) return null;
    const segments: string[] = [];
    for (const part of raw) {
        try {
            segments.push(decodeURIComponent(part));
        } catch {
            return null; // malformed percent-encoding
        }
    }
    return segments;
}

const tabFromSlug = (slug: string | undefined): WorkspaceTab =>
    (slug !== undefined && TAB_BY_SLUG.get(slug.toLowerCase())) || DEFAULT_WORKSPACE_TAB;
const projectSectionFromSlug = (slug: string | undefined): ProjectSettingsSection =>
    (slug !== undefined && PROJECT_SECTION_BY_SLUG.get(slug.toLowerCase())) || DEFAULT_PROJECT_SETTINGS_SECTION;
const userSectionFromSlug = (slug: string | undefined): UserSettingsSection =>
    (slug !== undefined && USER_SECTION_BY_SLUG.get(slug.toLowerCase())) || DEFAULT_USER_SETTINGS_SECTION;

/**
 * Reads the dashboard route a path names. Unknown tabs and sections fall back to their defaults
 * (the project in the link is kept); a path that names no route at all, `/` included, gives null.
 * The caller writes the canonical form back with replaceState, so a fallback never adds history.
 */
export function parseAppPath(pathname: string): AppRoute | null {
    const segments = splitPath(pathname);
    if (!segments || segments.length === 0) return null;
    const [first, second, third, fourth] = segments;
    const head = first.toLowerCase();

    if (head === 'projects') {
        if (second === undefined || !isValidProjectId(second)) return null;
        if (third !== undefined && third.toLowerCase() === 'settings') {
            return { view: 'project_settings', projectId: second, section: projectSectionFromSlug(fourth) };
        }
        if (fourth !== undefined) return { view: 'workspace', projectId: second, tab: DEFAULT_WORKSPACE_TAB };
        return { view: 'workspace', projectId: second, tab: tabFromSlug(third) };
    }
    if (segments.length > 2) return null;
    if (head === 'settings') return { view: 'user_settings', section: userSectionFromSlug(second) };
    if (head === 'project-settings') return { view: 'project_settings', projectId: null, section: projectSectionFromSlug(second) };
    if (segments.length !== 1) return null;
    if (head === 'about') return { view: 'about' };
    const tab = TAB_BY_SLUG.get(head);
    return tab ? { view: 'workspace', projectId: null, tab } : null;
}

/** The canonical path of a route. Inverse of parseAppPath for every route it returns. */
export function serializeAppRoute(route: AppRoute): string {
    switch (route.view) {
        case 'about':
            return '/about';
        case 'user_settings':
            return `/settings/${toSlug(route.section)}`;
        case 'project_settings':
            return route.projectId
                ? `/projects/${encodeURIComponent(route.projectId)}/settings/${toSlug(route.section)}`
                : `/project-settings/${toSlug(route.section)}`;
        case 'workspace':
            return route.projectId
                ? `/projects/${encodeURIComponent(route.projectId)}/${WORKSPACE_TAB_SLUGS[route.tab]}`
                : `/${WORKSPACE_TAB_SLUGS[route.tab]}`;
    }
}

/** The navigation state the URL mirrors. */
export interface RouteState {
    activeTab: ActiveTab;
    activeProjectId: string | null;
    projectSettingsSection: ProjectSettingsSection;
    userSettingsSection: UserSettingsSection;
}

export function routeFromState(state: RouteState): AppRoute {
    switch (state.activeTab) {
        case 'about':
            return { view: 'about' };
        case 'settings':
            return { view: 'user_settings', section: state.userSettingsSection };
        case 'project_settings':
            return { view: 'project_settings', projectId: state.activeProjectId, section: state.projectSettingsSection };
        default:
            return { view: 'workspace', projectId: state.activeProjectId, tab: state.activeTab };
    }
}

/** The store fields (other than the project) a route sets. A null route is the default view. */
export function stateFromRoute(route: AppRoute | null): Pick<RouteState, 'activeTab'> & Partial<RouteState> {
    if (!route) return { activeTab: DEFAULT_WORKSPACE_TAB };
    switch (route.view) {
        case 'about':
            return { activeTab: 'about' };
        case 'user_settings':
            return { activeTab: 'settings', userSettingsSection: route.section };
        case 'project_settings':
            return { activeTab: 'project_settings', projectSettingsSection: route.section };
        case 'workspace':
            return { activeTab: route.tab };
    }
}

/** The project a route names, if any. */
export function routeProjectId(route: AppRoute | null): string | null {
    if (route && (route.view === 'workspace' || route.view === 'project_settings')) return route.projectId;
    return null;
}

/**
 * Picks the project to open: the one the URL names, else the last one used, else the first.
 * `missing` says the URL named a project this user cannot see (deleted, or access revoked).
 */
export function pickInitialProject<P extends { id: string }>(
    projects: P[],
    urlProjectId: string | null,
    lastProjectId: string | null,
): { project: P | null; missing: boolean } {
    if (projects.length === 0) return { project: null, missing: urlProjectId !== null };
    if (urlProjectId) {
        const fromUrl = projects.find(p => p.id === urlProjectId);
        if (fromUrl) return { project: fromUrl, missing: false };
    }
    const last = lastProjectId ? projects.find(p => p.id === lastProjectId) : undefined;
    return { project: last ?? projects[0], missing: urlProjectId !== null };
}

// --- Navigation mode -------------------------------------------------------------------------

/**
 * Store changes become history entries (pushState) by default: picking a project or a tab is
 * navigation, and Back should undo it. Corrections the app makes on its own (a tab that is not
 * available, a gated section, an unknown project) are not navigation; run them through
 * `replaceNavigation` so they rewrite the current entry instead. Zustand notifies subscribers
 * synchronously inside setState, so the mode holds for exactly the updates made in `fn`.
 */
let navigationMode: 'push' | 'replace' = 'push';

export function replaceNavigation(fn: () => void): void {
    const previous = navigationMode;
    navigationMode = 'replace';
    try {
        fn();
    } finally {
        navigationMode = previous;
    }
}

export function currentNavigationMode(): 'push' | 'replace' {
    return navigationMode;
}

// --- Return-to across the OAuth round trip ----------------------------------------------------

const RETURN_TO_KEY = 'swazz_return_to';
const RETURN_TO_TTL_MS = 10 * 60 * 1000;

/**
 * Remembers the dashboard route the user is on before leaving for an OAuth provider, whose
 * callback always lands on `/`. Only a route that parses is kept, in its canonical form, so what
 * comes back can only ever be one of our own paths (never an external URL: no open redirect).
 */
export function rememberReturnTo(pathname: string, storage: Pick<Storage, 'setItem' | 'removeItem'>): void {
    try {
        const route = parseAppPath(pathname);
        if (!route) {
            storage.removeItem(RETURN_TO_KEY);
            return;
        }
        storage.setItem(RETURN_TO_KEY, JSON.stringify({ path: serializeAppRoute(route), at: Date.now() }));
    } catch {
        // storage unavailable: the user lands on the default view
    }
}

/** Takes (and forgets) the remembered route; null if none, expired, or not a dashboard route. */
export function consumeReturnTo(storage: Pick<Storage, 'getItem' | 'removeItem'>, now = Date.now()): AppRoute | null {
    try {
        const raw = storage.getItem(RETURN_TO_KEY);
        if (raw === null) return null;
        storage.removeItem(RETURN_TO_KEY);
        const parsed = JSON.parse(raw) as { path?: unknown; at?: unknown };
        if (typeof parsed?.path !== 'string' || typeof parsed.at !== 'number') return null;
        if (now - parsed.at > RETURN_TO_TTL_MS || parsed.at > now) return null;
        return parseAppPath(parsed.path);
    } catch {
        return null;
    }
}

/** Sends the browser to an OAuth login/link start, remembering where to come back to. */
export function startOAuth(provider: 'github' | 'gitlab'): void {
    rememberReturnTo(window.location.pathname, sessionStorage);
    window.location.href = `/api/auth/login/${provider}`;
}

// --- Last used project --------------------------------------------------------------------------

const LAST_PROJECT_KEY = 'swazz_last_project';

export function readLastProjectId(): string | null {
    try {
        const id = localStorage.getItem(LAST_PROJECT_KEY);
        return id && isValidProjectId(id) ? id : null;
    } catch {
        return null;
    }
}

export function writeLastProjectId(id: string): void {
    try {
        localStorage.setItem(LAST_PROJECT_KEY, id);
    } catch {
        // storage unavailable: nothing to remember
    }
}

/**
 * A deliberate sign-out forgets where this browser was: the last used project and a pending OAuth
 * return, and the address goes back to `/`, so the next person to sign in here does not land in
 * the previous user's project. Session expiry (a 401) does not call this: it keeps the link, so the
 * same user signs in again and returns to it.
 */
export function forgetNavigation(): void {
    try {
        localStorage.removeItem(LAST_PROJECT_KEY);
        sessionStorage.removeItem(RETURN_TO_KEY);
    } catch {
        // storage unavailable: nothing was remembered
    }
    window.history.replaceState(null, '', '/');
}
