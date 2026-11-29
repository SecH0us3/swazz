// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { create, StateCreator } from 'zustand';
import type { FuzzResult, RunStats, Project, SwazzConfig } from '../types.js';
import { DEFAULT_SETTINGS } from '../types.js';
import type { HeatmapFilter } from '../components/Dashboard/Heatmap.js';
import type { ParsingErrorDetails } from '../services/swaggerService.js';
import type { LicenseStatus } from '../utils/license.js';
import type { RunnerHint } from '../utils/runnerErrorHints.js';
import type { ActiveTab, ProjectSettingsSection, UserSettingsSection } from '../utils/appRoute.js';

/** Why the last scan failed, or what it warned about: shown until dismissed or a new scan starts. */
export interface ScanIssue {
    level: 'error' | 'warning';
    title: string;
    details: string[];
    hint: RunnerHint | null;
    /** The scan it is about, when dismissing it should be remembered (scheduled scans). */
    scanId?: string;
}

export interface UISlice {
    activeTab: ActiveTab;
    /** The open Project Settings section (mirrored in the URL, see utils/appRoute.ts). */
    projectSettingsSection: ProjectSettingsSection;
    /** The open account Settings section (mirrored in the URL). */
    userSettingsSection: UserSettingsSection;
    isSidebarOpen: boolean;
    isConfigOpen: boolean;
    isSidebarHiddenDesktop: boolean;
    isConfigHiddenDesktop: boolean;
    isHotkeysHelpOpen: boolean;
    isUserProfileOpen: boolean;
    parsingError: ParsingErrorDetails | null;
    setParsingError: (err: ParsingErrorDetails | null) => void;
}

const createUISlice: StateCreator<AppState, [], [], UISlice> = (set) => ({
    activeTab: 'heatmap',
    projectSettingsSection: 'general',
    userSettingsSection: 'account',
    isSidebarOpen: false,
    isConfigOpen: false,
    isSidebarHiddenDesktop: false,
    isConfigHiddenDesktop: false,
    isHotkeysHelpOpen: false,
    isUserProfileOpen: false,
    parsingError: null,
    setParsingError: (err) => set({ parsingError: err }),
});

export interface FuzzingSlice {
    liveCount: number;
    liveRunId: string | null;
    loadedRunId: string | null;
    heatmapFilter: HeatmapFilter | null;
    selectedResult: FuzzResult | null;
    compareRunIdA: string | null;
    compareRunIdB: string | null;
}

const createFuzzingSlice: StateCreator<AppState, [], [], FuzzingSlice> = () => ({
    liveCount: 0,
    liveRunId: null,
    loadedRunId: null,
    heatmapFilter: null,
    selectedResult: null,
    compareRunIdA: null,
    compareRunIdB: null,
});

export interface StatsSlice {
    stats: RunStats | null;
    historyStats: RunStats | null;
    isRunning: boolean;
    isPaused: boolean;
    isQueued: boolean;
    isLoadingSpecs: boolean;
    specCacheDates: Record<string, string>;
    scanIssue: ScanIssue | null;
    /** Warnings and errors the runner logged during the current scan (the latest few kept). */
    runWarnings: { count: number; recent: string[] };
    /** The running scan has sent nothing for a while; its status is being checked. */
    runStalled: boolean;
}

const createStatsSlice: StateCreator<AppState, [], [], StatsSlice> = () => ({
    stats: null,
    historyStats: null,
    isRunning: false,
    isPaused: false,
    isQueued: false,
    isLoadingSpecs: false,
    specCacheDates: {},
    scanIssue: null,
    runWarnings: { count: 0, recent: [] },
    runStalled: false,
});

export interface UserSlice {
    userProfile: { username: string; apiKey: string; publicKey?: string | null; isGuest?: boolean; deleteRequestedAt?: string | null; twoFactorEnabled?: boolean; githubId?: string | null; gitlabId?: string | null; plan?: string } | null;
    csrfToken: string | null;
    turnstileSiteKey: string | null;
    betaModeEnabled: boolean;
    betaLimitReached: boolean;
    licenseStatus: LicenseStatus | null;
}

const createUserSlice: StateCreator<AppState, [], [], UserSlice> = () => ({
    userProfile: null,
    csrfToken: null,
    turnstileSiteKey: null,
    betaModeEnabled: true,
    betaLimitReached: false,
    licenseStatus: null,
});

export interface ProjectSlice {
    activeProject: Project | null;
    projects: Project[];
    /** The project list has been read from the server since sign-in. */
    projectsLoaded: boolean;
}

const createProjectSlice: StateCreator<AppState, [], [], ProjectSlice> = () => ({
    activeProject: null,
    projects: [],
    projectsLoaded: false,
});

/**
 * The store update that switches to another project: the loaded scan, live counters and selection
 * belong to the previous project and are cleared with it.
 */
export function selectProjectPatch(project: Project | null): Partial<AppState> {
    return {
        activeProject: project,
        loadedRunId: null,
        liveRunId: null,
        historyStats: null,
        stats: null,
        liveCount: 0,
        selectedResult: null,
        heatmapFilter: null,
        // the scans picked for Compare belong to the previous project
        compareRunIdA: null,
        compareRunIdB: null,
    };
}

export interface ConfigSlice {
    config: SwazzConfig;
}

const createConfigSlice: StateCreator<AppState, [], [], ConfigSlice> = () => ({
    config: {
        base_url: '',
        global_headers: {},
        cookies: {},
        dictionaries: {},
        settings: { ...DEFAULT_SETTINGS },
        endpoints: [],
        disabled_endpoints: [],
        _swagger_urls: [],
        security: { allow_private_ips: false },
        rules: { ignore: [] },
    },
});

export type AppState = UISlice & FuzzingSlice & StatsSlice & UserSlice & ProjectSlice & ConfigSlice;

export const useAppStore = create<AppState>()((...a) => ({
    ...createUISlice(...a),
    ...createFuzzingSlice(...a),
    ...createStatsSlice(...a),
    ...createUserSlice(...a),
    ...createProjectSlice(...a),
    ...createConfigSlice(...a),
}));
