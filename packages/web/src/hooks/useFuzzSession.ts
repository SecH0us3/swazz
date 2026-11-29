// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { useCallback } from 'react';
import type { RunStats, SwazzConfig } from '../types.js';
import { toSummary } from './useRunner.js';
import { loadSwaggerUrl, ParsingError } from '../services/swaggerService.js';
import { createResultWriter } from './useDb.js';
import type { ScanRun } from './useDb.js';
import { useAppStore } from '../store/appStore.js';
import { matchesPattern } from '../utils/glob.js';
import { sanitizeTargetUrl, hasSupportedScheme } from '../utils/url.js';

interface UseFuzzSessionProps {
    config: SwazzConfig;
    updateConfig: (updates: Partial<SwazzConfig>) => void;
    start: (config: SwazzConfig, onResult: (raw: any) => void, onComplete: (stats: RunStats) => void, clientRunId?: string, onError?: (message: string) => void) => void;
    connectToExisting: (runId: string, onResult: (raw: any) => void, onComplete: (stats: RunStats) => void, onError?: (message: string) => void) => void;
    saveRun: (runRecord: ScanRun, rows?: any[]) => void | Promise<void>;
    getDb: () => IDBDatabase | null;
    showToast: (message: string, type: 'info' | 'success' | 'error') => void;
}

/**
 * The callbacks that follow one scan: each result is written to IndexedDB in batches (no React state
 * in the hot path, only a throttled count of the rows written), and the run is saved when it
 * completes or fails. A failed run keeps its reason, so History shows why it failed (see
 * ScanIssueBanner).
 */
function createRunHandlers(
    runRec: ScanRun,
    { getDb, saveRun, showToast }: Pick<UseFuzzSessionProps, 'getDb' | 'saveRun' | 'showToast'>,
) {
    let liveCount = 0;
    let lastCountUpdate = 0;
    let published = -1;
    // The count the Inspector reloads on is the number of rows already in IndexedDB, so a reload
    // it triggers finds every row it counts. It is only published while this run is the live one:
    // a run that ended does not overwrite the count of the next.
    const publish = (written: number) => {
        if (written === published || useAppStore.getState().liveRunId !== runRec.id) return;
        published = written;
        useAppStore.setState({ liveCount: written });
    };
    let written = 0;
    const writer = createResultWriter(getDb, runRec.id, {
        onWritten: (n) => {
            written = n;
            const now = Date.now();
            if (now - lastCountUpdate > 500) {
                lastCountUpdate = now;
                publish(n);
            }
        },
    });

    // The run is saved at once, as the server would have it; its last rows follow, and then the
    // final count (even inside the throttle), which makes the Inspector reload with all of them.
    const end = (run: ScanRun) => {
        void Promise.resolve(saveRun(run)).catch((err) => console.warn('[swazz] Failed to save the run:', err));
        void writer.flush().then(() => publish(written));
    };

    const onResult = (raw: any) => {
        writer.add(toSummary(raw));
        liveCount++;
    };

    const onComplete = (finalStats: RunStats) => {
        end({ ...runRec, completedAt: Date.now(), stats: finalStats });
        showToast(`Scan complete — ${liveCount.toLocaleString()} requests completed`, 'success');
    };

    const onError = (message: string) => {
        end({ ...runRec, completedAt: Date.now(), stats: useAppStore.getState().stats as RunStats, failureReason: message });
        showToast('Scan failed — see the details above the results', 'error');
    };

    return { onResult, onComplete, onError };
}

export function useFuzzSession({
    config,
    updateConfig,
    start,
    connectToExisting,
    saveRun,
    getDb,
    showToast,
}: UseFuzzSessionProps) {
    const loadEndpoints = useCallback(async (urls: string[], forceRebuild?: boolean) => {
        if (urls.length === 0) return;

        useAppStore.setState({ isLoadingSpecs: true });
        showToast(`${forceRebuild ? 'Refreshing' : 'Loading'} ${urls.length} spec${urls.length > 1 ? 's' : ''}...`, 'info');

        let allEndpoints: any[] = [];
        let detectedBaseUrl = config.base_url;

        let firstError: any = null;
        for (const url of urls) {
            // startsWith('http') let http/https through but not ws://, wss://, grpc://
            // or grpcs://, so a WebSocket target was sent to the parser as
            // https://ws://host/path and never resolved.
            const urlToLoad = hasSupportedScheme(url) ? url : `https://${url}`;
            try {
                const { basePath, endpoints, endpointCount, cachedAt } = await loadSwaggerUrl(
                    urlToLoad,
                    config.global_headers,
                    config.cookies,
                    forceRebuild,
                );
                allEndpoints = allEndpoints.concat(endpoints);
                if (!detectedBaseUrl && basePath) {
                    detectedBaseUrl = sanitizeTargetUrl(basePath);
                }

                // Update cache date in global store
                const cacheState = { ...useAppStore.getState().specCacheDates };
                if (cachedAt) {
                    cacheState[url] = cachedAt;
                } else {
                    cacheState[url] = new Date().toISOString();
                }
                useAppStore.setState({ specCacheDates: cacheState });

                showToast(`✓ ${endpointCount} endpoints from ${new URL(urlToLoad).hostname}${cachedAt ? ' (from cache)' : ''}`, 'success');
            } catch (err: any) {
                if (!firstError) {
                    if (err instanceof ParsingError) {
                        firstError = err.details;
                    } else {
                        firstError = {
                            error: { message: err.message || String(err), stack: err.stack },
                            request: { url: urlToLoad, method: 'GET', headers: {} }
                        };
                    }
                }
            }
        }

        if (firstError) {
            useAppStore.setState({ parsingError: firstError });
        }

        useAppStore.setState({ isLoadingSpecs: false });

        if (allEndpoints.length > 0) {
            updateConfig({ base_url: detectedBaseUrl, endpoints: allEndpoints } as any);
            return { detectedBaseUrl, allEndpoints };
        }
        return null;
    }, [config.base_url, config.global_headers, config.cookies, updateConfig, showToast]);

    const handleStart = async (overrideUrls?: string[], overrideBaseUrl?: string) => {
        const runId = crypto.randomUUID();
        const swaggerUrls: string[] = overrideUrls || config._swagger_urls || [];

        if (swaggerUrls.length === 0 && config.endpoints.length === 0) {
            showToast('Add at least one Swagger URL to begin', 'error');
            return;
        }

        let finalEndpoints = config.endpoints;
        let finalBaseUrl = overrideBaseUrl || config.base_url;

        if (finalBaseUrl) {
            const cleanUrl = sanitizeTargetUrl(finalBaseUrl);
            finalBaseUrl = cleanUrl;
            if (cleanUrl !== config.base_url) {
                updateConfig({ base_url: cleanUrl });
            }
        }

        if (overrideUrls || (swaggerUrls.length > 0 && config.endpoints.length === 0)) {
            const loaded = await loadEndpoints(swaggerUrls);
            if (loaded) {
                finalEndpoints = loaded.allEndpoints;
                finalBaseUrl = loaded.detectedBaseUrl;
                if (overrideUrls) {
                    updateConfig({ base_url: finalBaseUrl, _swagger_urls: swaggerUrls });
                }
            } else {
                return;
            }
        }

        const activeEndpoints = finalEndpoints.filter(
            ep => !matchesPattern(ep.method, ep.path, config.disabled_endpoints || [])
        );

        if (activeEndpoints.length === 0 && !config.mcp_server) {
            showToast('No active endpoints to fuzz', 'error');
            return;
        }

        const finalConfig: SwazzConfig = {
            ...config,
            base_url: finalBaseUrl,
            _swagger_urls: swaggerUrls,
            endpoints: activeEndpoints,
        };
        delete finalConfig.disabled_endpoints;

        const activeProject = useAppStore.getState().activeProject;
        const runRec: ScanRun = {
            id: runId,
            startedAt: Date.now(),
            completedAt: 0,
            baseUrl: finalBaseUrl,
            stats: null as any,
            projectId: activeProject ? activeProject.id : undefined,
        };

        // Save the run metadata immediately so it appears in history
        await saveRun(runRec);

        // Notify App about new run — it switches to live view for this runId
        useAppStore.setState({
            liveRunId: runId,
            liveCount: 0,
            heatmapFilter: null,
            selectedResult: null,
            loadedRunId: null,
            activeTab: 'heatmap',
            stats: null,
        });

        const { onResult, onComplete, onError } = createRunHandlers(runRec, { getDb, saveRun, showToast });

        try {
            await start({ ...finalConfig, projectId: activeProject?.id }, onResult, onComplete, runId, onError);
            showToast(
                `Fuzzing ${activeEndpoints.length} endpoint${activeEndpoints.length > 1 ? 's' : ''}...`,
                'info',
            );
        } catch (err: any) {
            let msg = err.message || 'Failed to start run';
            if (msg.includes('already in progress')) {
                msg = 'Server is busy. Please wait for the current run to complete.';
            }
            showToast(`Error: ${msg}`, 'error');
            useAppStore.setState({ liveRunId: null });
        }
    };

    const handleConnectToExisting = useCallback(
        async (runId: string, startedAt: number, baseUrl: string, triggerType?: 'manual' | 'scheduled', status?: string) => {
            const activeProject = useAppStore.getState().activeProject;
            const runRec: ScanRun = {
                id: runId,
                startedAt: startedAt,
                completedAt: 0,
                baseUrl: baseUrl,
                stats: null as any,
                projectId: activeProject ? activeProject.id : undefined,
                triggerType: triggerType || 'manual',
            };

            await saveRun(runRec);

            // A background reconnect (on load or project switch) must not move the user: the tab or
            // settings section they opened, from a link included, stays. The live scan shows in
            // the header and on the Heatmap/Logs tabs whenever they go there.
            useAppStore.setState({
                liveRunId: runId,
                liveCount: 0,
                heatmapFilter: null,
                selectedResult: null,
                loadedRunId: null,
                stats: null,
                isPaused: status === 'paused',
            });

            const { onResult, onComplete, onError } = createRunHandlers(runRec, { getDb, saveRun, showToast });

            try {
                await connectToExisting(runId, onResult, onComplete, onError);
            } catch (err: any) {
                showToast(`Failed to connect to active scan: ${err.message}`, 'error');
                useAppStore.setState({ liveRunId: null });
            }
        },
        [getDb, saveRun, connectToExisting, showToast]
    );

    return { loadEndpoints, handleStart, handleConnectToExisting };
}
