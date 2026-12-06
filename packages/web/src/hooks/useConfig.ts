// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

/**
 * useConfig — manages SwazzConfig in localStorage.
 */

import { useState, useCallback, useEffect, useRef } from 'react';
import type { SwazzConfig, SwazzSettings, Dictionary, FuzzingProfile } from '../types.js';
import { DEFAULT_SETTINGS } from '../types.js';
import { useAppStore } from '../store/appStore.js';
import { stripJSONC } from '../utils/jsonc.js';
import { KNOWN_ROLES, denyPatternError, isKnownRole } from '../utils/accessRoles.js';
import { showToast } from './useToast.js';

const STORAGE_KEY = 'swazz:config';

// Shared across all useConfig() hook instances so reloading from the server in
// one place does not trigger a redundant debounced POST from another.
const lastServerConfigJsonByKey = new Map<string, string>();

const DEFAULT_CONFIG: SwazzConfig = {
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
};

export function validateConfig(config: any): void {
    if (!config || typeof config !== 'object' || Array.isArray(config)) {
        throw new Error('Config must be a JSON object');
    }
    if (config.base_url !== undefined && typeof config.base_url !== 'string') {
        throw new Error('base_url must be a string');
    }
    if (config.global_headers !== undefined && (typeof config.global_headers !== 'object' || config.global_headers === null)) {
        throw new Error('global_headers must be an object');
    }
    if (config.cookies !== undefined && (typeof config.cookies !== 'object' || config.cookies === null)) {
        throw new Error('cookies must be an object');
    }
    if (config.dictionaries !== undefined && (typeof config.dictionaries !== 'object' || config.dictionaries === null)) {
        throw new Error('dictionaries must be an object');
    }
    if (config.settings !== undefined) {
        if (typeof config.settings !== 'object' || config.settings === null) {
            throw new Error('settings must be an object');
        }
        const s = config.settings;
        if (s.iterations_per_profile !== undefined && typeof s.iterations_per_profile !== 'number') {
            throw new Error('settings.iterations_per_profile must be a number');
        }
        if (s.concurrency !== undefined && typeof s.concurrency !== 'number') {
            throw new Error('settings.concurrency must be a number');
        }
        if (s.timeout_ms !== undefined && typeof s.timeout_ms !== 'number') {
            throw new Error('settings.timeout_ms must be a number');
        }
        if (s.max_payload_size_bytes !== undefined && typeof s.max_payload_size_bytes !== 'number') {
            throw new Error('settings.max_payload_size_bytes must be a number');
        }
        if (s.delay_between_requests_ms !== undefined && typeof s.delay_between_requests_ms !== 'number') {
            throw new Error('settings.delay_between_requests_ms must be a number');
        }
        if (s.profiles !== undefined && !Array.isArray(s.profiles)) {
            throw new Error('settings.profiles must be an array');
        }
        if (s.primary_identity_role !== undefined && s.primary_identity_role !== '' && (typeof s.primary_identity_role !== 'string' || !isKnownRole(s.primary_identity_role))) {
            throw new Error(`settings.primary_identity_role must be one of: ${KNOWN_ROLES.join(', ')}`);
        }
        if (s.bola_similarity_threshold !== undefined && typeof s.bola_similarity_threshold !== 'number') {
            throw new Error('settings.bola_similarity_threshold must be a number');
        }
        if (s.time_anomaly_threshold_ms !== undefined && typeof s.time_anomaly_threshold_ms !== 'number') {
            throw new Error('settings.time_anomaly_threshold_ms must be a number');
        }
        if (s.weak_token_max_lifetime_hours !== undefined && typeof s.weak_token_max_lifetime_hours !== 'number') {
            throw new Error('settings.weak_token_max_lifetime_hours must be a number');
        }
        if (s.oob_server_url !== undefined && typeof s.oob_server_url !== 'string') {
            throw new Error('settings.oob_server_url must be a string');
        }
        if (s.debug !== undefined && typeof s.debug !== 'boolean') {
            throw new Error('settings.debug must be a boolean');
        }
        if (s.data_retention !== undefined && typeof s.data_retention !== 'string') {
            throw new Error('settings.data_retention must be a string');
        }
        if (s.active_parameter_fuzzing !== undefined && typeof s.active_parameter_fuzzing !== 'boolean') {
            throw new Error('settings.active_parameter_fuzzing must be a boolean');
        }
        if (s.enable_auto_chaining !== undefined && typeof s.enable_auto_chaining !== 'boolean') {
            throw new Error('settings.enable_auto_chaining must be a boolean');
        }
        if (s.enable_semantic_mutation !== undefined && typeof s.enable_semantic_mutation !== 'boolean') {
            throw new Error('settings.enable_semantic_mutation must be a boolean');
        }
        if (s.enable_eicar_probe !== undefined && typeof s.enable_eicar_probe !== 'boolean') {
            throw new Error('settings.enable_eicar_probe must be a boolean');
        }
        if (s.enable_upload_follow_up !== undefined && typeof s.enable_upload_follow_up !== 'boolean') {
            throw new Error('settings.enable_upload_follow_up must be a boolean');
        }
    }
    if (config.endpoints !== undefined && !Array.isArray(config.endpoints)) {
        throw new Error('endpoints must be an array');
    }
    if (config.disabled_endpoints !== undefined && !Array.isArray(config.disabled_endpoints)) {
        throw new Error('disabled_endpoints must be an array');
    }
    if (config._swagger_urls !== undefined && !Array.isArray(config._swagger_urls)) {
        throw new Error('_swagger_urls must be an array');
    }
    if (config.wordlist_files !== undefined && (typeof config.wordlist_files !== 'object' || config.wordlist_files === null)) {
        throw new Error('wordlist_files must be an object');
    }
    if (config.auth_sequence !== undefined && !Array.isArray(config.auth_sequence)) {
        throw new Error('auth_sequence must be an array');
    }
    if (config.auth_identities !== undefined && (typeof config.auth_identities !== 'object' || config.auth_identities === null)) {
        throw new Error('auth_identities must be an object');
    }
    for (const [name, identity] of Object.entries(config.auth_identities || {}) as [string, any][]) {
        if (identity?.role !== undefined && identity.role !== '' && (typeof identity.role !== 'string' || !isKnownRole(identity.role))) {
            throw new Error(`auth_identities.${name}.role must be one of: ${KNOWN_ROLES.join(', ')}`);
        }
        if (identity?.deny !== undefined) {
            if (!Array.isArray(identity.deny) || identity.deny.some((p: unknown) => typeof p !== 'string')) {
                throw new Error(`auth_identities.${name}.deny must be an array of strings`);
            }
            for (const p of identity.deny as string[]) {
                const err = denyPatternError(p);
                if (err) throw new Error(`auth_identities.${name}.deny: "${p}": ${err}`);
            }
        }
    }
    if (config.security !== undefined) {
        if (typeof config.security !== 'object' || config.security === null) {
            throw new Error('security must be an object');
        }
        if (config.security.allow_private_ips !== undefined && typeof config.security.allow_private_ips !== 'boolean') {
            throw new Error('security.allow_private_ips must be a boolean');
        }
    }
    if (config.rules !== undefined) {
        if (typeof config.rules !== 'object' || config.rules === null) {
            throw new Error('rules must be an object');
        }
        if (config.rules.ignore !== undefined && !Array.isArray(config.rules.ignore)) {
            throw new Error('rules.ignore must be an array');
        }
        if (config.rules.ignore_rules !== undefined) {
            if (!Array.isArray(config.rules.ignore_rules)) {
                throw new Error('rules.ignore_rules must be an array');
            }
            for (const rule of config.rules.ignore_rules) {
                if (typeof rule !== 'object' || rule === null) {
                    throw new Error('rules.ignore_rules elements must be objects');
                }
                if (rule.rule_id !== undefined && typeof rule.rule_id !== 'string') {
                    throw new Error('ignore_rule rule_id must be a string');
                }
                if (rule.endpoint !== undefined && typeof rule.endpoint !== 'string') {
                    throw new Error('ignore_rule endpoint must be a string');
                }
                if (rule.method !== undefined && typeof rule.method !== 'string') {
                    throw new Error('ignore_rule method must be a string');
                }
                if (rule.payload !== undefined && typeof rule.payload !== 'string') {
                    throw new Error('ignore_rule payload must be a string');
                }
                validateStatus(rule.status, 'status');
                validateStatus(rule.status_code, 'status_code');
            }
        }
    }
}

function validateStatus(val: any, fieldName: string): void {
    if (val === undefined) return;
    if (typeof val !== 'number' && typeof val !== 'string') {
        throw new Error(`ignore_rule ${fieldName} must be a number or a string`);
    }
    const trimmed = String(val).trim().toLowerCase();
    if (trimmed === '') return;
    if (!/^(0|[1-9]\d{2}|[1-9]xx)$/.test(trimmed)) {
        throw new Error(`ignore_rule ${fieldName} format is invalid: must be a 3-digit HTTP status code (e.g., 404, 0) or range (e.g., 4xx)`);
    }
}

function loadConfig(): SwazzConfig {
    try {
        const stored = localStorage.getItem(STORAGE_KEY);
        if (stored) {
            const parsed = JSON.parse(stored);
            return {
                ...DEFAULT_CONFIG,
                ...parsed,
                settings: { ...DEFAULT_SETTINGS, ...parsed.settings },
                security: parsed.security ? { ...DEFAULT_CONFIG.security, ...parsed.security } : DEFAULT_CONFIG.security,
            };
        }
    } catch { /* ignore */ }
    return { ...DEFAULT_CONFIG };
}

function saveConfig(config: SwazzConfig): void {
    try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
    } catch { /* ignore */ }
}

function normalizeLoadedConfig(loaded: Partial<SwazzConfig> | null): SwazzConfig {
    if (!loaded) return { ...DEFAULT_CONFIG };
    return {
        ...DEFAULT_CONFIG,
        ...loaded,
        settings: { ...DEFAULT_SETTINGS, ...(loaded.settings || {}) },
        security: loaded.security ? { ...DEFAULT_CONFIG.security, ...loaded.security } : DEFAULT_CONFIG.security,
    };
}

export function useConfig() {
    const activeProject = useAppStore(state => state.activeProject);
    let token: string | null = null;
    try {
        token = typeof localStorage !== 'undefined' && localStorage ? localStorage.getItem('swazz_token') : null;
    } catch { /* ignore */ }
    const storageKey = token && activeProject ? `${STORAGE_KEY}:${activeProject.id}` : STORAGE_KEY;

    const config = useAppStore(state => state.config);
    const setConfig = useCallback((c: SwazzConfig | ((prev: SwazzConfig) => SwazzConfig)) => {
        if (typeof c === 'function') {
            useAppStore.setState((state) => ({ config: c(state.config) }));
        } else {
            useAppStore.setState({ config: c });
        }
    }, []);

    const currentKeyRef = useRef<string | null>(null);

    // Load config when storage key changes
    useEffect(() => {
        let active = true;

        const load = async () => {
            let loaded: SwazzConfig | null = null;

            // 1. Try server first if logged in
            if (token && activeProject) {
                try {
                    const res = await fetch(`/api/projects/${activeProject.id}/config`, {
                        headers: { 'Authorization': `Bearer ${token}` }
                    });
                    if (res.ok) {
                        const data = await res.json();
                        if (data.config) {
                            loaded = data.config;
                        }
                    }
                } catch (err) {
                    console.warn('[swazz] Failed to load config from server:', err);
                }
            }

            // 2. Fall back to localStorage
            if (!loaded) {
                try {
                    const stored = localStorage.getItem(storageKey);
                    if (stored) {
                        loaded = JSON.parse(stored);
                    }
                } catch { /* ignore */ }
            }

            if (!active) return;

            const finalConfig = normalizeLoadedConfig(loaded);

            if (loaded && token && activeProject) {
                lastServerConfigJsonByKey.set(storageKey, JSON.stringify(finalConfig));
            }
            currentKeyRef.current = storageKey;
            setConfig(finalConfig);
        };

        load();

        return () => {
            active = false;
        };
    }, [storageKey, token, activeProject]);

    // Save config to current storage key when config changes & sync to server (debounced)
    useEffect(() => {
        if (currentKeyRef.current !== storageKey) {
            return;
        }
        const serialized = JSON.stringify(config);
        try {
            localStorage.setItem(storageKey, serialized);
        } catch { /* ignore */ }

        if (token && activeProject) {
            // Skip echo-saving when this exact snapshot was just loaded from the server.
            if (lastServerConfigJsonByKey.get(storageKey) === serialized) {
                return;
            }
            const timer = setTimeout(async () => {
                try {
                    const res = await fetch(`/api/projects/${activeProject.id}/config`, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            'Authorization': `Bearer ${token}`
                        },
                        body: JSON.stringify({ config })
                    });
                    if (!res.ok) {
                        let errMsg = 'Failed to sync config to server';
                        try {
                            const data = await res.json();
                            if (data.error) errMsg = data.error;
                        } catch {
                            try {
                                const text = await res.text();
                                if (text) errMsg = text;
                            } catch {}
                        }
                        console.warn('[swazz] Failed to sync config to server:', errMsg);
                        showToast(`Failed to sync config: ${errMsg}`, 'error');
                    } else {
                        lastServerConfigJsonByKey.set(storageKey, serialized);
                    }
                } catch (err) {
                    console.warn('[swazz] Failed to sync config to server:', err);
                    showToast(`Failed to sync config: ${err instanceof Error ? err.message : String(err)}`, 'error');
                }
            }, 1500); // 1.5s debounce

            return () => clearTimeout(timer);
        }
    }, [config, storageKey, token, activeProject]);

    const reloadFromServer = useCallback(async (): Promise<{ updated: boolean; config: SwazzConfig | null }> => {
        if (!token || !activeProject) {
            return { updated: false, config: null };
        }
        try {
            const res = await fetch(`/api/projects/${activeProject.id}/config`, {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (!res.ok) {
                return { updated: false, config: null };
            }
            const data = await res.json();
            if (!data || !data.config) {
                return { updated: false, config: null };
            }
            const finalConfig = normalizeLoadedConfig(data.config);
            const nextJson = JSON.stringify(finalConfig);
            const prevJson = JSON.stringify(useAppStore.getState().config);
            lastServerConfigJsonByKey.set(storageKey, nextJson);
            if (nextJson === prevJson) {
                return { updated: false, config: finalConfig };
            }
            try {
                localStorage.setItem(storageKey, nextJson);
            } catch { /* ignore */ }
            currentKeyRef.current = storageKey;
            setConfig(finalConfig);
            return { updated: true, config: finalConfig };
        } catch (err) {
            console.warn('[swazz] Failed to reload config from server:', err);
            return { updated: false, config: null };
        }
    }, [token, activeProject, storageKey, setConfig]);

    const updateConfig = useCallback((partial: Partial<SwazzConfig>) => {
        setConfig((prev) => {
            const next = { ...prev, ...partial };
            if ('mcp_server' in partial && partial.mcp_server === undefined) {
                delete next.mcp_server;
            }
            return next;
        });
    }, []);

    const updateHeaders = useCallback((headers: Record<string, string>) => {
        setConfig((prev) => ({ ...prev, global_headers: headers }));
    }, []);

    const updateCookies = useCallback((cookies: Record<string, string>) => {
        setConfig((prev) => ({ ...prev, cookies }));
    }, []);

    const updateDictionaries = useCallback((dictionaries: Dictionary) => {
        setConfig((prev) => ({ ...prev, dictionaries }));
    }, []);

    const updateSettings = useCallback((settings: Partial<SwazzSettings>) => {
        setConfig((prev) => ({ ...prev, settings: { ...prev.settings, ...settings } }));
    }, []);

    const updateProfiles = useCallback((profiles: FuzzingProfile[]) => {
        setConfig((prev) => ({ ...prev, settings: { ...prev.settings, profiles } }));
    }, []);

    const updatePayloadCategories = useCallback((categories: Record<string, string[]>) => {
        setConfig((prev) => ({ 
            ...prev, 
            settings: { 
                ...prev.settings, 
                payload_categories: categories as Record<FuzzingProfile, string[]> 
            } 
        }));
    }, []);

    const importConfig = useCallback((json: string) => {
        try {
            const parsedClean = JSON.parse(stripJSONC(json)) as any;
            if (!parsedClean || typeof parsedClean !== 'object') {
                throw new Error('Config must be a JSON object');
            }

            // Map clean config to internal SwazzConfig
            const internal: any = { ...parsedClean };

            // 1. Map swagger_urls -> _swagger_urls
            if (parsedClean.swagger_urls) {
                internal._swagger_urls = parsedClean.swagger_urls;
                delete internal.swagger_urls;
            } else if (parsedClean._swagger_urls) {
                internal._swagger_urls = parsedClean._swagger_urls;
            }

            // 2. Map global_headers/headers
            if (parsedClean.headers) {
                internal.global_headers = parsedClean.headers;
                delete internal.headers;
            }

            // 3. Map endpoints object -> disabled_endpoints
            let disabled_endpoints: string[] = config.disabled_endpoints || [];
            if (parsedClean.endpoints) {
                if (Array.isArray(parsedClean.endpoints)) {
                    // Internal format was imported directly
                    internal.endpoints = parsedClean.endpoints;
                    if (parsedClean.disabled_endpoints) {
                        disabled_endpoints = parsedClean.disabled_endpoints;
                    }
                } else {
                    if (parsedClean.endpoints.exclude) {
                        disabled_endpoints = parsedClean.endpoints.exclude;
                    } else if (parsedClean.endpoints.include) {
                        const includeSet = new Set(parsedClean.endpoints.include);
                        disabled_endpoints = (config.endpoints || [])
                            .map(e => `${e.method} ${e.path}`)
                            .filter(key => !includeSet.has(key));
                    }
                    // Remove endpoints object from internal config because internal.endpoints must be an array
                    delete internal.endpoints;
                }
            } else if (parsedClean.disabled_endpoints) {
                disabled_endpoints = parsedClean.disabled_endpoints;
            }

            internal.disabled_endpoints = disabled_endpoints;
            
            // Preserve existing endpoints array if not provided in imported config
            if (!internal.endpoints) {
                internal.endpoints = config.endpoints || [];
            }

            validateConfig(internal);

            setConfig({
                ...DEFAULT_CONFIG,
                ...internal,
                settings: { ...DEFAULT_SETTINGS, ...(internal.settings || {}) },
                security: internal.security ? { ...DEFAULT_CONFIG.security, ...internal.security } : DEFAULT_CONFIG.security,
            });
        } catch (err) {
            throw new Error('Invalid JSON config: ' + (err instanceof Error ? err.message : String(err)));
        }
    }, [config, setConfig]);

    const exportConfig = useCallback((): string => {
        const { endpoints, _swagger_urls, disabled_endpoints, ...rest } = config;
        const exportedConfig: any = {
            ...rest,
            headers: config.global_headers || {},
            swagger_urls: _swagger_urls || [],
        };
        if (disabled_endpoints && disabled_endpoints.length > 0) {
            exportedConfig.endpoints = {
                exclude: disabled_endpoints
            };
        }
        return JSON.stringify(exportedConfig, null, 2);
    }, [config]);

    return {
        config,
        updateConfig,
        updateHeaders,
        updateCookies,
        updateDictionaries,
        updateSettings,
        updateProfiles,
        updatePayloadCategories,
        importConfig,
        exportConfig,
        reloadFromServer,
    };
}
