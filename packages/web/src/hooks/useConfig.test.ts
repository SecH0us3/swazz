// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useConfig, validateConfig } from './useConfig.js';
import { DEFAULT_SETTINGS } from '../types.js';
import type { SwazzConfig } from '../types.js';
import { useAppStore } from '../store/appStore.js';
import * as ToastModule from './useToast.js';

const STORAGE_KEY = 'swazz:config';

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
    rules: { ignore: [] }
};

describe('useConfig', () => {
    let getItemSpy: any;
    let setItemSpy: any;

    beforeEach(() => {
        // Mock localStorage
        const localStorageMock = (() => {
            let store: Record<string, string> = {};
            return {
                getItem: vi.fn((key: string) => store[key] || null),
                setItem: vi.fn((key: string, value: string) => {
                    store[key] = value.toString();
                }),
                clear: vi.fn(() => {
                    store = {};
                }),
                removeItem: vi.fn((key: string) => {
                    delete store[key];
                }),
            };
        })();

        vi.stubGlobal('localStorage', localStorageMock);
        getItemSpy = localStorageMock.getItem;
        setItemSpy = localStorageMock.setItem;
        
        vi.clearAllMocks();
    });

    afterEach(() => {
        useAppStore.setState({ activeProject: null });
        vi.unstubAllGlobals();
        vi.restoreAllMocks();
    });

    it('should initialize with default config when localStorage is empty', () => {
        const { result } = renderHook(() => useConfig());
        expect(result.current.config).toEqual(DEFAULT_CONFIG);
        expect(getItemSpy).toHaveBeenCalledWith(STORAGE_KEY);
    });

    it('should load config from localStorage when valid JSON is present', () => {
        const storedConfig = {
            ...DEFAULT_CONFIG,
            base_url: 'https://api.example.com',
            global_headers: { Authorization: 'Bearer token' }
        };
        localStorage.setItem(STORAGE_KEY, JSON.stringify(storedConfig));

        const { result } = renderHook(() => useConfig());
        expect(result.current.config).toEqual(storedConfig);
    });

    it('should catch errors gracefully when localStorage.getItem throws', () => {
        getItemSpy.mockImplementationOnce(() => {
            throw new Error('Access denied');
        });

        const { result } = renderHook(() => useConfig());
        expect(result.current.config).toEqual(DEFAULT_CONFIG);
    });

    it('should catch errors gracefully when localStorage contains invalid JSON', () => {
        localStorage.setItem(STORAGE_KEY, 'invalid json');

        const { result } = renderHook(() => useConfig());
        expect(result.current.config).toEqual(DEFAULT_CONFIG);
    });

    it('should save config to localStorage when updated', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateConfig({ base_url: 'https://new-api.com' });
        });

        expect(result.current.config.base_url).toBe('https://new-api.com');
        expect(setItemSpy).toHaveBeenCalledWith(STORAGE_KEY, expect.any(String));

        const lastSetCall = setItemSpy.mock.calls[setItemSpy.mock.calls.length - 1];
        const savedConfig = JSON.parse(lastSetCall[1]);
        expect(savedConfig.base_url).toBe('https://new-api.com');
    });

    it('should catch errors gracefully when localStorage.setItem throws', () => {
        setItemSpy.mockImplementationOnce(() => {
            throw new Error('Storage full');
        });

        const { result } = renderHook(() => useConfig());

        // Should not throw
        act(() => {
            result.current.updateConfig({ base_url: 'https://new-api.com' });
        });

        expect(result.current.config.base_url).toBe('https://new-api.com');
    });

    it('should update global headers correctly', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateHeaders({ 'X-Test': 'test-value' });
        });

        expect(result.current.config.global_headers).toEqual({ 'X-Test': 'test-value' });
    });

    it('should update cookies correctly', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateCookies({ 'session_id': '12345' });
        });

        expect(result.current.config.cookies).toEqual({ 'session_id': '12345' });
    });

    it('should update dictionaries correctly', () => {
        const { result } = renderHook(() => useConfig());

        const newDict = { usernames: ['admin', 'user'] };
        act(() => {
            result.current.updateDictionaries(newDict);
        });

        expect(result.current.config.dictionaries).toEqual(newDict);
    });

    it('should update settings correctly', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateSettings({ concurrency: 10 });
        });

        expect(result.current.config.settings.concurrency).toBe(10);
        expect(result.current.config.settings.timeout_ms).toBe(DEFAULT_SETTINGS.timeout_ms);
    });

    it('should update profiles correctly', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateProfiles(['RANDOM', 'MALICIOUS']);
        });

        expect(result.current.config.settings.profiles).toEqual(['RANDOM', 'MALICIOUS']);
    });

    it('should export config correctly with optimized hybrid format', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateConfig({
                base_url: 'https://export-test.com',
                global_headers: { 'X-Custom-Header': 'val' },
                _swagger_urls: ['https://example.com/swagger.json'],
                disabled_endpoints: ['/admin'],
                endpoints: [{ path: '/users', method: 'GET', schema: {} }]
            });
        });

        const exported = result.current.exportConfig();
        const parsed = JSON.parse(exported);

        expect(parsed.base_url).toBe('https://export-test.com');
        expect(parsed.headers).toEqual({ 'X-Custom-Header': 'val' });
        expect(parsed.swagger_urls).toEqual(['https://example.com/swagger.json']);
        expect(parsed.endpoints).toEqual({ exclude: ['/admin'] });
        expect(parsed.endpoints.exclude).toEqual(['/admin']);
    });

    describe('validateConfig', () => {
        it('should pass on a valid partial or full config', () => {
            expect(() => validateConfig({})).not.toThrow();
            expect(() => validateConfig({
                base_url: 'https://api.com',
                settings: {
                    concurrency: 5,
                    bola_similarity_threshold: 0.9,
                    enable_auto_chaining: false,
                    enable_semantic_mutation: true
                },
                security: {
                    allow_private_ips: true
                }
            })).not.toThrow();
        });

        it('should throw when config is not an object', () => {
            expect(() => validateConfig(null)).toThrow('Config must be a JSON object');
            expect(() => validateConfig('string')).toThrow('Config must be a JSON object');
            expect(() => validateConfig([])).toThrow('Config must be a JSON object');
        });

        it('should throw when base_url is not a string', () => {
            expect(() => validateConfig({ base_url: 123 })).toThrow('base_url must be a string');
        });

        it('should throw when settings is not an object', () => {
            expect(() => validateConfig({ settings: 'not an object' })).toThrow('settings must be an object');
        });

        it('should throw when settings property types are incorrect', () => {
            expect(() => validateConfig({ settings: { concurrency: '5' } })).toThrow('settings.concurrency must be a number');
            expect(() => validateConfig({ settings: { debug: 'true' } })).toThrow('settings.debug must be a boolean');
            expect(() => validateConfig({ settings: { bola_similarity_threshold: '0.85' } })).toThrow('settings.bola_similarity_threshold must be a number');
            expect(() => validateConfig({ settings: { oob_server_url: 123 } })).toThrow('settings.oob_server_url must be a string');
            expect(() => validateConfig({ settings: { enable_auto_chaining: 'false' } })).toThrow('settings.enable_auto_chaining must be a boolean');
            expect(() => validateConfig({ settings: { enable_semantic_mutation: 'true' } })).toThrow('settings.enable_semantic_mutation must be a boolean');
            expect(() => validateConfig({ settings: { enable_eicar_probe: 'true' } })).toThrow('settings.enable_eicar_probe must be a boolean');
            expect(() => validateConfig({ settings: { enable_upload_follow_up: 'false' } })).toThrow('settings.enable_upload_follow_up must be a boolean');
        });

        it('should throw when security properties are incorrect', () => {
            expect(() => validateConfig({ security: 'not an object' })).toThrow('security must be an object');
            expect(() => validateConfig({ security: { allow_private_ips: 'yes' } })).toThrow('security.allow_private_ips must be a boolean');
        });

        it('should throw when rules.ignore_rules is not an array', () => {
            expect(() => validateConfig({ rules: { ignore_rules: 'not an array' } })).toThrow('rules.ignore_rules must be an array');
        });

        it('should validate ignore_rules status and status_code', () => {
            // Valid cases
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: 200 }] } })).not.toThrow();
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: '4xx' }] } })).not.toThrow();
            expect(() => validateConfig({ rules: { ignore_rules: [{ status_code: 200 }] } })).not.toThrow();
            expect(() => validateConfig({ rules: { ignore_rules: [{ status_code: '4xx' }] } })).not.toThrow();
            expect(() => validateConfig({ rules: { ignore_rules: [{ endpoint: '/api/v1/users', status: 404, status_code: 404 }] } })).not.toThrow();

            // Format validation valid cases
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: '5XX' }] } })).not.toThrow();
            expect(() => validateConfig({ rules: { ignore_rules: [{ status_code: '0' }] } })).not.toThrow();
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: '  302  ' }] } })).not.toThrow();

            // Invalid cases
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: true }] } })).toThrow('ignore_rule status must be a number or a string');
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: {} }] } })).toThrow('ignore_rule status must be a number or a string');
            expect(() => validateConfig({ rules: { ignore_rules: [{ status_code: true }] } })).toThrow('ignore_rule status_code must be a number or a string');
            expect(() => validateConfig({ rules: { ignore_rules: [{ status_code: {} }] } })).toThrow('ignore_rule status_code must be a number or a string');

            // Format validation invalid cases
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: '4yy' }] } })).toThrow('ignore_rule status format is invalid');
            expect(() => validateConfig({ rules: { ignore_rules: [{ status: 12 }] } })).toThrow('ignore_rule status format is invalid');
            expect(() => validateConfig({ rules: { ignore_rules: [{ status_code: '4000' }] } })).toThrow('ignore_rule status_code format is invalid');
            expect(() => validateConfig({ rules: { ignore_rules: ['not an object'] } })).toThrow('rules.ignore_rules elements must be objects');
            expect(() => validateConfig({ rules: { ignore_rules: [{ rule_id: 123 }] } })).toThrow('ignore_rule rule_id must be a string');
            expect(() => validateConfig({ rules: { ignore_rules: [{ endpoint: 123 }] } })).toThrow('ignore_rule endpoint must be a string');
            expect(() => validateConfig({ rules: { ignore_rules: [{ method: 123 }] } })).toThrow('ignore_rule method must be a string');
            expect(() => validateConfig({ rules: { ignore_rules: [{ payload: 123 }] } })).toThrow('ignore_rule payload must be a string');
        });

        it('should validate all remaining settings types and top-level fields', () => {
            expect(() => validateConfig({ settings: { max_payload_size_bytes: 'invalid' } })).toThrow('settings.max_payload_size_bytes must be a number');
            expect(() => validateConfig({ settings: { delay_between_requests_ms: 'invalid' } })).toThrow('settings.delay_between_requests_ms must be a number');
            expect(() => validateConfig({ settings: { profiles: 'not an array' } })).toThrow('settings.profiles must be an array');
            expect(() => validateConfig({ settings: { bola_similarity_threshold: 'invalid' } })).toThrow('settings.bola_similarity_threshold must be a number');
            expect(() => validateConfig({ settings: { time_anomaly_threshold_ms: 'invalid' } })).toThrow('settings.time_anomaly_threshold_ms must be a number');
            expect(() => validateConfig({ settings: { weak_token_max_lifetime_hours: '24' } })).toThrow('settings.weak_token_max_lifetime_hours must be a number');
            expect(() => validateConfig({ settings: { oob_server_url: 123 } })).toThrow('settings.oob_server_url must be a string');
            expect(() => validateConfig({ settings: { debug: 'true' } })).toThrow('settings.debug must be a boolean');
            expect(() => validateConfig({ settings: { data_retention: 123 } })).toThrow('settings.data_retention must be a string');
            expect(() => validateConfig({ settings: { active_parameter_fuzzing: 'yes' } })).toThrow('settings.active_parameter_fuzzing must be a boolean');

            expect(() => validateConfig({ endpoints: 'not array' })).toThrow('endpoints must be an array');
            expect(() => validateConfig({ disabled_endpoints: 'not array' })).toThrow('disabled_endpoints must be an array');
            expect(() => validateConfig({ _swagger_urls: 'not array' })).toThrow('_swagger_urls must be an array');
            expect(() => validateConfig({ wordlist_files: 'not object' })).toThrow('wordlist_files must be an object');
            expect(() => validateConfig({ auth_sequence: 'not array' })).toThrow('auth_sequence must be an array');
            expect(() => validateConfig({ auth_identities: 'not object' })).toThrow('auth_identities must be an object');
            expect(() => validateConfig({ auth_identities: { userB: { role: 'wizard' } } })).toThrow('auth_identities.userB.role must be one of');
            expect(() => validateConfig({ auth_identities: { userB: { deny: '/admin' } } })).toThrow('auth_identities.userB.deny must be an array of strings');
            expect(() => validateConfig({ auth_identities: { userB: { deny: ['admin/**'] } } })).toThrow('path must start with /');
            expect(() => validateConfig({ auth_identities: { userB: { role: 'user', deny: ['DELETE /admin/**'] } } })).not.toThrow();
            expect(() => validateConfig({ settings: { primary_identity_role: 'boss' } })).toThrow('settings.primary_identity_role must be one of');
            expect(() => validateConfig({ settings: { primary_identity_role: 'admin' } })).not.toThrow();
            expect(() => validateConfig({ security: 'not object' })).toThrow('security must be an object');
            expect(() => validateConfig({ security: { allow_private_ips: 'yes' } })).toThrow('security.allow_private_ips must be a boolean');
            expect(() => validateConfig({ rules: 'not object' })).toThrow('rules must be an object');
            expect(() => validateConfig({ rules: { ignore: 'not array' } })).toThrow('rules.ignore must be an array');
            expect(() => validateConfig({ rules: { ignore_rules: 'not array' } })).toThrow('rules.ignore_rules must be an array');
        });
    });

    it('should import valid config correctly and map all aliases', () => {
        const { result } = renderHook(() => useConfig());

        const newConfig = {
            base_url: 'https://imported.com',
            headers: { 'Imported': 'true' },
            swagger_urls: ['https://example.com/swagger.json'],
            endpoints: {
                exclude: ['GET /api/excluded']
            }
        };

        act(() => {
            result.current.importConfig(JSON.stringify(newConfig));
        });

        expect(result.current.config.base_url).toBe('https://imported.com');
        expect(result.current.config.global_headers).toEqual({ 'Imported': 'true' });
        expect(result.current.config._swagger_urls).toEqual(['https://example.com/swagger.json']);
        expect(result.current.config.disabled_endpoints).toEqual(['GET /api/excluded']);

        // Export config
        const exportedStr = result.current.exportConfig();
        expect(exportedStr).toContain('GET /api/excluded');
    });

    it('should import config with endpoints.include calculating exclusions', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateConfig({
                endpoints: [
                    { method: 'GET', path: '/users', schema: {} as any },
                    { method: 'POST', path: '/users', schema: {} as any }
                ]
            });
        });

        const configWithInclude = {
            base_url: 'https://test.com',
            endpoints: {
                include: ['GET /users']
            }
        };

        act(() => {
            result.current.importConfig(JSON.stringify(configWithInclude));
        });

        expect(result.current.config.disabled_endpoints).toEqual(['POST /users']);
    });

    it('should update payload categories and delete undefined mcp_server', () => {
        const { result } = renderHook(() => useConfig());

        act(() => {
            result.current.updateConfig({ mcp_server: { url: 'http://localhost:3000' } as any });
        });
        expect(result.current.config.mcp_server).toBeDefined();

        act(() => {
            result.current.updateConfig({ mcp_server: undefined });
        });
        expect(result.current.config.mcp_server).toBeUndefined();

        act(() => {
            result.current.updatePayloadCategories({
                RANDOM: ['custom_cat']
            } as any);
        });
        expect(result.current.config.settings.payload_categories?.RANDOM).toEqual(['custom_cat']);
    });

    it('should import config with comments (JSONC) correctly', () => {
        const { result } = renderHook(() => useConfig());

        const jsoncStr = `{
            // Set base URL
            "base_url": "https://imported-jsonc.com",
            /*
              Global headers
            */
            "headers": {
                "Imported": "true"
            }
        }`;

        act(() => {
            result.current.importConfig(jsoncStr);
        });

        expect(result.current.config.base_url).toBe('https://imported-jsonc.com');
        expect(result.current.config.global_headers).toEqual({ 'Imported': 'true' });
    });

    it('should throw an error on invalid config import', () => {
        const { result } = renderHook(() => useConfig());

        expect(() => {
            act(() => {
                result.current.importConfig('invalid json string');
            });
        }).toThrowError(/^Invalid JSON config:/);
    });

    describe('server sync error surfacing', () => {
        it('surfaces an error via toast when server config save returns non-ok status', async () => {
            vi.useFakeTimers();
            const toastSpy = vi.spyOn(ToastModule, 'showToast');
            const mockFetch = vi.fn().mockImplementation((url: string, opts?: any) => {
                if (!opts || !opts.method || opts.method === 'GET') {
                    return Promise.resolve({
                        ok: true,
                        json: async () => ({ config: DEFAULT_CONFIG }),
                    });
                }
                return Promise.resolve({
                    ok: false,
                    status: 413,
                    json: async () => ({ error: 'Configuration exceeds 1.9MB limit' }),
                    text: async () => 'Configuration exceeds 1.9MB limit',
                });
            });
            vi.stubGlobal('fetch', mockFetch);

            localStorage.setItem('swazz_token', 'test-token');
            useAppStore.setState({
                activeProject: { id: 'p_1', name: 'Test Proj' } as any,
                config: DEFAULT_CONFIG,
            });

            const { result } = renderHook(() => useConfig());

            // Await initial load to finish setting currentKeyRef
            await act(async () => {
                await Promise.resolve();
            });

            act(() => {
                result.current.updateConfig({ base_url: 'https://new-url.com' });
            });

            await act(async () => {
                vi.advanceTimersByTime(1600);
            });

            expect(mockFetch).toHaveBeenCalledWith('/api/projects/p_1/config', expect.objectContaining({
                method: 'POST',
            }));
            expect(toastSpy).toHaveBeenCalledWith('Failed to sync config: Configuration exceeds 1.9MB limit', 'error');

            toastSpy.mockRestore();
            vi.useRealTimers();
        });

        it('reloadFromServer updates base_url and endpoints without triggering a redundant POST', async () => {
            vi.useFakeTimers();
            let serverConfig = {
                ...DEFAULT_CONFIG,
                base_url: 'https://old-lab.example.com',
                endpoints: [{ method: 'GET', path: '/old' }],
            };

            const mockFetch = vi.fn((_url: string, opts?: RequestInit) => {
                if (!opts || !opts.method || opts.method === 'GET') {
                    return Promise.resolve({
                        ok: true,
                        json: async () => ({ config: serverConfig }),
                    });
                }
                return Promise.resolve({ ok: true, json: async () => ({ status: 'saved' }) });
            });
            vi.stubGlobal('fetch', mockFetch);

            localStorage.setItem('swazz_token', 'test-token');
            useAppStore.setState({
                activeProject: { id: 'p_live', name: 'Live Proj' } as any,
                config: DEFAULT_CONFIG,
            });

            const { result } = renderHook(() => useConfig());

            await act(async () => {
                await Promise.resolve();
            });
            expect(result.current.config.base_url).toBe('https://old-lab.example.com');

            // Simulate extension syncing a new lab URL + POST /login to the server
            serverConfig = {
                ...DEFAULT_CONFIG,
                base_url: 'https://new-lab.example.com',
                endpoints: [{ method: 'POST', path: '/login' }],
            };

            let reloadResult: any;
            await act(async () => {
                reloadResult = await result.current.reloadFromServer();
            });

            expect(reloadResult.updated).toBe(true);
            expect(result.current.config.base_url).toBe('https://new-lab.example.com');
            expect(result.current.config.endpoints).toEqual([{ method: 'POST', path: '/login' }]);

            // Second reload with identical server state returns updated: false
            await act(async () => {
                reloadResult = await result.current.reloadFromServer();
            });
            expect(reloadResult.updated).toBe(false);

            // Advance past 1500ms debounce — no POST should have been sent back
            await act(async () => {
                vi.advanceTimersByTime(2000);
            });
            const postCalls = mockFetch.mock.calls.filter((c) => c[1]?.method === 'POST');
            expect(postCalls).toHaveLength(0);

            vi.useRealTimers();
        });
    });
});
