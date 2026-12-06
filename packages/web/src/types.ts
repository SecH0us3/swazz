// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// ─── Fuzzing Profiles ────────────────────────────────────

export type FuzzingProfile = 'RANDOM' | 'BOUNDARY' | 'MALICIOUS';
export type FuzzProfile = FuzzingProfile;

// ─── JSON Schema Types ──────────────────────────────────

export interface SchemaProperty {
    type?: 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'object';
    format?: 'email' | 'uuid' | 'date-time' | 'uri' | 'ipv4' | string;
    enum?: any[];
    properties?: Record<string, SchemaProperty>;
    items?: SchemaProperty;
    /** List of required property keys (mirrors JSON Schema "required" array). */
    required?: string[];
}

// ─── Dictionary ─────────────────────────────────────────

export type Dictionary = Record<string, any[]>;

// ─── Endpoint Config ────────────────────────────────────

export interface EndpointConfig {
    path: string;
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'MCP' | 'CALL';
    schema: SchemaProperty;
    /** Schemas for {param} placeholders in the path (e.g. /users/{id}) */
    pathParams?: Record<string, SchemaProperty>;
    /** Schemas for query parameters to be fuzzed */
    queryParams?: Record<string, SchemaProperty>;
    /** Schemas for header parameters to be fuzzed (in: 'header' params from spec). */
    headerParams?: Record<string, SchemaProperty>;
    /** Content-Type for the request body (e.g. 'application/x-www-form-urlencoded'). */
    contentType?: string;
    example?: any;
    /** The spec marks the operation `deprecated: true` (reported by swazz/deprecated-api-leak when still served). */
    deprecated?: boolean;
}

// ─── Settings ───────────────────────────────────────────

export interface AnalysisFinding {
    id?: string;
    ruleId: string;
    level: 'error' | 'warning' | 'note';
    message: string;
    evidence?: string;
    followUpUrl?: string;
    followUpStatus?: number;
    owaspCategory?: string[];
    owaspApiCategory?: string[];
    cweIds?: string[];
    ai_status?: 'pending' | 'completed' | 'failed';
    ai_relevance?: boolean;
    ai_explanation?: string;
    ai_remediation?: string;
    ai_proposed_patch?: string;
    pr_link?: string;
    ai_confidence?: number;
    ai_model?: string;
}

export interface ChainingRule {
    source_profile?: string;
    source_endpoint: string;
    extract_type: 'json' | 'header' | 'regex';
    extract_path: string;
    variable_name: string;
}

export interface SwazzSettings {
    iterations_per_profile: number;
    concurrency: number;
    timeout_ms: number;
    max_payload_size_bytes: number;
    delay_between_requests_ms: number;
    profiles: FuzzingProfile[];
    /** Controls which payload subcategories are active per profile. */
    payload_categories?: Record<FuzzingProfile, string[]>;
    analyze_response_body?: boolean;
    response_size_anomaly_multiplier?: number;
    rate_limit_check?: boolean;
    rate_limit_burst_size?: number;
    bola_testing?: boolean;
    auth_headers?: string[];
    auth_cookies?: string[];
    bola_similarity_threshold?: number;
    /** Role of the main credentials; empty means the most privileged (BFLA check). */
    primary_identity_role?: string;
    time_anomaly_threshold_ms?: number;
    oob_server_url?: string;
    debug?: boolean;
    chaining_rules?: ChainingRule[];
    har_domain_filter?: string;
    data_retention?: string;
    disable_shared_runners?: boolean;
    max_scan_duration_min?: number;
    active_parameter_fuzzing?: boolean;
    proxy_list?: string[];
    randomize_user_agent?: boolean;
    enable_adaptive_rate_limit?: boolean;
    enable_semantic_mutation?: boolean;
    enable_auto_chaining?: boolean;
    enable_mcp_method_fuzzing?: boolean;
    enable_differential_analysis?: boolean;
    enable_security_headers_analysis?: boolean;
    enable_eicar_probe?: boolean;
    enable_upload_follow_up?: boolean;
    /** Longest JWT access-token lifetime (hours) before swazz/weak-token reports it. Unset: 24; negative: off. */
    weak_token_max_lifetime_hours?: number;
    use_llm_prepass?: boolean;
    waf_check_enabled?: boolean;
    enable_smart_triage?: boolean;
    max_triage_per_scan?: number;
    ai_gateway_url?: string;
    cf_aig_token?: string;
}

export interface AuthStep {
    type?: string;
    method?: string;
    url?: string;
    headers?: Record<string, string>;
    body?: any;
    extract_cookies?: string[];
    extract_json?: Record<string, string>;
    extract_variables?: Record<string, string>;
    totp_secret?: string;
    totp_variable?: string;
}

export interface AuthIdentity {
    auth_sequence?: AuthStep[];
    headers?: Record<string, string>;
    cookies?: Record<string, string>;
    /** Privilege level for the BFLA check (utils/accessRoles.ts KNOWN_ROLES). */
    role?: string;
    /** Functions this identity must not reach: "[METHOD] /path", * one segment, trailing /** any depth. */
    deny?: string[];
}

export interface PayloadCategoryDef {
    id: string;
    label: string;
    description: string;
    count: number;
}

export type PayloadCatalog = Record<FuzzingProfile, PayloadCategoryDef[]>;

export const DEFAULT_SETTINGS: SwazzSettings = {
    iterations_per_profile: 10,
    concurrency: 2,
    timeout_ms: 2000,
    max_payload_size_bytes: 10485760, // 10MB
    delay_between_requests_ms: 0,
    profiles: ['RANDOM', 'BOUNDARY', 'MALICIOUS'],
    analyze_response_body: true,
    response_size_anomaly_multiplier: 5.0,
    rate_limit_check: false,
    rate_limit_burst_size: 50,
    bola_testing: false,
    auth_headers: ['Authorization', 'X-API-Key'],
    auth_cookies: ['session', 'token', 'jwt', 'sid', 'JSESSIONID', 'PHPSESSID'],
    bola_similarity_threshold: 0.85,
    time_anomaly_threshold_ms: 4000,
    oob_server_url: '',
    debug: false,
    data_retention: 'forever',
    disable_shared_runners: false,
    max_scan_duration_min: 0,
    active_parameter_fuzzing: false,
    proxy_list: [],
    randomize_user_agent: false,
    enable_adaptive_rate_limit: false,
    enable_semantic_mutation: true,
    enable_auto_chaining: true,
    enable_mcp_method_fuzzing: true,
    enable_differential_analysis: false,
    enable_security_headers_analysis: false,
    enable_eicar_probe: false,
    enable_upload_follow_up: true,
    use_llm_prepass: false,
    waf_check_enabled: true,
    ai_gateway_url: '',
    cf_aig_token: '',
};

// ─── Full Config ────────────────────────────────────────

export interface IgnoreRule {
    rule_id?: string;
    endpoint?: string;
    method?: string;
    payload?: string;
    status?: number | string;
    status_code?: number | string;
}

export interface MCPServerConfig {
    type: 'stdio' | 'sse' | 'http';
    command?: string;
    args?: string[];
    url?: string;
}

export interface SwazzConfig {
    base_url: string;
    global_headers: Record<string, string>;
    cookies: Record<string, string>;
    dictionaries: Dictionary;
    settings: SwazzSettings;
    endpoints: EndpointConfig[];
    disabled_endpoints?: string[];
    _swagger_urls?: string[];
    _swagger_metadata?: Record<string, { endpointCount: number; status: 'success' | 'error'; lastRefreshed?: string }>;
    wordlist_files?: Record<string, string>;
    auth_sequence?: AuthStep[];
    auth_identities?: Record<string, AuthIdentity>;
    security?: {
        allow_private_ips: boolean;
    };
    rules?: {
        ignore?: number[];
        severity?: Record<string, string>;
        defaults?: Record<string, string>;
        ignore_rules?: IgnoreRule[];
    };
    /** Project this scan belongs to. Stripped before sending to the Go agent. */
    projectId?: string;
    mcp_server?: MCPServerConfig;
}

// ─── Results ────────────────────────────────────────────

export interface FuzzResult {
    id: string;
    endpoint: string;         // original template path e.g. /users/{id}
    resolvedPath: string;     // actual path used e.g. /users/abc123
    requestUri?: string;      // path + query actually sent
    method: string;
    profile: FuzzingProfile;
    status: number;
    duration: number;
    payload: any;
    payloadSize: number;
    responseBody?: any;
    error?: string;
    timestamp: number;
    retries: number;          // how many 429 retries were needed
    responseSize?: number;
    responseHeaders?: Record<string, string[]>;
    requestHeaders?: Record<string, string>;
    analyzerFindings?: AnalysisFinding[];
    identity?: string;
    owaspCategory?: string[];
    owaspApiCategory?: string[];
    cweIds?: string[];
    triage?: 'false_positive' | 'ignored' | 'acknowledged' | 'none';
    /** The request body in full, sent by the engine only for a result with a finding (for a retest). */
    replayPayload?: unknown;
    /** The result had a body the engine could not keep for a retest (binary, or over 64 KB). */
    replayPayloadOmitted?: boolean;
}

// ─── Live Stats ─────────────────────────────────────────

export interface RunStats {
    totalRequests: number;
    totalPlanned: number;
    requestsPerSecond: number;
    statusCounts: Record<number, number>;
    statusByProfile?: Partial<Record<FuzzingProfile, Record<number, number>>>;
    profileCounts: Record<FuzzingProfile, number>;
    endpointCounts: Record<string, Record<number, number>>;
    startTime: number;
    isRunning: boolean;
    totalSentBytes?: number;
    totalResponseBytes: number;
    maxResponseSize: number;
    totalDurationMs: number;
    /** Progress tracking */
    progress: {
        completedEndpoints: number;
        totalEndpoints: number;
        currentEndpoint: string;
        currentProfile: FuzzingProfile | '';
    };
    wafCheck?: WAFCheckResult;
    waf_patch_report?: WAFPatchReport;
}

export interface WAFPatchBundle {
    vendor: string;
    native: string;
    terraform?: string;
    ruleCount: number;
}

export interface WAFPatchReport {
    targetUrl: string;
    generatedAt: string;
    totalBypasses: number;
    bundles: Record<string, WAFPatchBundle>;
}

export interface WAFDetection {
    detected: boolean;
    wafType: string;
    confidence: number;
    evidence: string[];
    suggestedBypassTechniques: string[];
    captchaDetected?: string;
}

export interface WAFBypassOpportunities {
    httpMethodsBypass: boolean;
    headerBypass: boolean;
    encodingBypass: boolean;
    parameterPollution: boolean;
}

export interface WAFCheckResult {
    detection: WAFDetection;
    bypassOpportunities: WAFBypassOpportunities;
    timestamp: string;
}

// ─── Request abstraction ────────────────────────────────

export interface SendRequestPayload {
    url: string;
    method: string;
    headers: Record<string, string>;
    cookies: Record<string, string>;
    body: any;
}

export type SendRequestFn = (req: SendRequestPayload) => Promise<{
    status: number;
    body: any;
    duration: number;
    headers?: Record<string, string>;
}>;

// ─── Projects ───────────────────────────────────────────

export interface Project {
    id: string;
    name: string;
    description: string;
    url_mappings?: string;
    ai_prompts?: string;
    propose_fixes?: number;
    custom_cli_command?: string;
    auto_fix_rules?: string;
    member_session_timeout?: number;
}

export interface LoginHistoryEntry {
    id: string;
    status: 'success' | 'failed_password' | 'failed_2fa' | 'locked';
    ip_address: string;
    country: string | null;
    city: string | null;
    region: string | null;
    timezone: string | null;
    cf_ray: string | null;
    user_agent: string | null;
    auth_method: 'password' | 'github' | 'gitlab';
    two_factor_active: number;
    created_at: string;
}

export interface Webhook {
    id: string;
    project_id: string;
    url: string;
    headers?: string | null;
    event_types: string[]; // parsed from JSON array
    secret: string;
    created_at?: string;
}

